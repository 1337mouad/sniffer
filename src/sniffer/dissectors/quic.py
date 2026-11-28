"""QUIC (RFC 9000, 9001, 9369): long and short headers, coalesced packets, and the
decryption of Initial packets.

Initial packets are encrypted, but with keys anyone can work out from the connection ID
the client chose first (RFC 9001 §5.2). They carry the TLS Client Hello and Server Hello,
so decrypting them shows the server name, the negotiated version and the JA4 fingerprint
(starting with "q" for QUIC). Everything after that is protected with keys from the TLS
handshake and stays encrypted.

Decrypting needs the optional ``cryptography`` package (``pip install -e .[crypto]``).
"""

from __future__ import annotations

import hmac
import struct
from dataclasses import dataclass
from dataclasses import field as dc_field
from hashlib import sha256

from sniffer.core.buffer import DissectionError
from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Severity
from sniffer.dissectors import tls
from sniffer.dissectors.tls import read_varint

R = REGISTRY
V1, V2 = 0x00000001, 0x6B3343CF
INITIAL_SALTS = {
    V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
}
KEY_LABELS = {V1: ("quic key", "quic iv", "quic hp"), V2: ("quicv2 key", "quicv2 iv", "quicv2 hp")}
# long header packet types, by version (v2 renumbered them)
PACKET_TYPES = {V1: {0: "Initial", 1: "0-RTT", 2: "Handshake", 3: "Retry"},
                V2: {1: "Initial", 2: "0-RTT", 3: "Handshake", 0: "Retry"}}
MAX_CRYPTO = 64 * 1024  # Initial CRYPTO data kept per side (a Client Hello is a few KB)
MAX_KEPT = 32 << 20

VERSION_NAMES = {0: "Version Negotiation", V1: "1", V2: "2"}
VERSION_NAMES.update({0xFF000000 | d: f"draft-{d}" for d in range(27, 35)})
FRAME_TYPES = {
    0x00: "PADDING", 0x01: "PING", 0x02: "ACK", 0x03: "ACK_ECN", 0x04: "RESET_STREAM",
    0x05: "STOP_SENDING", 0x06: "CRYPTO", 0x07: "NEW_TOKEN", 0x10: "MAX_DATA",
    0x11: "MAX_STREAM_DATA", 0x12: "MAX_STREAMS (BIDI)", 0x13: "MAX_STREAMS (UNI)",
    0x14: "DATA_BLOCKED", 0x15: "STREAM_DATA_BLOCKED", 0x16: "STREAMS_BLOCKED (BIDI)",
    0x17: "STREAMS_BLOCKED (UNI)", 0x18: "NEW_CONNECTION_ID", 0x19: "RETIRE_CONNECTION_ID",
    0x1A: "PATH_CHALLENGE", 0x1B: "PATH_RESPONSE", 0x1C: "CONNECTION_CLOSE",
    0x1D: "CONNECTION_CLOSE (application)", 0x1E: "HANDSHAKE_DONE", 0x30: "DATAGRAM",
    0x31: "DATAGRAM",
}
FRAME_TYPES.update({t: "STREAM" for t in range(0x08, 0x10)})
TRANSPORT_ERRORS = {
    0x0: "NO_ERROR", 0x1: "INTERNAL_ERROR", 0x2: "CONNECTION_REFUSED",
    0x3: "FLOW_CONTROL_ERROR", 0x4: "STREAM_LIMIT_ERROR", 0x5: "STREAM_STATE_ERROR",
    0x6: "FINAL_SIZE_ERROR", 0x7: "FRAME_ENCODING_ERROR", 0x8: "TRANSPORT_PARAMETER_ERROR",
    0x9: "CONNECTION_ID_LIMIT_ERROR", 0xA: "PROTOCOL_VIOLATION", 0xB: "INVALID_TOKEN",
    0xC: "APPLICATION_ERROR", 0xD: "CRYPTO_BUFFER_EXCEEDED", 0xE: "KEY_UPDATE_ERROR",
    0xF: "AEAD_LIMIT_REACHED", 0x10: "NO_VIABLE_PATH",
}

PROTO = protocol("quic", "QUIC IETF", "QUIC")
CONNECTION = field("quic.connection.number", "Connection Number")
PACKET_LENGTH = field("quic.packet_length", "Packet Length")
HEADER_FORM = field("quic.header_form", "Header Form", FieldType.BOOL, bitmask=0x80,
                    strings={1: "Long Header (1)", 0: "Short Header (0)"})
FIXED_BIT = field("quic.fixed_bit", "Fixed Bit", FieldType.BOOL, bitmask=0x40)
LONG_TYPE = field("quic.long.packet_type", "Packet Type", bitmask=0x30)
LONG_RESERVED = field("quic.long.reserved", "Reserved", bitmask=0x0C)
PN_LENGTH = field("quic.packet_number_length", "Packet Number Length", bitmask=0x03)
SPIN_BIT = field("quic.spin_bit", "Spin Bit", FieldType.BOOL, bitmask=0x20)
KEY_PHASE = field("quic.key_phase", "Key Phase Bit", FieldType.BOOL, bitmask=0x04)
VERSION = field("quic.version", "Version", base=Base.HEX, strings=VERSION_NAMES)
SUPPORTED_VERSION = field("quic.supported_version", "Supported Version", base=Base.HEX,
                          strings=VERSION_NAMES)
DCIL = field("quic.dcil", "Destination Connection ID Length")
DCID = field("quic.dcid", "Destination Connection ID", FieldType.BYTES)
SCIL = field("quic.scil", "Source Connection ID Length")
SCID = field("quic.scid", "Source Connection ID", FieldType.BYTES)
TOKEN_LENGTH = field("quic.token_length", "Token Length")
TOKEN = field("quic.token", "Token", FieldType.BYTES)
RETRY_TOKEN = field("quic.retry_token", "Retry Token", FieldType.BYTES)
RETRY_TAG = field("quic.retry_integrity_tag", "Retry Integrity Tag", FieldType.BYTES)
LENGTH = field("quic.length", "Length")
PACKET_NUMBER = field("quic.packet_number", "Packet Number")
PROTECTED = field("quic.protected_payload", "Protected Payload", FieldType.BYTES)
PAYLOAD = field("quic.payload", "Payload", FieldType.BYTES)
FRAME = field("quic.frame", "Frame", FieldType.NONE)
FRAME_TYPE = field("quic.frame_type", "Frame Type", base=Base.HEX, strings=FRAME_TYPES)
PADDING_LENGTH = field("quic.padding_length", "Padding Length")
ACK_LARGEST = field("quic.ack.largest_acknowledged", "Largest Acknowledged")
ACK_DELAY = field("quic.ack.ack_delay", "ACK Delay")
ACK_RANGES = field("quic.ack.ack_range_count", "ACK Range Count")
ACK_FIRST = field("quic.ack.first_ack_range", "First ACK Range")
ACK_GAP = field("quic.ack.gap", "Gap")
ACK_RANGE = field("quic.ack.ack_range", "ACK Range")
CRYPTO_OFFSET = field("quic.crypto.offset", "Offset")
CRYPTO_LENGTH = field("quic.crypto.length", "Length")
CRYPTO_DATA = field("quic.crypto.crypto_data", "Crypto Data", FieldType.BYTES)
CLOSE_ERROR = field("quic.cc.error_code", "Error code", strings=TRANSPORT_ERRORS)
CLOSE_APP_ERROR = field("quic.cc.error_code.app", "Application Error code")
CLOSE_FRAME = field("quic.cc.frame_type", "Frame Type")
CLOSE_REASON_LENGTH = field("quic.cc.reason_phrase.length", "Reason phrase Length")
CLOSE_REASON = field("quic.cc.reason_phrase", "Reason phrase", FieldType.STRING)
UNKNOWN_FRAMES = field("quic.frames_unparsed", "Frames (not decoded)", FieldType.BYTES)


# --- keys (RFC 9001 §5) ---------------------------------------------------------------------


def hkdf_expand_label(secret: bytes, label: str, length: int, context: bytes = b"") -> bytes:
    full = b"tls13 " + label.encode()
    info = struct.pack(">H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), sha256).digest()
        out += block
        counter += 1
    return out[:length]


@dataclass(frozen=True, slots=True)
class Keys:
    key: bytes
    iv: bytes
    hp: bytes


def initial_keys(dcid: bytes, version: int, *, client: bool) -> Keys | None:
    """The Initial packet keys of one side, from the client's first Destination CID."""
    salt = INITIAL_SALTS.get(version)
    if salt is None:
        return None
    initial = hmac.new(salt, dcid, sha256).digest()  # HKDF-Extract
    secret = hkdf_expand_label(initial, "client in" if client else "server in", 32)
    key, iv, hp = KEY_LABELS[version]
    return Keys(hkdf_expand_label(secret, key, 16), hkdf_expand_label(secret, iv, 12),
                hkdf_expand_label(secret, hp, 16))


def decode_packet_number(largest: int, truncated: int, bits: int) -> int:
    """RFC 9000 appendix A.3: the full packet number closest to the next one expected."""
    expected = largest + 1
    window = 1 << bits
    half, mask = window // 2, window - 1
    candidate = (expected & ~mask) | truncated
    if candidate <= expected - half and candidate < (1 << 62) - window:
        return candidate + window
    if candidate > expected + half and candidate >= window:
        return candidate - window
    return candidate


class CryptoUnavailable(Exception):
    pass


def unprotect(packet: bytes, pn_offset: int, keys: Keys, largest: int):
    """Remove header protection and decrypt one long-header packet (all of ``packet``).
    Returns (first byte, packet number, its length, plaintext). Raises on a bad tag."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise CryptoUnavailable from exc
    sample = packet[pn_offset + 4 : pn_offset + 20]
    if len(sample) < 16:
        raise DissectionError("packet too short to remove header protection")
    encryptor = Cipher(algorithms.AES(keys.hp), modes.ECB()).encryptor()
    mask = encryptor.update(sample) + encryptor.finalize()
    first = packet[0] ^ (mask[0] & 0x0F)
    length = (first & 0x03) + 1
    protected = packet[pn_offset : pn_offset + length]
    truncated = int.from_bytes(bytes(b ^ m for b, m in zip(protected, mask[1:], strict=False)))
    number = decode_packet_number(largest, truncated, length * 8)
    header = bytes([first]) + packet[1:pn_offset] + truncated.to_bytes(length)
    nonce = bytes(a ^ b for a, b in zip(keys.iv, number.to_bytes(12), strict=True))
    plaintext = AESGCM(keys.key).decrypt(nonce, packet[pn_offset + length :], header)
    return first, number, length, plaintext


# --- state ------------------------------------------------------------------------------------


class _Crypto:
    """CRYPTO frame data from one side, put back in order (frames can come in any order)."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.early: dict[int, bytes] = {}
        self.shown = 0  # bytes already handed to the TLS handshake parser

    def add(self, offset: int, data: bytes) -> None:
        if offset + len(data) > MAX_CRYPTO:
            return
        if offset > len(self.data):
            if len(data) > len(self.early.get(offset, b"")):
                self.early[offset] = data
            return
        if offset + len(data) > len(self.data):
            self.data += data[len(self.data) - offset :]
        for start in sorted(self.early):
            if start > len(self.data):
                break
            chunk = self.early.pop(start)
            if start + len(chunk) > len(self.data):
                self.data += chunk[len(self.data) - start :]

    def complete_messages(self) -> bytes:
        """Handshake messages that are now complete and weren't returned before."""
        start = position = self.shown
        while len(self.data) - position >= 4:
            need = 4 + int.from_bytes(self.data[position + 1 : position + 4])
            if position + need > len(self.data):
                break
            position += need
        self.shown = position
        return bytes(self.data[start:position])


@dataclass(slots=True)
class _Connection:
    number: int
    client: tuple
    version: int
    original_dcid: bytes
    cids: dict = dc_field(default_factory=dict)  # from client? -> the CID that side chose
    largest: dict = dc_field(default_factory=dict)  # from client? -> largest Initial PN
    crypto: dict = dc_field(default_factory=dict)  # from client? -> _Crypto
    failed: bool = False  # its first Initial didn't decrypt: its start wasn't captured

    def keys(self, from_client: bool) -> Keys | None:
        return initial_keys(self.original_dcid, self.version, client=from_client)


@dataclass(slots=True)
class _PacketView:
    number: int | None  # full packet number, once decrypted
    handshake: bytes  # TLS handshake messages that became complete in this packet


class QuicState:
    def __init__(self) -> None:
        self.connections: dict[int, _Connection] = {}
        self.packets: dict[tuple[int, int], _PacketView] = {}
        self.kept = 0


# --- the dissector --------------------------------------------------------------------------


@R.dissector(PROTO)
def dissect_quic(buf, pkt, tree):
    state = pkt.state.setdefault("quic", QuicState()) if not pkt.in_error_packet else None
    stream = pkt.data.get("udp.stream")
    connection = state.connections.get(stream) if state is not None else None
    infos = []
    position = 0
    index = 0
    size = buf.captured_length
    while position < size:
        first = buf.u8(position)
        if not first & 0x40 and position:  # what's left is padding (or garbage)
            break
        index += 1
        sub = buf.subset(position)
        if first & 0x80:
            used, info, connection = _long_packet(sub, pkt, tree, state, stream, connection,
                                                  index)
        else:
            used, info = _short_packet(sub, pkt, tree, connection)
        infos.append(info)
        position += used
    if position < size:
        rest = size - position
        tree.add_text(f"Padding / unknown bytes after the QUIC packets ({rest} bytes)",
                      position, rest, buffer=buf)
    pkt.columns.set(protocol="QUIC", info="; ".join(infos))
    return None


def _long_packet(buf, pkt, tree, state, stream, connection, index):
    first = buf.u8(0)
    version = buf.u32(1)
    dcid_length = buf.u8(5)
    if dcid_length > 20:
        raise DissectionError(f"connection ID too long ({dcid_length} bytes)")
    dcid = buf.get_bytes(6, dcid_length)
    position = 6 + dcid_length
    scid_length = buf.u8(position)
    scid = buf.get_bytes(position + 1, scid_length)
    header_end = position + 1 + scid_length

    if version == 0:
        used = _version_negotiation(buf, pkt, tree, dcid, scid, header_end)
        return used, "Version Negotiation", connection
    types = PACKET_TYPES.get(version, PACKET_TYPES[V1])
    kind = types.get((first & 0x30) >> 4, "Unknown")
    from_client = connection is None or (str(pkt.net_src), pkt.src_port) == connection.client

    # Connection bookkeeping (first pass): the client's first Initial sets the keys
    if state is not None and stream is not None and kind == "Initial" and connection is None:
        connection = _Connection(len(state.connections), (str(pkt.net_src), pkt.src_port),
                                 version, dcid)
        state.connections[stream] = connection
        from_client = True
    if connection is not None:
        connection.cids.setdefault(from_client, scid)

    node = tree.add_protocol(PROTO, buf, 0, None, label="QUIC IETF")
    if connection is not None:
        node.add_generated(CONNECTION, connection.number)
    header = node.add_text(f"{kind}, ", 0, 1)
    header.add(HEADER_FORM, 0, 1)
    header.add(FIXED_BIT, 0, 1)
    header.add(LONG_TYPE, 0, 1, label=f"Packet Type: {kind} ({(first & 0x30) >> 4})")
    node.add(VERSION, 1, 4)
    node.add(DCIL, 5, 1)
    if dcid_length:
        node.add(DCID, 6, dcid_length)
    node.add(SCIL, 6 + dcid_length, 1)
    if scid_length:
        node.add(SCID, 7 + dcid_length, scid_length)
    header.label = kind
    info = kind
    if dcid:
        info += f", DCID={dcid.hex()}"
    if scid:
        info += f", SCID={scid.hex()}"

    if kind == "Retry":
        rest = buf.captured_length - header_end
        node.add(RETRY_TOKEN, header_end, max(rest - 16, 0))
        node.add(RETRY_TAG, header_end + max(rest - 16, 0), min(16, rest))
        if connection is not None and not from_client:  # the client starts again with new keys
            connection.original_dcid = scid
            connection.crypto.clear()
            connection.largest.clear()
        node.length = buf.captured_length
        return buf.captured_length, info, connection

    position = header_end
    if kind == "Initial":
        token_length, after = read_varint(buf, position)
        node.add(TOKEN_LENGTH, position, after - position, value=token_length)
        if token_length:
            node.add(TOKEN, after, token_length)
        position = after + token_length
    length, after = read_varint(buf, position)
    node.add(LENGTH, position, after - position, value=length)
    pn_offset = after
    end = pn_offset + length
    node.length = min(end, buf.captured_length)
    node.add_generated(PACKET_LENGTH, end)
    if end > buf.captured_length:
        node.add_expert(Severity.WARNING, f"Packet runs past the end of the datagram "
                        f"(length {length})")
        end = buf.captured_length

    if kind != "Initial":
        node.add(PROTECTED, pn_offset, end - pn_offset)
        return end, info, connection
    info = _initial(buf, pkt, node, header, state, connection, from_client, pn_offset, end,
                    index, info)
    return end, info, connection


def _initial(buf, pkt, node, header, state, connection, from_client, pn_offset, end, index,
             info) -> str:
    """Decrypt an Initial packet and show its frames. Returns the Info text."""
    keys = connection.keys(from_client) if connection is not None else None
    problem = None
    if connection is None or connection.failed:
        problem = "Can't decrypt: the connection's first Initial packet wasn't captured"
    elif keys is None:
        problem = f"Can't decrypt QUIC version 0x{connection.version:08x} (unknown keys)"
    if problem is not None:
        node.add(PROTECTED, pn_offset, end - pn_offset)
        node.add_expert(Severity.NOTE, problem)
        return info
    key = (pkt.frame.number, index)
    view = state.packets.get(key)
    first_pass = view is None
    packet = buf.get_bytes(0, end)
    largest = connection.largest.get(from_client, -1)
    if view is not None and view.number is not None:
        largest = view.number - 1  # decode exactly as the first time
    try:
        first, number, pn_length, plaintext = unprotect(packet, pn_offset, keys, largest)
    except CryptoUnavailable:
        node.add(PROTECTED, pn_offset, end - pn_offset)
        node.add_expert(Severity.NOTE, "Install the 'crypto' extra to decrypt QUIC Initial "
                        "packets (pip install -e .[crypto])")
        return info
    except Exception:
        node.add(PROTECTED, pn_offset, end - pn_offset)
        if first_pass:
            state.packets[key] = _PacketView(None, b"")
            if not connection.largest:  # its very first packet: these keys are wrong
                connection.failed = True
        node.add_expert(Severity.WARNING, "Initial packet decryption failed")
        return info

    header.add(LONG_RESERVED, 0, 1, value=(first & 0x0C) >> 2)
    header.add(PN_LENGTH, 0, 1, value=first & 0x03,
               label=f"Packet Number Length: {pn_length} bytes ({first & 0x03})")
    node.add(PACKET_NUMBER, pn_offset, pn_length, value=number)
    decrypted = pkt.add_source(plaintext, f"Decrypted QUIC ({len(plaintext)} bytes)")
    node.add(PAYLOAD, pn_offset + pn_length, end - pn_offset - pn_length,
             label=f"Payload ({end - pn_offset - pn_length} bytes, decrypted below)")
    crypto = connection.crypto.setdefault(from_client, _Crypto())
    names = _frames(decrypted, node, crypto if first_pass else None)
    if first_pass:
        connection.largest[from_client] = max(largest, number)
        messages = crypto.complete_messages()
        if state.kept + len(messages) > MAX_KEPT:
            messages = b""
        state.kept += len(messages)
        view = state.packets[key] = _PacketView(number, messages)
    text = f"{info}, PKN: {number}"
    if names:
        text += ", " + ", ".join(dict.fromkeys(names))
    if view.handshake:
        handshake = _handshake(pkt, node, view.handshake)
        if handshake:
            text += ", " + ", ".join(handshake)
    return text


def _handshake(pkt, node, data: bytes) -> list[str]:
    """TLS handshake messages completed by this packet's CRYPTO frames."""
    joined = pkt.add_source(data, f"Reassembled CRYPTO data ({len(data)} bytes)")
    tls_node = node.add_protocol(tls.PROTO, joined, 0, len(data))
    if "tls" not in pkt.layers:
        pkt.layers.append("tls")
    ctx = tls.Context(quic=True)
    names = []
    position = 0
    try:
        while position + 4 <= len(data):
            names.append(tls.handshake_message(joined, position, pkt, tls_node, ctx))
            position += 4 + joined.u24(position + 1)
    except DissectionError as exc:
        tls_node.add_expert(Severity.ERROR, f"Malformed Packet: TLS: {exc}")
    return names


def _frames(buf, node, crypto: _Crypto | None) -> list[str]:
    """Decode the frames of a decrypted payload. CRYPTO data goes to ``crypto`` (first
    pass only). Returns the frame names, for the Info column."""
    names = []
    position = 0
    size = buf.captured_length
    while position < size:
        start = position
        kind, position = read_varint(buf, position)
        name = FRAME_TYPES.get(kind, f"Unknown frame 0x{kind:x}")
        if kind == 0x00:
            while position < size and buf.u8(position) == 0:
                position += 1
            frame = node.add(FRAME, start, position - start, buffer=buf, value=None,
                             label=f"PADDING Length: {position - start}")
            frame.add(FRAME_TYPE, start, 1)
            frame.add_generated(PADDING_LENGTH, position - start)
            names.append(name)
            continue
        frame = node.add(FRAME, start, 0, buffer=buf, value=None, label=name)
        frame.add(FRAME_TYPE, start, position - start, value=kind)
        if kind == 0x01 or kind == 0x1E:
            pass
        elif kind in (0x02, 0x03):
            position = _ack(buf, frame, position, ecn=kind == 0x03)
        elif kind == 0x06:
            offset, after = _varint_field(buf, frame, CRYPTO_OFFSET, position)
            length, after = _varint_field(buf, frame, CRYPTO_LENGTH, after)
            frame.add(CRYPTO_DATA, after, length)
            frame.label = f"CRYPTO Offset: {offset}, Length: {length}"
            if crypto is not None:
                crypto.add(offset, buf.get_bytes(after, length))
            position = after + length
        elif kind in (0x1C, 0x1D):
            error_field = CLOSE_ERROR if kind == 0x1C else CLOSE_APP_ERROR
            error, position = _varint_field(buf, frame, error_field, position)
            if kind == 0x1C:
                _, position = _varint_field(buf, frame, CLOSE_FRAME, position)
            reason_length, position = _varint_field(buf, frame, CLOSE_REASON_LENGTH, position)
            reason = buf.get_bytes(position, reason_length).decode("utf-8", "replace")
            frame.add(CLOSE_REASON, position, reason_length, value=reason)
            position += reason_length
            frame.label = f"{name} Error code: " + (
                TRANSPORT_ERRORS.get(error, hex(error)) if kind == 0x1C else hex(error))
            frame.add_expert(Severity.WARNING, f"Connection closed: {frame.label[len(name) + 1:]}"
                             + (f" ({reason})" if reason else ""))
        else:  # not expected in an Initial packet: stop here
            frame.label = name
            node.add(UNKNOWN_FRAMES, start, size - start, buffer=buf)
            names.append(name)
            break
        frame.length = position - start
        names.append(name)
    return names


def _ack(buf, frame, position, *, ecn: bool) -> int:
    largest, position = _varint_field(buf, frame, ACK_LARGEST, position)
    _, position = _varint_field(buf, frame, ACK_DELAY, position)
    count, position = _varint_field(buf, frame, ACK_RANGES, position)
    _, position = _varint_field(buf, frame, ACK_FIRST, position)
    for _ in range(min(count, 256)):
        _, position = _varint_field(buf, frame, ACK_GAP, position)
        _, position = _varint_field(buf, frame, ACK_RANGE, position)
    if ecn:
        for _ in range(3):
            _, position = read_varint(buf, position)
    frame.label = f"ACK Largest Acknowledged: {largest}"
    return position


def _varint_field(buf, node, f, position) -> tuple[int, int]:
    value, after = read_varint(buf, position)
    node.add(f, position, after - position, value=value)
    return value, after


def _version_negotiation(buf, pkt, tree, dcid, scid, position) -> int:
    node = tree.add_protocol(PROTO, buf, 0, None, label="QUIC IETF")
    node.add(HEADER_FORM, 0, 1)
    node.add(VERSION, 1, 4)
    node.add(DCIL, 5, 1)
    if dcid:
        node.add(DCID, 6, len(dcid))
    node.add(SCIL, 6 + len(dcid), 1)
    if scid:
        node.add(SCID, 7 + len(dcid), len(scid))
    while position + 4 <= buf.captured_length:
        node.add(SUPPORTED_VERSION, position, 4)
        position += 4
    return buf.captured_length


def _short_packet(buf, pkt, tree, connection) -> tuple[int, str]:
    """A 1-RTT packet: its Destination CID length is only known from the connection."""
    size = buf.captured_length
    node = tree.add_protocol(PROTO, buf, 0, size, label="QUIC IETF")
    if connection is not None:
        node.add_generated(CONNECTION, connection.number)
    header = node.add_text("Short Header", 0, 1)
    header.add(HEADER_FORM, 0, 1)
    header.add(FIXED_BIT, 0, 1)
    header.add(SPIN_BIT, 0, 1)
    info = "Protected Payload (KP0)"
    position = 1
    if connection is not None:
        from_client = (str(pkt.net_src), pkt.src_port) == connection.client
        dcid = connection.cids.get(not from_client)
        if dcid is not None and 1 + len(dcid) <= size:
            if dcid:
                node.add(DCID, 1, len(dcid))
                info += f", DCID={dcid.hex()}"
            position = 1 + len(dcid)
    node.add(PROTECTED, position, size - position)
    return size, info


def _heuristic(buf, pkt) -> bool:
    if buf.captured_length < 7:
        return False
    first = buf.u8(0)
    stream = pkt.data.get("udp.stream")
    state = pkt.state.get("quic")
    if not first & 0x80:  # short header: only on a connection already seen
        return bool(first & 0x40) and state is not None and stream in state.connections
    version = buf.u32(1)
    known = version in (V1, V2) or version >> 8 == 0xFF0000
    return bool(first & 0x40) and known and buf.u8(5) <= 20


R.register("udp.port", 443, "quic")
R.heuristic("udp", "quic", _heuristic)
