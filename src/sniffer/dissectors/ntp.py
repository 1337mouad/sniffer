"""NTP (RFC 5905): the time a client asks for and a server gives.

A server's reply copies the client's transmit timestamp into its origin timestamp, which
is how a request and its response are paired up (and the round trip measured).
"""

from __future__ import annotations

import struct
from ipaddress import IPv4Address

from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY

R = REGISTRY
NTP_UNIX_OFFSET = 2_208_988_800  # seconds from 1900 (NTP's era 0) to 1970

LEAP = {0: "no warning", 1: "last minute of the day has 61 seconds",
        2: "last minute of the day has 59 seconds", 3: "unknown (clock unsynchronized)"}
MODES = {0: "reserved", 1: "symmetric active", 2: "symmetric passive", 3: "client",
         4: "server", 5: "broadcast", 6: "reserved for NTP control message",
         7: "reserved for private use"}

PROTO = protocol("ntp", "Network Time Protocol", "NTP")
FLAGS = field("ntp.flags", "Flags", base=Base.HEX)
LI = field("ntp.flags.li", "Leap Indicator", bitmask=0xC0, strings=LEAP)
VN = field("ntp.flags.vn", "Version number", bitmask=0x38)
MODE = field("ntp.flags.mode", "Mode", bitmask=0x07, strings=MODES)
STRATUM = field("ntp.stratum", "Peer Clock Stratum")
POLL = field("ntp.ppoll", "Peer Polling Interval", FieldType.INT)
PRECISION = field("ntp.precision", "Peer Clock Precision", FieldType.INT)
ROOT_DELAY = field("ntp.rootdelay", "Root Delay", FieldType.STRING)
ROOT_DISPERSION = field("ntp.rootdispersion", "Root Dispersion", FieldType.STRING)
REFID = field("ntp.refid", "Reference ID", FieldType.STRING)
REFTIME = field("ntp.reftime", "Reference Timestamp", FieldType.ABSOLUTE_TIME)
ORIGIN = field("ntp.org", "Origin Timestamp", FieldType.ABSOLUTE_TIME)
RECEIVE = field("ntp.rec", "Receive Timestamp", FieldType.ABSOLUTE_TIME)
TRANSMIT = field("ntp.xmt", "Transmit Timestamp", FieldType.ABSOLUTE_TIME)
EXTENSION = field("ntp.ext", "Extension fields and MAC", FieldType.BYTES)
REQUEST_IN = field("ntp.request_in", "Request In")
RESPONSE_IN = field("ntp.response_in", "Response In")
DELTA = field("ntp.delta_time", "Delta Time", FieldType.RELATIVE_TIME)
CONTROL = field("ntp.ctrl", "Control or private message", FieldType.BYTES)


def ntp_time_ns(raw: int) -> int:
    """A 64-bit NTP timestamp (seconds since 1900, 32-bit fraction) as Unix nanoseconds."""
    seconds, fraction = raw >> 32, raw & 0xFFFFFFFF
    if seconds < 0x80000000:  # era 1 starts in 2036
        seconds += 1 << 32
    return (seconds - NTP_UNIX_OFFSET) * 1_000_000_000 + (fraction * 1_000_000_000 >> 32)


def _short_format(raw: int) -> str:
    """NTP short format: 16.16 fixed-point seconds."""
    return f"{raw / 65536:.6f} seconds"


class _Pairs:
    def __init__(self) -> None:
        self.requests: dict[int, tuple[int, int]] = {}  # transmit timestamp -> frame, time
        self.responses: dict[int, tuple[int, int]] = {}  # request frame -> reply frame, delta
        self.replies: dict[int, tuple[int, int]] = {}  # reply frame -> request frame, delta


@R.dissector(PROTO)
def dissect_ntp(buf, pkt, tree):
    flags = buf.u8(0)
    version, mode = (flags >> 3) & 0x07, flags & 0x07
    node = tree.add_protocol(PROTO, buf)
    node.label = f"Network Time Protocol (NTP Version {version}, {MODES.get(mode, mode)})"
    flag_node = node.add(FLAGS, 0, 1, label=f"Flags: 0x{flags:02x}, Leap Indicator: "
                         f"{LEAP[flags >> 6]}, Version number: NTP Version {version}, "
                         f"Mode: {MODES.get(mode, mode)}")
    for f in (LI, VN, MODE):
        flag_node.add(f, 0, 1)
    pkt.columns.set(protocol="NTP", info=f"NTP Version {version}, {MODES.get(mode, mode)}")
    if mode in (6, 7):  # control and private messages have another layout
        node.add(CONTROL, 1, buf.captured_length - 1)
        return None

    stratum = node.add(STRATUM, 1, 1).value
    poll = struct.unpack(">b", buf.get_bytes(2, 1))[0]
    node.add(POLL, 2, 1, value=poll, label=f"Peer Polling Interval: {poll} ({2 ** poll:g} "
             "seconds)")
    precision = struct.unpack(">b", buf.get_bytes(3, 1))[0]
    node.add(PRECISION, 3, 1, value=precision,
             label=f"Peer Clock Precision: {2.0 ** precision:.9f} seconds")
    node.add(ROOT_DELAY, 4, 4, value=_short_format(buf.u32(4)))
    node.add(ROOT_DISPERSION, 8, 4, value=_short_format(buf.u32(8)))
    raw_ref = buf.get_bytes(12, 4)
    if stratum <= 1:  # a primary server names its clock: "GPS", "PPS", "ATOM"...
        refid = raw_ref.rstrip(b"\x00").decode("ascii", "replace")
    else:
        refid = str(IPv4Address(raw_ref))
    node.add(REFID, 12, 4, value=refid)
    stamps = {}
    for f, offset in ((REFTIME, 16), (ORIGIN, 24), (RECEIVE, 32), (TRANSMIT, 40)):
        raw = buf.u64(offset)
        stamps[f] = raw
        if raw == 0:
            node.add(f, offset, 8, value=0, label=f"{f.name}: (0) NULL")
        else:
            node.add(f, offset, 8, value=ntp_time_ns(raw))
    if buf.captured_length > 48:
        node.add(EXTENSION, 48, buf.captured_length - 48)

    if not pkt.in_error_packet:
        _pair(pkt, node, mode, stamps)
    return None


def _pair(pkt, node, mode: int, stamps) -> None:
    pairs = pkt.state.setdefault("ntp", _Pairs())
    number, now = pkt.frame.number, pkt.frame.timestamp_ns
    if mode == 3:  # a client request
        if stamps[TRANSMIT]:
            pairs.requests.setdefault(stamps[TRANSMIT], (number, now))
        reply = pairs.responses.get(number)
        if reply:
            node.add_generated(RESPONSE_IN, reply[0])
    elif mode == 4:  # a server reply
        found = pairs.replies.get(number)
        if found is None and stamps[ORIGIN] in pairs.requests:
            request, then = pairs.requests[stamps[ORIGIN]]
            found = pairs.replies[number] = (request, now - then)
            pairs.responses[request] = (number, now - then)
        if found:
            node.add_generated(REQUEST_IN, found[0])
            node.add_generated(DELTA, found[1])


R.register("udp.port", 123, "ntp")
