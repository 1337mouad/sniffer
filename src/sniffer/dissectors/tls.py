"""TLS / SSL (RFC 8446, RFC 5246): records, handshake messages, certificates, and the
JA3 / JA4 client fingerprints.

Over TCP, the TCP layer first puts each record back together (``record_length``), so a
record spread over several segments is dissected once, whole. A handshake message bigger
than a record (a long certificate chain) is joined across records here.

Everything after the handshake is encrypted and shown as Application Data. In TLS 1.2,
handshake messages and alerts sent after Change Cipher Spec are encrypted too. The
handshake parser is shared with QUIC, which carries the same messages in CRYPTO frames.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import UTC, datetime

from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Severity
from sniffer.dissectors.tls_constants import (
    ALERT_DESCRIPTIONS,
    ALERT_LEVELS,
    CERT_COMPRESSION,
    CIPHER_SUITES,
    CONTENT_TYPES,
    EC_POINT_FORMATS,
    EXTENSIONS,
    GROUPS,
    HANDSHAKE_TYPES,
    HELLO_RETRY_RANDOM,
    PSK_MODES,
    QUIC_PARAMETERS,
    QUIC_VARINT_PARAMETERS,
    SERVER_NAME_TYPES,
    SHORT_VERSIONS,
    SIGNATURE_ALGORITHMS,
    VERSIONS,
    is_grease,
    with_grease,
)

R = REGISTRY
MAX_RECORD = 16384 + 2048  # the largest record TLS allows (with expansion)
MAX_KEPT_HANDSHAKE = 32 << 20  # bytes of joined handshake messages kept for revisits

PROTO = protocol("tls", "Transport Layer Security", "TLS")
RECORD = field("tls.record", "Record Layer", FieldType.NONE)
CONTENT_TYPE = field("tls.record.content_type", "Content Type", strings=CONTENT_TYPES)
RECORD_VERSION = field("tls.record.version", "Version", base=Base.HEX,
                       strings=with_grease(VERSIONS))
RECORD_LENGTH = field("tls.record.length", "Length")
CCS = field("tls.change_cipher_spec", "Change Cipher Spec Message", FieldType.NONE)
ALERT = field("tls.alert_message", "Alert Message", FieldType.NONE)
ALERT_LEVEL = field("tls.alert_message.level", "Level", strings=ALERT_LEVELS)
ALERT_DESC = field("tls.alert_message.desc", "Description", strings=ALERT_DESCRIPTIONS)
APP_DATA = field("tls.app_data", "Encrypted Application Data", FieldType.BYTES)
APP_PROTO = field("tls.app_data_proto", "Application Data Protocol", FieldType.STRING)
HEARTBEAT = field("tls.heartbeat_message", "Heartbeat Message", FieldType.BYTES)
ENCRYPTED_HANDSHAKE = field("tls.handshake.encrypted", "Encrypted Handshake Message",
                            FieldType.BYTES)
FRAGMENT = field("tls.handshake.fragment", "Handshake message fragment", FieldType.BYTES)
UNKNOWN_RECORD = field("tls.ignored_unknown_record", "Ignored Unknown Record", FieldType.BYTES)

HANDSHAKE = field("tls.handshake", "Handshake Protocol", FieldType.NONE)
HS_TYPE = field("tls.handshake.type", "Handshake Type", strings=HANDSHAKE_TYPES)
HS_LENGTH = field("tls.handshake.length", "Length")
HS_VERSION = field("tls.handshake.version", "Version", base=Base.HEX,
                   strings=with_grease(VERSIONS))
RANDOM = field("tls.handshake.random", "Random", FieldType.BYTES)
SESSION_ID_LEN = field("tls.handshake.session_id_length", "Session ID Length")
SESSION_ID = field("tls.handshake.session_id", "Session ID", FieldType.BYTES)
CIPHER_SUITES_LEN = field("tls.handshake.cipher_suites_length", "Cipher Suites Length")
CIPHER_SUITE = field("tls.handshake.ciphersuite", "Cipher Suite", base=Base.HEX,
                     strings=with_grease(CIPHER_SUITES))
COMP_METHODS_LEN = field("tls.handshake.comp_methods_length", "Compression Methods Length")
COMP_METHOD = field("tls.handshake.comp_method", "Compression Method",
                    strings={0: "null", 1: "DEFLATE"})
EXTENSIONS_LEN = field("tls.handshake.extensions_length", "Extensions Length")
EXT_TYPE = field("tls.handshake.extension.type", "Type", strings=with_grease(EXTENSIONS))
EXT_LEN = field("tls.handshake.extension.len", "Length")
EXT_DATA = field("tls.handshake.extension.data", "Data", FieldType.BYTES)
SNI_LIST_LEN = field("tls.handshake.extensions_server_name_list_len",
                     "Server Name list length")
SNI_TYPE = field("tls.handshake.extensions_server_name_type", "Server Name Type",
                 strings=SERVER_NAME_TYPES)
SNI_LEN = field("tls.handshake.extensions_server_name_len", "Server Name length")
SNI = field("tls.handshake.extensions_server_name", "Server Name", FieldType.STRING)
ALPN_LEN = field("tls.handshake.extensions_alpn_len", "ALPN Extension Length")
ALPN_STR_LEN = field("tls.handshake.extensions_alpn_str_len", "ALPN string length")
ALPN = field("tls.handshake.extensions_alpn_str", "ALPN Next Protocol", FieldType.STRING)
VERSIONS_LEN = field("tls.handshake.extensions.supported_versions_len",
                     "Supported Versions length")
SUPPORTED_VERSION = field("tls.handshake.extensions.supported_version", "Supported Version",
                          base=Base.HEX, strings=with_grease(VERSIONS))
GROUPS_LEN = field("tls.handshake.extensions_supported_groups_length",
                   "Supported Groups List Length")
GROUP = field("tls.handshake.extensions_supported_group", "Supported Group", base=Base.HEX,
              strings=with_grease(GROUPS))
POINT_FORMATS_LEN = field("tls.handshake.extensions_ec_point_formats_length",
                          "EC point formats Length")
POINT_FORMAT = field("tls.handshake.extensions_ec_point_format", "EC point format",
                     strings=EC_POINT_FORMATS)
SIG_ALGS_LEN = field("tls.handshake.sig_hash_alg_len", "Signature Hash Algorithms Length")
SIG_ALG = field("tls.handshake.sig_hash_alg", "Signature Algorithm", base=Base.HEX,
                strings=with_grease(SIGNATURE_ALGORITHMS))
KEY_SHARE_LEN = field("tls.handshake.extensions_key_share_client_length",
                      "Client Key Share Length")
KEY_SHARE_GROUP = field("tls.handshake.extensions_key_share_group", "Group", base=Base.HEX,
                        strings=with_grease(GROUPS))
KEY_EXCHANGE_LEN = field("tls.handshake.extensions_key_share_key_exchange_length",
                         "Key Exchange Length")
KEY_EXCHANGE = field("tls.handshake.extensions_key_share_key_exchange", "Key Exchange",
                     FieldType.BYTES)
PSK_MODES_LEN = field("tls.extension.psk_ke_modes_length", "PSK Key Exchange Modes Length")
PSK_MODE = field("tls.extension.psk_ke_mode", "PSK Key Exchange Mode", strings=PSK_MODES)
PADDING = field("tls.handshake.extensions_padding_data", "Padding Data", FieldType.BYTES)
RENEGOTIATION_LEN = field("tls.handshake.extensions_reneg_info_len",
                          "Renegotiation info extension length")
COMPRESS_LEN = field("tls.compress_certificate.algorithms_length", "Algorithms Length")
COMPRESS_ALG = field("tls.compress_certificate.algorithm", "Algorithm",
                     strings=CERT_COMPRESSION)
ALPS_LEN = field("tls.handshake.extensions_alps_len", "ALPS Extension Length")
ALPS = field("tls.handshake.extensions_alps_alpn_str", "Supported ALPN", FieldType.STRING)
QUIC_PARAM = field("tls.quic.parameter.type", "Type", strings=QUIC_PARAMETERS)
QUIC_PARAM_LEN = field("tls.quic.parameter.length", "Length")
QUIC_PARAM_VALUE = field("tls.quic.parameter.value", "Value")
QUIC_PARAM_DATA = field("tls.quic.parameter.data", "Value", FieldType.BYTES)

JA3_FULL = field("tls.handshake.ja3_full", "JA3 Fullstring", FieldType.STRING)
JA3 = field("tls.handshake.ja3", "JA3", FieldType.STRING)
JA3S_FULL = field("tls.handshake.ja3s_full", "JA3S Fullstring", FieldType.STRING)
JA3S = field("tls.handshake.ja3s", "JA3S", FieldType.STRING)
JA4 = field("tls.handshake.ja4", "JA4", FieldType.STRING)
JA4_R = field("tls.handshake.ja4_r", "JA4_r", FieldType.STRING)

CERT_CONTEXT_LEN = field("tls.handshake.certificate_request_context_length",
                         "Certificate Request Context Length")
CERTS_LEN = field("tls.handshake.certificates_length", "Certificates Length")
CERT_LEN = field("tls.handshake.certificate_length", "Certificate Length")
CERT = field("tls.handshake.certificate", "Certificate", FieldType.BYTES)
CERT_EXT_LEN = field("tls.handshake.certificate_extensions_length", "Extensions Length")
X509_SUBJECT = field("x509af.subject", "Subject", FieldType.STRING)
X509_ISSUER = field("x509af.issuer", "Issuer", FieldType.STRING)
X509_SERIAL = field("x509af.serialNumber", "Serial Number", FieldType.STRING)
X509_NOT_BEFORE = field("x509af.notBefore", "Not Before", FieldType.STRING)
X509_NOT_AFTER = field("x509af.notAfter", "Not After", FieldType.STRING)
X509_ALGORITHM = field("x509af.algorithm.id", "Signature Algorithm", FieldType.STRING)
X509_KEY = field("x509af.subjectPublicKeyInfo", "Public Key", FieldType.STRING)
X509_DNS_NAME = field("x509ce.dNSName", "dNSName", FieldType.STRING)

SERVER_CURVE_TYPE = field("tls.handshake.server_curve_type", "Curve Type",
                          strings={3: "named_curve"})
SERVER_CURVE = field("tls.handshake.server_named_curve", "Named Curve", base=Base.HEX,
                     strings=GROUPS)
SERVER_POINT_LEN = field("tls.handshake.server_point_len", "Pubkey Length")
SERVER_POINT = field("tls.handshake.server_point", "Pubkey", FieldType.BYTES)
SIG_LEN = field("tls.handshake.sig_len", "Signature Length")
SIGNATURE = field("tls.handshake.sig", "Signature", FieldType.BYTES)
CLIENT_POINT_LEN = field("tls.handshake.client_point_len", "Pubkey Length")
CLIENT_POINT = field("tls.handshake.client_point", "Pubkey", FieldType.BYTES)
EPMS_LEN = field("tls.handshake.epms_len", "Encrypted PreMaster length")
EPMS = field("tls.handshake.epms", "Encrypted PreMaster", FieldType.BYTES)
TICKET_LIFETIME = field("tls.handshake.session_ticket_lifetime_hint",
                        "Session Ticket Lifetime Hint", unit=" seconds")
TICKET_LEN = field("tls.handshake.session_ticket_length", "Session Ticket Length")
TICKET = field("tls.handshake.session_ticket", "Session Ticket", FieldType.BYTES)
VERIFY_DATA = field("tls.handshake.verify_data", "Verify Data", FieldType.BYTES)
HS_DATA = field("tls.handshake.data", "Handshake Data", FieldType.BYTES)


# --- record boundaries --------------------------------------------------------------------


def record_length(data) -> int | None:
    """For TCP reassembly: the length of the TLS record at the start of ``data``."""
    if not data:
        return None
    if data[0] not in CONTENT_TYPES:
        return 0
    if len(data) >= 2 and data[1] != 3:
        return 0
    if len(data) < 5:
        return None
    if data[2] > 4:
        return 0
    length = int.from_bytes(data[3:5])
    return 5 + length if length <= MAX_RECORD else 0


# --- state ------------------------------------------------------------------------------------


@dataclass(slots=True)
class Hello:
    """What a Client/Server Hello says, for fingerprints and the conversation."""

    version: int = 0
    ciphers: list[int] = dc_field(default_factory=list)
    extensions: list[int] = dc_field(default_factory=list)
    groups: list[int] = dc_field(default_factory=list)
    point_formats: list[int] = dc_field(default_factory=list)
    sig_algs: list[int] = dc_field(default_factory=list)
    alpn: list[str] = dc_field(default_factory=list)
    supported_versions: list[int] = dc_field(default_factory=list)
    sni: str = ""
    retry: bool = False  # a Hello Retry Request


@dataclass(slots=True)
class Conversation:
    version: int | None = None  # negotiated, from the Server Hello
    alpn: str = ""
    sni: str = ""
    ccs: set = dc_field(default_factory=set)  # sides that sent Change Cipher Spec


@dataclass(slots=True)
class _Plan:
    """How a handshake record's bytes split into messages (worked out on the first pass)."""

    continued: int = 0  # leading bytes that continue a message from an earlier record
    head: bytes | None = None  # that message, when it completes in this record
    head_dropped: bool = False  # ...but it wasn't kept in memory
    tail_from: int | None = None  # where a message continued in a later record starts


@dataclass(slots=True)
class _Record:
    version: int  # shown in the label and Protocol column
    encrypted: bool
    plan: _Plan | None = None


class TlsState:
    def __init__(self) -> None:
        self.conversations: dict[int, Conversation] = {}
        self.records: dict[tuple[int, int], _Record] = {}
        self.pending: dict[tuple, bytearray] = {}  # side -> start of a split message
        self.kept = 0


@dataclass(slots=True)
class Context:
    """Where handshake messages come from: a TLS record, or QUIC CRYPTO frames."""

    quic: bool = False
    conversation: Conversation | None = None
    side: tuple | None = None
    offered: int = 0  # a Client Hello's highest version (what its row shows)

    @property
    def version(self) -> int | None:
        return self.conversation.version if self.conversation else None


# --- records ----------------------------------------------------------------------------------


@R.dissector(PROTO, pdu_length=record_length)
def dissect_tls(buf, pkt, tree):
    analysis = pkt.data.get("tcp.analysis")
    state = conversation = side = None
    if analysis is not None and not pkt.in_error_packet:
        state = pkt.state.setdefault("tls", TlsState())
        conversation = state.conversations.setdefault(analysis.stream, Conversation())
        side = (analysis.stream, str(pkt.net_src), pkt.src_port)
    node = _tls_node(tree, buf)
    infos = []
    position = 0
    size = buf.captured_length
    while position < size:
        head = buf.get_bytes(position, min(5, size - position))
        length = record_length(head)
        if length is not None and length <= 0:
            rest = size - position
            node.add(UNKNOWN_RECORD, position, rest, buffer=buf,
                     label=f"Ignored Unknown Record ({rest} bytes)")
            infos.append("Ignored Unknown Record")
            position = size
            break
        if length is None or position + length > size:
            rest = size - position
            node.add(FRAGMENT, position, rest, buffer=buf,
                     label=f"TLS record incomplete ({rest} bytes here)")
            infos.append("Continuation Data")
            position = size
            break
        ordinal = pkt.data["tls.ordinal"] = pkt.data.get("tls.ordinal", 0) + 1
        infos.append(_record(buf.subset(position, length), pkt, node, state, conversation, side,
                             (pkt.frame.number, ordinal)))
        position += length
    node.length = max(node.length, buf.absolute(position) - node.absolute_offset)
    if not pkt.columns.protocol.startswith(("TLS", "SSL")):
        pkt.columns.set(protocol="TLS")
    pkt.columns.set(info=", ".join(infos))
    return position


def _tls_node(tree, buf):
    """Records of one segment go under one "Transport Layer Security" item."""
    if tree.children:
        last = tree.children[-1]
        if last.field is PROTO and last.buffer is not None and last.buffer.data is buf.data:
            return last
    return tree.add_protocol(PROTO, buf, 0, 0)


def _record(buf, pkt, parent, state, conversation, side, key) -> str:
    ctype = buf.u8(0)
    record_version = buf.u16(1)
    length = buf.u16(3)
    view = state.records.get(key) if state else None
    first_pass = view is None
    if first_pass:
        encrypted = ctype in (21, 22) and conversation is not None and side in conversation.ccs
        view = _Record(0, encrypted)
        if state is not None and ctype != 23:  # application data needs nothing remembered
            state.records[key] = view
    record = parent.add(RECORD, 0, 5 + length, buffer=buf, value=None)
    record.add(CONTENT_TYPE, 0, 1)
    record.add(RECORD_VERSION, 1, 2)
    record.add(RECORD_LENGTH, 3, 2)
    body = 5
    ctx = Context(conversation=conversation, side=side)
    if ctype == 22 and not view.encrypted:
        names, label = _handshake_record(buf, pkt, record, state, view, ctx, length)
        info = ", ".join(names) if names else "Handshake Fragment"
    elif ctype == 22:
        record.add(ENCRYPTED_HANDSHAKE, body, length,
                   label=f"Handshake Protocol: Encrypted Handshake Message ({length} bytes)")
        label = info = "Encrypted Handshake Message"
        label = f"Handshake Protocol: {label}"
    elif ctype == 20:
        record.add(CCS, body, length, value=None, label="Change Cipher Spec Message")
        label, info = "Change Cipher Spec Protocol: Change Cipher Spec", "Change Cipher Spec"
        if conversation is not None:  # what this side sends next is encrypted
            conversation.ccs.add(side)
    elif ctype == 21 and not view.encrypted and length == 2:
        alert = record.add(ALERT, body, 2, value=None, label="Alert Message")
        level = alert.add(ALERT_LEVEL, body, 1).value
        description = alert.add(ALERT_DESC, body + 1, 1).value
        text = (f"Level: {ALERT_LEVELS.get(level, level)}, "
                f"Description: {ALERT_DESCRIPTIONS.get(description, description)}")
        label, info = f"Alert ({text})", f"Alert ({text})"
        if level == 2:
            record.add_expert(Severity.WARNING, f"TLS fatal alert: "
                              f"{ALERT_DESCRIPTIONS.get(description, description)}", body, 2)
    elif ctype == 21:
        record.add(ALERT, body, length, value=None, label="Alert Message: Encrypted Alert")
        label = info = "Encrypted Alert"
    elif ctype == 23:
        record.add(APP_DATA, body, length)
        protocol_name = conversation.alpn if conversation and conversation.alpn else ""
        if protocol_name:
            record.add_generated(APP_PROTO, protocol_name)
        label = f"Application Data Protocol: {protocol_name or 'Application Data'}"
        info = "Application Data"
    else:
        record.add(HEARTBEAT, body, length)
        label = info = "Heartbeat"
    if first_pass:  # the version shown is decided once, so a revisit looks the same
        negotiated = conversation.version if conversation is not None else None
        view.version = ctx.offered or negotiated or record_version
    version_name = SHORT_VERSIONS.get(view.version, "TLS")
    record.label = f"{version_name} Record Layer: {label}"
    pkt.columns.set(protocol=version_name)
    return info


def _handshake_record(buf, pkt, record, state, view: _Record, ctx: Context, length):
    """Handshake messages in one record (and pieces of messages split across records)."""
    fragment = buf.subset(5, length)
    plan = view.plan
    if plan is None:
        plan = _plan(fragment, state, ctx.side)
        if state is not None:
            view.plan = plan
    names: list[str] = []
    position = 0
    if plan.continued:
        record.add(FRAGMENT, 5, plan.continued,
                   label=f"Handshake message fragment ({plan.continued} bytes)")
        position = plan.continued
        if plan.head is not None:
            joined = pkt.add_source(plan.head,
                                    f"Reassembled Handshake Message ({len(plan.head)} bytes)")
            names.append(handshake_message(joined, 0, pkt, record, ctx))
        elif plan.head_dropped:
            record.add_text("[Reassembled handshake message: no longer in memory]")
    end = length if plan.tail_from is None else plan.tail_from
    while position + 4 <= end:
        message_length = fragment.u24(position + 1)
        if position + 4 + message_length > end:
            break
        names.append(handshake_message(fragment, position, pkt, record, ctx))
        position += 4 + message_length
    if plan.tail_from is not None and plan.tail_from < length:
        rest = length - plan.tail_from
        record.add(FRAGMENT, 5 + plan.tail_from, rest,
                   label=f"Handshake message fragment ({rest} bytes, continued in a later "
                   "record)")
    if len(names) == 1:
        label = f"Handshake Protocol: {names[0].split(' (')[0]}"
    elif names:
        label = "Handshake Protocol: Multiple Handshake Messages"
    else:
        label = "Handshake Protocol: Fragment"
    return names, label


def _plan(fragment, state, side) -> _Plan:
    data = fragment.get_bytes(0, fragment.captured_length)
    plan = _Plan()
    position = 0
    pending = state.pending.pop(side, None) if state is not None else None
    if pending is not None:
        joined = pending + data
        if len(joined) >= 4 and 4 + int.from_bytes(joined[1:4]) <= len(joined):
            need = 4 + int.from_bytes(joined[1:4])
            plan.continued = need - len(pending)
            if state.kept + need <= MAX_KEPT_HANDSHAKE:
                plan.head = bytes(joined[:need])
                state.kept += need
            else:
                plan.head_dropped = True
            position = plan.continued
        else:  # still not complete: all of this record continues it
            state.pending[side] = joined
            plan.continued = len(data)
            return plan
    while position + 4 <= len(data):
        need = 4 + int.from_bytes(data[position + 1 : position + 4])
        if position + need > len(data):
            break
        position += need
    if position < len(data):
        plan.tail_from = position
        if state is not None:
            state.pending[side] = bytearray(data[position:])
    return plan


# --- handshake messages (shared with QUIC) ------------------------------------------------


def handshake_message(buf, offset, pkt, parent, ctx: Context) -> str:
    """One handshake message at ``offset`` of ``buf``; returns its Info text."""
    htype = buf.u8(offset)
    length = buf.u24(offset + 1)
    name = HANDSHAKE_TYPES.get(htype, f"Unknown Handshake Message ({htype})")
    node = parent.add(HANDSHAKE, offset, 4 + length, buffer=buf, value=None,
                      label=f"Handshake Protocol: {name}")
    node.add(HS_TYPE, offset, 1)
    node.add(HS_LENGTH, offset + 1, 3)
    start, end = offset + 4, offset + 4 + length
    parser = _PARSERS.get(htype)
    if parser is not None:
        info = parser(buf, start, end, pkt, node, ctx)
        if info:
            node.label = f"Handshake Protocol: {info.split(' (SNI=')[0]}"
            return info
    elif length:
        node.add(HS_DATA, start, length)
    return name


def _client_hello(buf, start, end, pkt, node, ctx: Context) -> str:
    hello = Hello()
    position = _hello_start(buf, start, node, hello)
    suites_length = node.add(CIPHER_SUITES_LEN, position, 2).value
    position += 2
    suites = node.add_text(f"Cipher Suites ({suites_length // 2} suites)", position,
                           suites_length)
    for offset in range(position, position + suites_length - 1, 2):
        hello.ciphers.append(suites.add(CIPHER_SUITE, offset, 2).value)
    position += suites_length
    methods_length = node.add(COMP_METHODS_LEN, position, 1).value
    position += 1
    methods = node.add_text(f"Compression Methods ({methods_length} method"
                            f"{'s' if methods_length != 1 else ''})", position, methods_length)
    for offset in range(position, position + methods_length):
        methods.add(COMP_METHOD, offset, 1)
    position += methods_length
    if position + 2 <= end:
        _extensions(buf, position, end, node, hello, client=True)
    full, digest = ja3(hello)
    node.add_generated(JA3_FULL, full)
    node.add_generated(JA3, digest)
    fingerprint, raw = ja4(hello, "q" if ctx.quic else "t")
    node.add_generated(JA4, fingerprint)
    node.add_generated(JA4_R, raw)
    offered = [v for v in hello.supported_versions if not is_grease(v)]
    ctx.offered = max(offered) if offered else hello.version
    if ctx.conversation is not None and hello.sni:
        ctx.conversation.sni = hello.sni
    if hello.sni and not pkt.in_error_packet and pkt.net_dst is not None:
        pkt.state.setdefault("names", {}).setdefault(str(pkt.net_dst), hello.sni)
    return f"Client Hello (SNI={hello.sni})" if hello.sni else "Client Hello"


def _server_hello(buf, start, end, pkt, node, ctx: Context) -> str:
    hello = Hello()
    hello.retry = buf.get_bytes(start + 2, 32) == HELLO_RETRY_RANDOM
    position = _hello_start(buf, start, node, hello)
    cipher = node.add(CIPHER_SUITE, position, 2).value
    hello.ciphers.append(cipher)
    node.add(COMP_METHOD, position + 2, 1)
    position += 3
    if position + 2 <= end:
        _extensions(buf, position, end, node, hello, client=False)
    extensions = "-".join(str(e) for e in hello.extensions if not is_grease(e))
    full = f"{hello.version},{cipher},{extensions}"
    node.add_generated(JA3S_FULL, full)
    node.add_generated(JA3S, hashlib.md5(full.encode(), usedforsecurity=False).hexdigest())
    conversation = ctx.conversation
    if conversation is not None and not hello.retry:
        conversation.version = (hello.supported_versions[0] if hello.supported_versions
                                else hello.version)
        if hello.alpn:
            conversation.alpn = hello.alpn[0]
    return "Hello Retry Request" if hello.retry else "Server Hello"


def _hello_start(buf, position, node, hello: Hello) -> int:
    hello.version = node.add(HS_VERSION, position, 2).value
    node.add(RANDOM, position + 2, 32)
    position += 34
    session_length = node.add(SESSION_ID_LEN, position, 1).value
    position += 1
    if session_length:
        node.add(SESSION_ID, position, session_length)
    return position + session_length


def _certificate(buf, start, end, pkt, node, ctx: Context) -> str:
    tls13 = ctx.quic or ctx.version == 0x0304
    position = start
    if tls13:
        context_length = node.add(CERT_CONTEXT_LEN, position, 1).value
        position += 1 + context_length
    total = node.add(CERTS_LEN, position, 3).value
    position += 3
    stop = min(end, position + total)
    certificates = node.add_text(f"Certificates ({total} bytes)", position, total)
    count = 0
    while position + 3 <= stop:
        length = certificates.add(CERT_LEN, position, 3).value
        position += 3
        certificate = certificates.add(CERT, position, length,
                                       label=f"Certificate ({length} bytes)")
        _x509(certificate, buf, position, length, pkt)
        count += 1
        position += length
        if tls13 and position + 2 <= stop:
            extensions_length = certificates.add(CERT_EXT_LEN, position, 2).value
            position += 2 + extensions_length
    certificates.label = f"Certificates ({total} bytes, {count} certificate" \
                         f"{'s' if count != 1 else ''})"
    return "Certificate"


def _x509(node, buf, offset, length, pkt) -> None:
    try:
        from cryptography import x509
    except ImportError:
        node.add_text("Install the 'crypto' extra to decode certificates")
        return
    try:
        cert = x509.load_der_x509_certificate(buf.get_bytes(offset, length))
        subject = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()
        not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
    except Exception as exc:  # a broken certificate is the packet's problem, not ours
        node.add_expert(Severity.WARNING, f"Certificate can't be decoded: {exc}")
        return
    node.label = f"Certificate ({length} bytes): {subject}"
    node.add_generated(X509_SUBJECT, subject)
    node.add_generated(X509_ISSUER, issuer)
    node.add_generated(X509_SERIAL, format(cert.serial_number, "x"))
    node.add_generated(X509_NOT_BEFORE, not_before.isoformat())
    node.add_generated(X509_NOT_AFTER, not_after.isoformat())
    oid = cert.signature_algorithm_oid
    node.add_generated(X509_ALGORITHM, oid.dotted_string,
                       label=f"Signature Algorithm: {getattr(oid, '_name', '')} "
                       f"({oid.dotted_string})")
    try:
        key = cert.public_key()
        size = getattr(key, "key_size", None)
        node.add_generated(X509_KEY, f"{type(key).__name__.removeprefix('_')}"
                           + (f" {size} bits" if size else ""))
    except Exception:
        pass
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for name in names.value.get_values_for_type(x509.DNSName):
            node.add_generated(X509_DNS_NAME, name)
    except Exception:
        pass
    when = datetime.fromtimestamp(pkt.frame.timestamp_ns / 1e9, UTC)
    if when > not_after:
        node.add_expert(Severity.WARNING, f"Certificate expired on {not_after:%Y-%m-%d}")
    elif when < not_before:
        node.add_expert(Severity.WARNING, f"Certificate not valid before {not_before:%Y-%m-%d}")
    if subject == issuer:
        node.add_expert(Severity.NOTE, "Self-signed certificate")


def _server_key_exchange(buf, start, end, pkt, node, ctx) -> str:
    if end - start >= 4 and buf.u8(start) == 3:  # ECDHE with a named curve
        node.add(SERVER_CURVE_TYPE, start, 1)
        node.add(SERVER_CURVE, start + 1, 2)
        point_length = node.add(SERVER_POINT_LEN, start + 3, 1).value
        node.add(SERVER_POINT, start + 4, point_length)
        position = start + 4 + point_length
        if position + 4 <= end:
            node.add(SIG_ALG, position, 2)
            signature_length = node.add(SIG_LEN, position + 2, 2).value
            node.add(SIGNATURE, position + 4, min(signature_length, end - position - 4))
    elif end > start:
        node.add(HS_DATA, start, end - start)
    return "Server Key Exchange"


def _client_key_exchange(buf, start, end, pkt, node, ctx) -> str:
    length = end - start
    if length >= 1 and 1 + buf.u8(start) == length:
        node.add(CLIENT_POINT_LEN, start, 1)
        node.add(CLIENT_POINT, start + 1, length - 1)
    elif length >= 2 and 2 + buf.u16(start) == length:
        node.add(EPMS_LEN, start, 2)
        node.add(EPMS, start + 2, length - 2)
    elif length:
        node.add(HS_DATA, start, length)
    return "Client Key Exchange"


def _new_session_ticket(buf, start, end, pkt, node, ctx: Context) -> str:
    if ctx.version != 0x0304 and not ctx.quic and end - start >= 6:
        node.add(TICKET_LIFETIME, start, 4)
        ticket_length = node.add(TICKET_LEN, start + 4, 2).value
        node.add(TICKET, start + 6, min(ticket_length, end - start - 6))
    elif end > start:
        node.add(HS_DATA, start, end - start)
    return "New Session Ticket"


def _finished(buf, start, end, pkt, node, ctx) -> str:
    if end > start:
        node.add(VERIFY_DATA, start, end - start)
    return "Finished"


def _encrypted_extensions(buf, start, end, pkt, node, ctx) -> str:
    if end - start >= 2:
        _extensions(buf, start, end, node, Hello(), client=False)
    return "Encrypted Extensions"


_PARSERS = {
    1: _client_hello, 2: _server_hello, 4: _new_session_ticket, 8: _encrypted_extensions,
    11: _certificate, 12: _server_key_exchange, 16: _client_key_exchange, 20: _finished,
}


# --- extensions -----------------------------------------------------------------------------


def _extensions(buf, position, end, node, hello: Hello, *, client: bool) -> None:
    total = node.add(EXTENSIONS_LEN, position, 2).value
    position += 2
    stop = min(end, position + total)
    while position + 4 <= stop:
        etype = buf.u16(position)
        length = buf.u16(position + 2)
        name = EXT_TYPE.strings.get(etype, f"Unknown type {etype}")
        ext = node.add_text(f"Extension: {name} (len={length})", position, 4 + length)
        ext.add(EXT_TYPE, position, 2)
        ext.add(EXT_LEN, position + 2, 2)
        hello.extensions.append(etype)
        body = position + 4
        handler = _EXTENSION_PARSERS.get(etype)
        if handler is not None and length:
            handler(buf, body, min(body + length, stop), ext, hello, client)
        elif length:
            ext.add(EXT_DATA, body, length)
        position = body + length


def _ext_server_name(buf, position, end, ext, hello, client) -> None:
    list_length = ext.add(SNI_LIST_LEN, position, 2).value
    position += 2
    stop = min(end, position + list_length)
    while position + 3 <= stop:
        entry = ext.add_text("Server Name Indication extension", position, 0)
        entry.add(SNI_TYPE, position, 1)
        length = entry.add(SNI_LEN, position + 1, 2).value
        name = buf.get_bytes(position + 3, length).decode("ascii", "replace")
        entry.add(SNI, position + 3, length, value=name)
        entry.length = 3 + length
        hello.sni = hello.sni or name
        ext.label += f" name={name}"
        position += 3 + length


def _ext_alpn(buf, position, end, ext, hello, client) -> None:
    total = ext.add(ALPN_LEN, position, 2).value
    position += 2
    stop = min(end, position + total)
    protocols = ext.add_text("ALPN Protocol", position, stop - position)
    while position < stop:
        length = protocols.add(ALPN_STR_LEN, position, 1).value
        value = buf.get_bytes(position + 1, length).decode("ascii", "replace")
        protocols.add(ALPN, position + 1, length, value=value)
        hello.alpn.append(value)
        position += 1 + length


def _ext_supported_versions(buf, position, end, ext, hello, client) -> None:
    if not client:  # the server picks one
        hello.supported_versions.append(ext.add(SUPPORTED_VERSION, position, 2).value)
        return
    length = ext.add(VERSIONS_LEN, position, 1).value
    for offset in range(position + 1, min(end, position + 1 + length) - 1, 2):
        hello.supported_versions.append(ext.add(SUPPORTED_VERSION, offset, 2).value)


def _ext_groups(buf, position, end, ext, hello, client) -> None:
    length = ext.add(GROUPS_LEN, position, 2).value
    groups = ext.add_text(f"Supported Groups ({length // 2} groups)", position + 2, length)
    for offset in range(position + 2, min(end, position + 2 + length) - 1, 2):
        hello.groups.append(groups.add(GROUP, offset, 2).value)


def _ext_point_formats(buf, position, end, ext, hello, client) -> None:
    length = ext.add(POINT_FORMATS_LEN, position, 1).value
    formats = ext.add_text(f"Elliptic curves point formats ({length})", position + 1, length)
    for offset in range(position + 1, min(end, position + 1 + length)):
        hello.point_formats.append(formats.add(POINT_FORMAT, offset, 1).value)


def _ext_signature_algorithms(buf, position, end, ext, hello, client) -> None:
    length = ext.add(SIG_ALGS_LEN, position, 2).value
    algorithms = ext.add_text(f"Signature Hash Algorithms ({length // 2} algorithms)",
                              position + 2, length)
    for offset in range(position + 2, min(end, position + 2 + length) - 1, 2):
        hello.sig_algs.append(algorithms.add(SIG_ALG, offset, 2).value)


def _ext_key_share(buf, position, end, ext, hello, client) -> None:
    def entry(at: int) -> int:
        group = buf.u16(at)
        name = GROUPS.get(group, "Reserved (GREASE)" if is_grease(group) else f"0x{group:04x}")
        share = ext.add_text(f"Key Share Entry: Group: {name}", at, 2)
        share.add(KEY_SHARE_GROUP, at, 2)
        if at + 4 > end:  # a Hello Retry Request names only the group
            return at + 2
        length = share.add(KEY_EXCHANGE_LEN, at + 2, 2).value
        share.add(KEY_EXCHANGE, at + 4, length)
        share.length = 4 + length
        share.label += f", Key Exchange length: {length}"
        return at + 4 + length

    if not client:
        entry(position)
        return
    total = ext.add(KEY_SHARE_LEN, position, 2).value
    position += 2
    stop = min(end, position + total)
    while position + 2 <= stop:
        position = entry(position)


def _ext_psk_modes(buf, position, end, ext, hello, client) -> None:
    length = ext.add(PSK_MODES_LEN, position, 1).value
    for offset in range(position + 1, min(end, position + 1 + length)):
        ext.add(PSK_MODE, offset, 1)


def _ext_padding(buf, position, end, ext, hello, client) -> None:
    ext.add(PADDING, position, end - position)


def _ext_renegotiation(buf, position, end, ext, hello, client) -> None:
    ext.add(RENEGOTIATION_LEN, position, 1)


def _ext_compress_certificate(buf, position, end, ext, hello, client) -> None:
    length = ext.add(COMPRESS_LEN, position, 1).value
    for offset in range(position + 1, min(end, position + 1 + length) - 1, 2):
        ext.add(COMPRESS_ALG, offset, 2)


def _ext_alps(buf, position, end, ext, hello, client) -> None:
    if not client:
        ext.add(EXT_DATA, position, end - position)
        return
    total = ext.add(ALPS_LEN, position, 2).value
    position += 2
    stop = min(end, position + total)
    while position < stop:
        length = buf.u8(position)
        value = buf.get_bytes(position + 1, length).decode("ascii", "replace")
        ext.add(ALPS, position + 1, length, value=value)
        position += 1 + length


def _ext_quic_parameters(buf, position, end, ext, hello, client) -> None:
    while position < end:
        start = position
        kind, position = read_varint(buf, position)
        length, position = read_varint(buf, position)
        name = QUIC_PARAMETERS.get(kind, f"Unknown 0x{kind:x}")
        parameter = ext.add_text(f"Parameter: {name} (len={length})", start,
                                 position - start + length)
        parameter.add(QUIC_PARAM, start, 0, value=kind)
        parameter.add(QUIC_PARAM_LEN, start, 0, value=length)
        if kind in QUIC_VARINT_PARAMETERS and length:
            value, _ = read_varint(buf, position)
            parameter.add(QUIC_PARAM_VALUE, position, length, value=value)
            parameter.label += f" {value}"
        elif length:
            parameter.add(QUIC_PARAM_DATA, position, length)
        position += length


def _ext_encrypted_client_hello(buf, position, end, ext, hello, client) -> None:
    ext.add(EXT_DATA, position, end - position)
    if client:
        ext.add_expert(Severity.NOTE, "Encrypted Client Hello: the real server name is "
                       "encrypted; the SNI shown is the outer (public) name")


_EXTENSION_PARSERS = {
    0: _ext_server_name, 10: _ext_groups, 11: _ext_point_formats,
    13: _ext_signature_algorithms, 16: _ext_alpn, 21: _ext_padding,
    27: _ext_compress_certificate, 43: _ext_supported_versions, 45: _ext_psk_modes,
    51: _ext_key_share, 57: _ext_quic_parameters, 17513: _ext_alps, 17613: _ext_alps,
    65037: _ext_encrypted_client_hello, 65281: _ext_renegotiation,
}


def read_varint(buf, offset: int) -> tuple[int, int]:
    """A QUIC variable-length integer (RFC 9000 §16): returns (value, next offset)."""
    first = buf.u8(offset)
    length = 1 << (first >> 6)
    value = first & 0x3F
    for i in range(1, length):
        value = (value << 8) | buf.u8(offset + i)
    return value, offset + length


# --- fingerprints -----------------------------------------------------------------------------


def ja3(hello: Hello) -> tuple[str, str]:
    """JA3 (Salesforce): "version,ciphers,extensions,groups,point formats", and its MD5."""

    def join(values):
        return "-".join(str(v) for v in values if not is_grease(v))

    full = ",".join([str(hello.version), join(hello.ciphers), join(hello.extensions),
                     join(hello.groups), join(hello.point_formats)])
    return full, hashlib.md5(full.encode(), usedforsecurity=False).hexdigest()


JA4_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3",
                0x0002: "s2", 0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3"}


def ja4(hello: Hello, transport: str = "t") -> tuple[str, str]:
    """JA4 (FoxIO) and its raw form JA4_r. ``transport``: t = TCP, q = QUIC."""
    versions = [v for v in hello.supported_versions if not is_grease(v)]
    version = JA4_VERSIONS.get(max(versions) if versions else hello.version, "00")
    ciphers = [c for c in hello.ciphers if not is_grease(c)]
    extensions = [e for e in hello.extensions if not is_grease(e)]
    sni = "d" if 0 in extensions else "i"
    alpn = _ja4_alpn(hello.alpn[0] if hello.alpn else "")
    part_a = f"{transport}{version}{sni}{min(len(ciphers), 99):02d}" \
             f"{min(len(extensions), 99):02d}{alpn}"
    cipher_text = ",".join(f"{c:04x}" for c in sorted(ciphers))
    sorted_extensions = ",".join(f"{e:04x}" for e in sorted(extensions) if e not in (0, 16))
    algorithms = ",".join(f"{a:04x}" for a in hello.sig_algs if not is_grease(a))
    ext_text = f"{sorted_extensions}_{algorithms}" if algorithms else sorted_extensions
    part_b = _ja4_hash(cipher_text)
    part_c = _ja4_hash(ext_text) if sorted_extensions or algorithms else "000000000000"
    raw = f"{part_a}_{cipher_text}_{sorted_extensions}"
    if algorithms:
        raw += f"_{algorithms}"
    return f"{part_a}_{part_b}_{part_c}", raw


def _ja4_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text else "000000000000"


def _ja4_alpn(value: str) -> str:
    if not value:
        return "00"
    first, last = value[0], value[-1]
    if first.isascii() and first.isalnum() and last.isascii() and last.isalnum():
        return first + last
    hex_text = value.encode("latin-1", "replace").hex()
    return hex_text[0] + hex_text[-1]


# --- registration -----------------------------------------------------------------------------


def _heuristic(buf, pkt) -> bool:
    head = buf.get_bytes(0, min(buf.captured_length, 6))
    return (len(head) == 6 and head[0] == 22 and (record_length(head) or 0) > 0
            and head[5] in (1, 2))


for _port in (443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 5061, 6697, 8443):
    R.register("tcp.port", _port, "tls")
R.heuristic("tcp", "tls", _heuristic)
