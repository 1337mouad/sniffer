"""DNS (RFC 1035), and mDNS (RFC 6762) and LLMNR (RFC 4795), which share its format."""

from __future__ import annotations

from sniffer.core.buffer import Buffer, DissectionError
from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Node
from sniffer.dissectors.constants import duration
from sniffer.resolve import learn_name

R = REGISTRY

A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, DNAME, OPT, SVCB, HTTPS = (
    1, 2, 5, 6, 12, 15, 16, 28, 33, 39, 41, 64, 65)
TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT",
    28: "AAAA", 29: "LOC", 33: "SRV", 35: "NAPTR", 39: "DNAME", 41: "OPT", 43: "DS",
    44: "SSHFP", 46: "RRSIG", 52: "TLSA",
    47: "NSEC", 48: "DNSKEY", 50: "NSEC3", 64: "SVCB", 65: "HTTPS", 99: "SPF", 251: "IXFR",
    252: "AXFR", 255: "ANY", 257: "CAA",
}
CLASSES = {1: "IN", 3: "CH", 4: "HS", 254: "NONE", 255: "ANY"}
OPCODES = {0: "Standard query", 1: "Inverse query", 2: "Server status request",
           4: "Zone change notification", 5: "Dynamic update"}
RCODES = {0: "No error", 1: "Format error", 2: "Server failure", 3: "No such name",
          4: "Not implemented", 5: "Refused", 6: "Name exists", 7: "RRset exists",
          8: "RRset does not exist", 9: "Not authoritative", 10: "Name out of zone"}
EDNS_OPTIONS = {3: "NSID", 8: "CSUBNET - Client subnet", 10: "COOKIE",
                11: "EDNS TCP keepalive", 12: "PADDING", 15: "Extended DNS Error"}
SVC_KEYS = {0: "mandatory", 1: "alpn", 2: "no-default-alpn", 3: "port", 4: "ipv4hint",
            5: "ech", 6: "ipv6hint"}

PROTO_DNS = protocol("dns", "Domain Name System", "DNS")
PROTO_MDNS = protocol("mdns", "Multicast Domain Name System", "MDNS")
PROTO_LLMNR = protocol("llmnr", "Link-local Multicast Name Resolution", "LLMNR")

LENGTH = field("dns.length", "Length")
ID = field("dns.id", "Transaction ID", base=Base.HEX)
FLAGS = field("dns.flags", "Flags", base=Base.HEX)
F_RESPONSE = field("dns.flags.response", "Response", FieldType.BOOL, bitmask=0x8000,
                   strings={0: "Message is a query", 1: "Message is a response"})
F_OPCODE = field("dns.flags.opcode", "Opcode", bitmask=0x7800, strings=OPCODES)
F_AUTHORITATIVE = field("dns.flags.authoritative", "Authoritative", FieldType.BOOL,
                        bitmask=0x0400, strings={0: "Server is not an authority for domain",
                                                 1: "Server is an authority for domain"})
F_TRUNCATED = field("dns.flags.truncated", "Truncated", FieldType.BOOL, bitmask=0x0200,
                    strings={0: "Message is not truncated", 1: "Message is truncated"})
F_RECDESIRED = field("dns.flags.recdesired", "Recursion desired", FieldType.BOOL,
                     bitmask=0x0100, strings={0: "Don't do query recursively",
                                              1: "Do query recursively"})
F_RECAVAIL = field("dns.flags.recavail", "Recursion available", FieldType.BOOL,
                   bitmask=0x0080, strings={0: "Server can't do recursive queries",
                                            1: "Server can do recursive queries"})
F_Z = field("dns.flags.z", "Z", FieldType.BOOL, bitmask=0x0040,
            strings={0: "reserved (0)", 1: "reserved (1)"})
F_AUTHENTICATED = field("dns.flags.authenticated", "Answer authenticated", FieldType.BOOL,
                        bitmask=0x0020,
                        strings={0: "Answer/authority portion was not authenticated by the server",
                                 1: "Answer/authority portion was authenticated by the server"})
F_CHECKDISABLE = field("dns.flags.checkdisable", "Non-authenticated data", FieldType.BOOL,
                       bitmask=0x0010, strings={0: "Unacceptable", 1: "Acceptable"})
F_RCODE = field("dns.flags.rcode", "Reply code", bitmask=0x000F, strings=RCODES)
COUNT_QUERIES = field("dns.count.queries", "Questions")
COUNT_ANSWERS = field("dns.count.answers", "Answer RRs")
COUNT_AUTH = field("dns.count.auth_rr", "Authority RRs")
COUNT_ADD = field("dns.count.add_rr", "Additional RRs")

QRY_NAME = field("dns.qry.name", "Name", FieldType.STRING)
QRY_TYPE = field("dns.qry.type", "Type", strings=TYPES)
QRY_CLASS = field("dns.qry.class", "Class", base=Base.HEX, strings=CLASSES)
QRY_QU = field("dns.qry.qu", '"QU" question', FieldType.BOOL, bitmask=0x8000)

RESP_NAME = field("dns.resp.name", "Name", FieldType.STRING)
RESP_TYPE = field("dns.resp.type", "Type", strings=TYPES)
RESP_CLASS = field("dns.resp.class", "Class", base=Base.HEX, strings=CLASSES)
CACHE_FLUSH = field("dns.resp.cache_flush", "Cache flush", FieldType.BOOL, bitmask=0x8000)
RESP_TTL = field("dns.resp.ttl", "Time to live")
RESP_LEN = field("dns.resp.len", "Data length")

F_A = field("dns.a", "Address", FieldType.IPV4)
F_AAAA = field("dns.aaaa", "AAAA Address", FieldType.IPV6)
F_CNAME = field("dns.cname", "CNAME", FieldType.STRING)
F_NS = field("dns.ns", "Name Server", FieldType.STRING)
F_PTR = field("dns.ptr.domain_name", "Domain Name", FieldType.STRING)
F_DNAME = field("dns.dname", "Dname", FieldType.STRING)
F_MX_PREF = field("dns.mx.preference", "Preference")
F_MX_EXCHANGE = field("dns.mx.mail_exchange", "Mail Exchange", FieldType.STRING)
F_TXT_LEN = field("dns.txt.length", "TXT Length")
F_TXT = field("dns.txt", "TXT", FieldType.STRING)
F_SRV_PRIORITY = field("dns.srv.priority", "Priority")
F_SRV_WEIGHT = field("dns.srv.weight", "Weight")
F_SRV_PORT = field("dns.srv.port", "Port")
F_SRV_TARGET = field("dns.srv.target", "Target", FieldType.STRING)
F_SOA_MNAME = field("dns.soa.mname", "Primary name server", FieldType.STRING)
F_SOA_RNAME = field("dns.soa.rname", "Responsible authority's mailbox", FieldType.STRING)
F_SOA_SERIAL = field("dns.soa.serial_number", "Serial Number")
F_SOA_REFRESH = field("dns.soa.refresh_interval", "Refresh Interval")
F_SOA_RETRY = field("dns.soa.retry_interval", "Retry Interval")
F_SOA_EXPIRE = field("dns.soa.expire_limit", "Expire limit")
F_SOA_MINIMUM = field("dns.soa.minimum_ttl", "Minimum TTL")
F_UDP_SIZE = field("dns.rr.udp_payload_size", "UDP payload size")
F_EXT_RCODE = field("dns.resp.ext_rcode", "Higher bits in extended RCODE", base=Base.HEX)
F_EDNS_VERSION = field("dns.resp.edns0_version", "EDNS0 version")
F_EDNS_Z = field("dns.resp.z", "Z", base=Base.HEX)
F_EDNS_DO = field("dns.resp.z.do", "DO bit", FieldType.BOOL, bitmask=0x8000,
                  strings={0: "Cannot handle DNSSEC security RRs",
                           1: "Accepts DNSSEC security RRs"})
F_OPT_CODE = field("dns.opt.code", "Option: Code", strings=EDNS_OPTIONS)
F_OPT_LEN = field("dns.opt.len", "Option: Length")
F_OPT_DATA = field("dns.opt.data", "Option: Data", FieldType.BYTES)
F_SVC_PRIORITY = field("dns.svcb.svcpriority", "SvcPriority")
F_SVC_TARGET = field("dns.svcb.targetname", "TargetName", FieldType.STRING)
F_SVC_KEY = field("dns.svcb.svcparam.key", "SvcParamKey", strings=SVC_KEYS)
F_SVC_LEN = field("dns.svcb.svcparam.value.length", "SvcParamValue length")
F_SVC_VALUE = field("dns.svcb.svcparam.value", "SvcParamValue", FieldType.BYTES)
F_SVC_ALPN = field("dns.svcb.svcparam.alpn.id", "ALPN", FieldType.STRING)
F_SVC_PORT = field("dns.svcb.svcparam.port", "Port")
F_SVC_IPV4 = field("dns.svcb.svcparam.ipv4hint.ip", "IP", FieldType.IPV4)
F_SVC_IPV6 = field("dns.svcb.svcparam.ipv6hint.ip", "IP", FieldType.IPV6)
F_DATA = field("dns.data", "Data", FieldType.BYTES)

MAX_POINTERS = 64
MAX_NAME_LENGTH = 255


def type_name(rtype: int) -> str:
    return TYPES.get(rtype, f"TYPE{rtype}")


def read_name(buf: Buffer, offset: int) -> tuple[str, int]:
    """Decode a (possibly compressed) domain name; return it and the bytes it takes at ``offset``.

    Offsets in compression pointers count from the start of the DNS message,
    which is offset 0 of ``buf``.
    """
    labels: list[str] = []
    position, used, pointers, total = offset, None, 0, 0
    while True:
        size = buf.u8(position)
        if size == 0:
            position += 1
            break
        if size & 0xC0 == 0xC0:
            if used is None:
                used = position + 2 - offset
            pointers += 1
            if pointers > MAX_POINTERS:
                raise DissectionError("DNS name compression pointers form a loop")
            position = buf.u16(position) & 0x3FFF
            continue
        if size & 0xC0:
            raise DissectionError(f"unsupported DNS label type 0x{size & 0xC0:02x}")
        total += size + 1
        if total > MAX_NAME_LENGTH:
            raise DissectionError("DNS name is longer than 255 bytes")
        labels.append(buf.get_bytes(position + 1, size).decode("utf-8", errors="replace"))
        position += 1 + size
    if used is None:
        used = position - offset
    return (".".join(labels) if labels else "<Root>"), used


# --- dissectors -------------------------------------------------------------------------


@R.dissector(PROTO_DNS)
def dissect_dns(buf, pkt, tree):
    return _message(buf, pkt, tree, PROTO_DNS, multicast=False)[1]


@R.dissector(PROTO_MDNS)
def dissect_mdns(buf, pkt, tree):
    return _message(buf, pkt, tree, PROTO_MDNS, multicast=True)[1]


@R.dissector(PROTO_LLMNR)
def dissect_llmnr(buf, pkt, tree):
    return _message(buf, pkt, tree, PROTO_LLMNR, multicast=False)[1]


def _tcp_message_length(data) -> int | None:
    return 2 + int.from_bytes(data[:2]) if len(data) >= 2 else None


@R.dissector(PROTO_DNS, name="dns-tcp", pdu_length=_tcp_message_length)
def dissect_dns_tcp(buf, pkt, tree):
    """DNS over TCP: a 2-byte length, then a normal DNS message."""
    length = buf.u16(0)
    if 2 + length > buf.reported_length:
        node = tree.add_protocol(PROTO_DNS, buf, 0, None,
                                 label="Domain Name System (start of a message split over TCP)")
        node.add(LENGTH, 0, 2)
        pkt.columns.set(protocol="DNS", info=f"DNS over TCP: first part of a {length}-byte message")
        return None
    node, _ = _message(buf.subset(2, length), pkt, tree, PROTO_DNS, multicast=False)
    node.add(LENGTH, 0, 2, buffer=buf)
    node.children.insert(0, node.children.pop())  # show Length first, like Wireshark
    return 2 + length


R.register("udp.port", 53, "dns")
R.register("udp.port", 5353, "mdns")
R.register("udp.port", 5355, "llmnr")
R.register("tcp.port", 53, "dns-tcp")


# --- message parts ----------------------------------------------------------------------


def _message(buf, pkt, tree, proto, *, multicast: bool) -> tuple[Node, int]:
    ident, flags = buf.u16(0), buf.u16(2)
    response = bool(flags & 0x8000)
    opcode, rcode = (flags >> 11) & 0x0F, flags & 0x0F
    summary = f"{OPCODES.get(opcode, f'Unknown operation ({opcode})')}"
    summary += f"{' response' if response else ''} 0x{ident:04x}"
    if response and rcode:
        summary += f" {RCODES.get(rcode, f'Unknown error ({rcode})')}"
    pkt.columns.set(protocol=proto.short_name, info=summary)

    node = tree.add_protocol(proto, buf, 0, None,
                             label=f"{proto.name} ({'response' if response else 'query'})")
    node.add(ID, 0, 2)
    _flags(node, flags, response)
    counts = [node.add(f, 4 + 2 * i, 2).value
              for i, f in enumerate((COUNT_QUERIES, COUNT_ANSWERS, COUNT_AUTH, COUNT_ADD))]

    offset, info = 12, [summary]
    if counts[0]:
        section = node.add_text("Queries", offset)
        for _ in range(counts[0]):
            offset, text = _question(buf, section, offset, multicast)
            info.append(text)
        section.length = offset - 12
    titles = ("Answers", "Authoritative nameservers", "Additional records")
    for title, count in zip(titles, counts[1:], strict=True):
        if not count:
            continue
        start, section = offset, node.add_text(title, offset)
        for _ in range(count):
            offset, text = _record(buf, section, offset, multicast)
            if title == "Answers":
                info.append(text)
        section.length = offset - start
    node.length = offset
    pkt.columns.set(info=" ".join(info))
    if response and not pkt.in_error_packet:
        _learn_names(node, pkt.state.setdefault("names", {}))
    return node, offset


def _learn_names(node: Node, names: dict) -> None:
    """Passive name resolution: remember the owner name of every A/AAAA record."""
    owner = None
    for item in node.walk():
        abbrev = item.abbrev
        if abbrev == "dns.resp.name":
            owner = item.value
        elif abbrev in ("dns.a", "dns.aaaa") and owner:
            learn_name(names, item.value, owner)


def _flags(node: Node, flags: int, response: bool) -> None:
    opcode = (flags >> 11) & 0x0F
    text = OPCODES.get(opcode, "Unknown operation") + (" response" if response else "")
    if response:
        text += ", " + RCODES.get(flags & 0x0F, "Unknown error")
    parent = node.add(FLAGS, 2, 2, label=f"Flags: 0x{flags:04x} {text}")
    shown = [F_RESPONSE, F_OPCODE]
    shown += [F_AUTHORITATIVE, F_TRUNCATED, F_RECDESIRED, F_RECAVAIL] if response else [
        F_TRUNCATED, F_RECDESIRED]
    shown += [F_Z, F_AUTHENTICATED, F_CHECKDISABLE]
    if response:
        shown.append(F_RCODE)
    for f in shown:
        parent.add(f, 2, 2)


def _question(buf, section, offset, multicast) -> tuple[int, str]:
    name, used = read_name(buf, offset)
    qtype, qclass = buf.u16(offset + used), buf.u16(offset + used + 2)
    cls = qclass & 0x7FFF if multicast else qclass
    query = section.add_text(
        f"{name}: type {type_name(qtype)}, class {CLASSES.get(cls, f'0x{cls:04x}')}",
        offset, used + 4,
    )
    query.add(QRY_NAME, offset, used, value=name)
    query.add(QRY_TYPE, offset + used, 2)
    query.add(QRY_CLASS, offset + used + 2, 2, value=cls)
    if multicast and query.add(QRY_QU, offset + used + 2, 2).value:
        query.label += ', "QU" question'
    return offset + used + 4, f"{type_name(qtype)} {name}"


def _record(buf, section, offset, multicast) -> tuple[int, str]:
    name, used = read_name(buf, offset)
    base = offset + used
    rtype, rclass, ttl, rdlength = buf.u16(base), buf.u16(base + 2), buf.u32(base + 4), buf.u16(
        base + 8)
    record = section.add_text("", offset, used + 10 + rdlength)
    record.add(RESP_NAME, offset, used, value=name)
    record.add(RESP_TYPE, base, 2)
    if rtype == OPT:
        record.add(F_UDP_SIZE, base + 2, 2)
        record.add(F_EXT_RCODE, base + 4, 1)
        record.add(F_EDNS_VERSION, base + 5, 1)
        z = record.add(F_EDNS_Z, base + 6, 2)
        z.add(F_EDNS_DO, base + 6, 2)
        header = f"{name}: type OPT"
    else:
        cls = rclass & 0x7FFF if multicast else rclass
        record.add(RESP_CLASS, base + 2, 2, value=cls)
        if multicast:
            record.add(CACHE_FLUSH, base + 2, 2)
        record.add(RESP_TTL, base + 4, 4, label=f"Time to live: {ttl} ({duration(ttl)})")
        header = f"{name}: type {type_name(rtype)}, class {CLASSES.get(cls, f'0x{cls:04x}')}"
    record.add(RESP_LEN, base + 8, 2)
    detail, short = _rdata(buf, record, rtype, base + 10, rdlength)
    record.label = f"{header}, {detail}" if detail else header
    return base + 10 + rdlength, f"{type_name(rtype)} {short}".rstrip()


def _rdata(buf, record, rtype, start, length) -> tuple[str, str]:
    """Add the record data. Returns (text for the record's line, text for the Info column)."""
    end = start + length
    buf.get_bytes(start, length)  # the whole RDATA must be there
    if rtype == A and length == 4:
        ip = record.add(F_A, start, 4).value
        return f"addr {ip}", str(ip)
    if rtype == AAAA and length == 16:
        ip = record.add(F_AAAA, start, 16).value
        return f"addr {ip}", str(ip)
    if rtype in (CNAME, NS, PTR, DNAME):
        target, used = _name_within(buf, start, end)
        word, f = {CNAME: ("cname", F_CNAME), NS: ("ns", F_NS), PTR: ("domain name", F_PTR),
                   DNAME: ("dname", F_DNAME)}[rtype]
        record.add(f, start, used, value=target)
        return f"{word} {target}", target
    if rtype == MX:
        preference = record.add(F_MX_PREF, start, 2).value
        exchange, used = _name_within(buf, start + 2, end)
        record.add(F_MX_EXCHANGE, start + 2, used, value=exchange)
        return f"preference {preference}, mx {exchange}", f"{preference} {exchange}"
    if rtype == TXT:
        position = start
        while position < end:
            size = buf.u8(position)
            _check_within(position + 1 + size, end)
            record.add(F_TXT_LEN, position, 1)
            record.add(F_TXT, position + 1, size)
            position += 1 + size
        return "", ""
    if rtype == SRV:
        priority = record.add(F_SRV_PRIORITY, start, 2).value
        weight = record.add(F_SRV_WEIGHT, start + 2, 2).value
        port = record.add(F_SRV_PORT, start + 4, 2).value
        target, used = _name_within(buf, start + 6, end)
        record.add(F_SRV_TARGET, start + 6, used, value=target)
        return (f"priority {priority}, weight {weight}, port {port}, target {target}",
                f"{priority} {weight} {port} {target}")
    if rtype == SOA:
        mname, used = _name_within(buf, start, end)
        record.add(F_SOA_MNAME, start, used, value=mname)
        position = start + used
        rname, used = _name_within(buf, position, end)
        record.add(F_SOA_RNAME, position, used, value=rname)
        position += used
        _check_within(position + 20, end)
        for f in (F_SOA_SERIAL, F_SOA_REFRESH, F_SOA_RETRY, F_SOA_EXPIRE, F_SOA_MINIMUM):
            record.add(f, position, 4)
            position += 4
        return f"mname {mname}", mname
    if rtype == OPT:
        position = start
        while position < end:
            code, size = buf.u16(position), buf.u16(position + 2)
            _check_within(position + 4 + size, end)
            option = record.add_text(f"Option: {EDNS_OPTIONS.get(code, f'Unknown ({code})')}",
                                     position, 4 + size)
            option.add(F_OPT_CODE, position, 2)
            option.add(F_OPT_LEN, position + 2, 2)
            if size:
                option.add(F_OPT_DATA, position + 4, size)
            position += 4 + size
        return "", ""
    if rtype in (SVCB, HTTPS):
        return _svcb(buf, record, start, end)
    if length:
        record.add(F_DATA, start, length)
    return "", ""


def _svcb(buf, record, start, end) -> tuple[str, str]:
    priority = record.add(F_SVC_PRIORITY, start, 2).value
    target, used = _name_within(buf, start + 2, end)
    record.add(F_SVC_TARGET, start + 2, used, value=target)
    position = start + 2 + used
    while position < end:
        key, size = buf.u16(position), buf.u16(position + 2)
        _check_within(position + 4 + size, end)
        name = SVC_KEYS.get(key, f"key{key}")
        param = record.add_text(f"SvcParam: {name}", position, 4 + size)
        param.add(F_SVC_KEY, position, 2)
        param.add(F_SVC_LEN, position + 2, 2)
        value, value_end = position + 4, position + 4 + size
        if key == 1:  # alpn: length-prefixed protocol ids
            ids = []
            while value < value_end:
                n = buf.u8(value)
                _check_within(value + 1 + n, value_end)
                ids.append(param.add(F_SVC_ALPN, value + 1, n).value)
                value += 1 + n
            param.label = f"SvcParam: alpn={','.join(ids)}"
        elif key == 3 and size == 2:
            port = param.add(F_SVC_PORT, value, 2).value
            param.label = f"SvcParam: port={port}"
        elif key == 4 and size % 4 == 0:
            ips = [str(param.add(F_SVC_IPV4, value + i, 4).value) for i in range(0, size, 4)]
            param.label = f"SvcParam: ipv4hint={','.join(ips)}"
        elif key == 6 and size % 16 == 0:
            ips = [str(param.add(F_SVC_IPV6, value + i, 16).value) for i in range(0, size, 16)]
            param.label = f"SvcParam: ipv6hint={','.join(ips)}"
        elif size:
            param.add(F_SVC_VALUE, value, size)
        position += 4 + size
    return f"priority {priority}, target {target}", f"{priority} {target}"


def _name_within(buf, offset, end) -> tuple[str, int]:
    name, used = read_name(buf, offset)
    _check_within(offset + used, end)
    return name, used


def _check_within(position: int, end: int) -> None:
    if position > end:
        raise DissectionError("record data runs past its length field")
