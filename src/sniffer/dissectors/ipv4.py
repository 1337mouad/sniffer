"""IPv4 (RFC 791)."""

from __future__ import annotations

from sniffer import geo
from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Severity
from sniffer.dissectors.constants import IP_PROTOCOLS

R = REGISTRY
R.table("ip.proto", "IP protocol number (IPv4 and IPv6)")

DSCP_NAMES = {
    0: "Default", 8: "Class Selector 1", 10: "Assured Forwarding 11", 12: "Assured Forwarding 12",
    14: "Assured Forwarding 13", 16: "Class Selector 2", 18: "Assured Forwarding 21",
    20: "Assured Forwarding 22", 22: "Assured Forwarding 23", 24: "Class Selector 3",
    26: "Assured Forwarding 31", 28: "Assured Forwarding 32", 30: "Assured Forwarding 33",
    32: "Class Selector 4", 34: "Assured Forwarding 41", 36: "Assured Forwarding 42",
    38: "Assured Forwarding 43", 40: "Class Selector 5", 44: "Voice Admit",
    46: "Expedited Forwarding", 48: "Class Selector 6", 56: "Class Selector 7",
}
ECN_NAMES = {
    0: "Not ECN-Capable Transport", 1: "ECN-Capable Transport codepoint '01'",
    2: "ECN-Capable Transport codepoint '10'", 3: "Congestion Experienced",
}

PROTO = protocol("ip", "Internet Protocol Version 4", "IPv4")
VERSION = field("ip.version", "Version", bitmask=0xF0)
HDR_LEN = field("ip.hdr_len", "Header Length", bitmask=0x0F, unit=" bytes")
DSFIELD = field("ip.dsfield", "Differentiated Services Field", base=Base.HEX)
DSCP = field("ip.dsfield.dscp", "Differentiated Services Codepoint", bitmask=0xFC,
             strings=DSCP_NAMES)
ECN = field("ip.dsfield.ecn", "Explicit Congestion Notification", bitmask=0x03,
            strings=ECN_NAMES)
TOTAL_LENGTH = field("ip.len", "Total Length")
ID = field("ip.id", "Identification", base=Base.HEX_DEC)
FLAGS = field("ip.flags", "Flags", base=Base.HEX)
FLAG_RB = field("ip.flags.rb", "Reserved bit", FieldType.BOOL, bitmask=0x8000)
FLAG_DF = field("ip.flags.df", "Don't fragment", FieldType.BOOL, bitmask=0x4000)
FLAG_MF = field("ip.flags.mf", "More fragments", FieldType.BOOL, bitmask=0x2000)
FRAG_OFFSET = field("ip.frag_offset", "Fragment Offset", bitmask=0x1FFF, unit=" bytes")
TTL = field("ip.ttl", "Time to Live")
PROTOCOL = field("ip.proto", "Protocol", strings=IP_PROTOCOLS)
CHECKSUM = field("ip.checksum", "Header Checksum", base=Base.HEX)
SRC = field("ip.src", "Source Address", FieldType.IPV4)
DST = field("ip.dst", "Destination Address", FieldType.IPV4)
ADDR = field("ip.addr", "Source or Destination Address", FieldType.IPV4)
OPTIONS = field("ip.options", "Options", FieldType.BYTES)
SRC_HOST = field("ip.src_host", "Source Host", FieldType.STRING)
DST_HOST = field("ip.dst_host", "Destination Host", FieldType.STRING)
HOST = field("ip.host", "Source or Destination Host", FieldType.STRING)


_TEXTS: dict = {}


def _text(address) -> str:
    """str(address), remembered (the same addresses repeat packet after packet)."""
    text = _TEXTS.get(address)
    if text is None:
        if len(_TEXTS) > 65536:
            _TEXTS.clear()
        text = _TEXTS[address] = str(address)
    return text


def add_host_names(node, pkt, src, dst, src_field, dst_field, any_field) -> None:
    """Show names learned from DNS/DHCP earlier in the capture (passive resolution).
    ``src``/``dst`` are addresses, or their text."""
    names = pkt.state.get("names")
    if not names:
        return
    for address, f in ((src, src_field), (dst, dst_field)):
        name = names.get(address if isinstance(address, str) else str(address))
        if name:
            node.add_generated(f, name)
            node.add_generated(any_field, name).hidden = True


@R.dissector(PROTO)
def dissect_ipv4(buf, pkt, tree):
    first = buf.u8(0)
    version, header_length = first >> 4, (first & 0x0F) * 4
    if version != 4 or header_length < 20:
        node = tree.add_protocol(PROTO, buf, 0, 1)
        node.add(VERSION, 0, 1)
        node.add(HDR_LEN, 0, 1, value=header_length)
        problem = (f"Bogus IP version ({version}, must be 4)" if version != 4
                   else f"Bogus IP header length ({header_length}, must be at least 20)")
        node.add_expert(Severity.ERROR, problem, 0, 1)
        pkt.columns.set(protocol="IPv4", info=problem)
        return None

    src, dst = buf.ipv4(12), buf.ipv4(16)
    node = tree.add_protocol(
        PROTO, buf, 0, header_length,
        label=f"Internet Protocol Version 4, Src: {src}, Dst: {dst}",
    )
    node.add(VERSION, 0, 1)
    node.add(HDR_LEN, 0, 1, value=header_length)
    ds = node.add(DSFIELD, 1, 1)
    ds.add(DSCP, 1, 1)
    ds.add(ECN, 1, 1)
    ds.label = (f"Differentiated Services Field: 0x{ds.value:02x} "
                f"(DSCP: {DSCP_NAMES.get(ds.value >> 2, ds.value >> 2)}, ECN: {ds.value & 3})")

    total_length = node.add(TOTAL_LENGTH, 2, 2).value
    length = total_length
    if total_length == 0:
        # The network card segments large outgoing packets itself (TSO) and fills this in later.
        length = buf.reported_length
        node.add_expert(Severity.NOTE, "Total length is 0 (probably segmentation offload)", 2, 2)
    elif total_length < header_length:
        node.add_expert(Severity.ERROR, f"Bogus IP length ({total_length}, less than header)", 2, 2)
        pkt.columns.set(protocol="IPv4", info="Bogus IP length")
        return None
    elif total_length > buf.reported_length:
        length = buf.reported_length
        if not pkt.in_error_packet:
            node.add_expert(
                Severity.WARNING,
                f"Total length ({total_length}) is more than the data available "
                f"({buf.reported_length})", 2, 2,
            )

    ident = node.add(ID, 4, 2).value
    flags_word = buf.u16(6)
    flags = node.add(FLAGS, 6, 1, value=flags_word >> 13)
    for f in (FLAG_RB, FLAG_DF, FLAG_MF):
        flags.add(f, 6, 2)
    names = [n for bit, n in ((0x4000, "Don't fragment"), (0x2000, "More fragments"))
             if flags_word & bit]
    flags.label = f"Flags: 0x{flags_word >> 13:x}" + (f", {', '.join(names)}" if names else "")
    fragment_offset = (flags_word & 0x1FFF) * 8
    node.add(FRAG_OFFSET, 6, 2, value=fragment_offset)
    ttl = node.add(TTL, 8, 1).value
    proto = node.add(PROTOCOL, 9, 1).value
    node.add(CHECKSUM, 10, 2)
    node.add(SRC, 12, 4, value=src)
    node.add(DST, 16, 4, value=dst)
    node.add(ADDR, 12, 4, value=src, hidden=True)
    node.add(ADDR, 16, 4, value=dst, hidden=True)
    if header_length > 20:
        node.add(OPTIONS, 20, header_length - 20,
                 label=f"Options: ({header_length - 20} bytes)")

    pkt.net_src, pkt.net_dst = src, dst
    pkt.data["ip.ttl"] = ttl
    src_text, dst_text = _text(src), _text(dst)
    add_host_names(node, pkt, src_text, dst_text, SRC_HOST, DST_HOST, HOST)
    geo.annotate(node, "ip", src, dst)
    proto_name = IP_PROTOCOLS.get(proto, str(proto))
    pkt.columns.set(source=src_text, destination=dst_text, protocol="IPv4", info=proto_name)

    payload = buf.subset(header_length, length - header_length)
    if fragment_offset or flags_word & 0x2000:
        pkt.columns.set(info=f"Fragmented IP protocol (proto={proto_name} {proto}, "
                             f"off={fragment_offset}, ID={ident:04x})")
        pkt.call_by_name("data", payload, tree)
        return length
    pkt.call("ip.proto", proto, payload, tree)
    return length


R.register("ethertype", 0x0800, "ip")
R.register("ip.proto", 4, "ip")  # IP in IP
