"""IPv6 (RFC 8200) and its extension headers."""

from __future__ import annotations

from sniffer import geo
from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Severity
from sniffer.dissectors.constants import IP_PROTOCOLS
from sniffer.dissectors.ipv4 import DSCP_NAMES, ECN_NAMES, add_host_names

R = REGISTRY

PROTO = protocol("ipv6", "Internet Protocol Version 6", "IPv6")
VERSION = field("ipv6.version", "Version", bitmask=0xF0000000)
TCLASS = field("ipv6.tclass", "Traffic Class", base=Base.HEX, bitmask=0x0FF00000)
DSCP = field("ipv6.tclass.dscp", "Differentiated Services Codepoint", bitmask=0x0FC00000,
             strings=DSCP_NAMES)
ECN = field("ipv6.tclass.ecn", "Explicit Congestion Notification", bitmask=0x00300000,
            strings=ECN_NAMES)
FLOW = field("ipv6.flow", "Flow Label", base=Base.HEX, bitmask=0x000FFFFF)
PAYLOAD_LENGTH = field("ipv6.plen", "Payload Length")
NEXT_HEADER = field("ipv6.nxt", "Next Header", strings=IP_PROTOCOLS)
HOP_LIMIT = field("ipv6.hlim", "Hop Limit")
SRC = field("ipv6.src", "Source Address", FieldType.IPV6)
DST = field("ipv6.dst", "Destination Address", FieldType.IPV6)
ADDR = field("ipv6.addr", "Source or Destination Address", FieldType.IPV6)
SRC_HOST = field("ipv6.src_host", "Source Host", FieldType.STRING)
DST_HOST = field("ipv6.dst_host", "Destination Host", FieldType.STRING)
HOST = field("ipv6.host", "Source or Destination Host", FieldType.STRING)

# Extension headers
HOPOPTS = protocol("ipv6.hopopts", "IPv6 Hop-by-Hop Option", "IPv6 Hop-by-Hop")
HOPOPTS_NXT = field("ipv6.hopopts.nxt", "Next Header", strings=IP_PROTOCOLS)
HOPOPTS_LEN = field("ipv6.hopopts.len", "Length")
DSTOPTS = protocol("ipv6.dstopts", "Destination Options for IPv6", "IPv6 Dest Opts")
DSTOPTS_NXT = field("ipv6.dstopts.nxt", "Next Header", strings=IP_PROTOCOLS)
DSTOPTS_LEN = field("ipv6.dstopts.len", "Length")
OPT_TYPE = field("ipv6.opt.type", "Type", base=Base.HEX,
                 strings={0: "Pad1", 1: "PadN", 5: "Router Alert", 0xC2: "Jumbo Payload"})
OPT_LENGTH = field("ipv6.opt.length", "Length")
OPT_DATA = field("ipv6.opt.data", "Data", FieldType.BYTES)
ROUTING = protocol("ipv6.routing", "Routing Header for IPv6", "IPv6 Routing")
ROUTING_NXT = field("ipv6.routing.nxt", "Next Header", strings=IP_PROTOCOLS)
ROUTING_LEN = field("ipv6.routing.len", "Length")
ROUTING_TYPE = field("ipv6.routing.type", "Type", strings={
    0: "Source Route", 2: "Type 2 Routing", 3: "RPL", 4: "Segment Routing"})
ROUTING_SEGLEFT = field("ipv6.routing.segleft", "Segments Left")
ROUTING_DATA = field("ipv6.routing.data", "Data", FieldType.BYTES)
FRAG = protocol("ipv6.fraghdr", "Fragment Header for IPv6", "IPv6 Fragment")
FRAG_NXT = field("ipv6.fraghdr.nxt", "Next header", strings=IP_PROTOCOLS)
FRAG_OFFSET = field("ipv6.fraghdr.offset", "Offset", bitmask=0xFFF8, unit=" bytes")
FRAG_MORE = field("ipv6.fraghdr.more", "More Fragments", FieldType.BOOL, bitmask=0x0001,
                  strings={0: "No", 1: "Yes"})
FRAG_IDENT = field("ipv6.fraghdr.ident", "Identification", base=Base.HEX)

HOP_BY_HOP, ROUTING_HEADER, FRAGMENT, DEST_OPTIONS = 0, 43, 44, 60
MAX_EXTENSION_HEADERS = 16


@R.dissector(PROTO)
def dissect_ipv6(buf, pkt, tree):
    word = buf.u32(0)
    version = word >> 28
    if version != 6:
        node = tree.add_protocol(PROTO, buf, 0, 1)
        node.add(VERSION, 0, 4)
        node.add_expert(Severity.ERROR, f"Bogus IP version ({version}, must be 6)", 0, 1)
        pkt.columns.set(protocol="IPv6", info="Bogus IPv6 version")
        return None

    src, dst = buf.ipv6(8), buf.ipv6(24)
    node = tree.add_protocol(
        PROTO, buf, 0, 40, label=f"Internet Protocol Version 6, Src: {src}, Dst: {dst}"
    )
    node.add(VERSION, 0, 4)
    tclass = node.add(TCLASS, 0, 4)
    tclass.add(DSCP, 0, 4)
    tclass.add(ECN, 0, 4)
    node.add(FLOW, 0, 4)
    payload_length = node.add(PAYLOAD_LENGTH, 4, 2).value
    next_header = node.add(NEXT_HEADER, 6, 1).value
    hop_limit = node.add(HOP_LIMIT, 7, 1).value
    node.add(SRC, 8, 16)
    node.add(DST, 24, 16)
    node.add(ADDR, 8, 16, hidden=True)
    node.add(ADDR, 24, 16, hidden=True)

    length = 40 + payload_length if payload_length else buf.reported_length  # 0: jumbo/TSO
    if length > buf.reported_length:
        if not pkt.in_error_packet:
            node.add_expert(Severity.WARNING, f"Payload length ({payload_length}) is more than "
                            f"the data available ({buf.reported_length - 40})", 4, 2)
        length = buf.reported_length

    pkt.net_src, pkt.net_dst = src, dst
    pkt.data["ipv6.hlim"] = hop_limit
    add_host_names(node, pkt, src, dst, SRC_HOST, DST_HOST, HOST)
    geo.annotate(node, "ipv6", src, dst)
    pkt.columns.set(source=str(src), destination=str(dst), protocol="IPv6",
                    info=IP_PROTOCOLS.get(next_header, str(next_header)))

    offset = 40
    for _ in range(MAX_EXTENSION_HEADERS):
        if next_header in (HOP_BY_HOP, DEST_OPTIONS):
            next_header, size = _options_header(buf, pkt, node, offset, next_header)
        elif next_header == ROUTING_HEADER:
            next_header, size = _routing_header(buf, pkt, node, offset)
        elif next_header == FRAGMENT:
            next_header, fragment_offset, more, ident = _fragment_header(buf, pkt, node, offset)
            offset += 8
            if fragment_offset or more:
                name = IP_PROTOCOLS.get(next_header, str(next_header))
                pkt.columns.set(info=f"IPv6 fragment (off={fragment_offset} more={more} "
                                     f"ident=0x{ident:08x} nxt={next_header} {name})")
                node.length = offset
                pkt.call_by_name("data", buf.subset(offset, length - offset), tree)
                return length
            continue
        else:
            break
        offset += size
    node.length = offset

    pkt.call("ip.proto", next_header, buf.subset(offset, length - offset), tree)
    return length


def _options_header(buf, pkt, node, offset, kind):
    proto, nxt_field, len_field = ((HOPOPTS, HOPOPTS_NXT, HOPOPTS_LEN) if kind == HOP_BY_HOP
                                   else (DSTOPTS, DSTOPTS_NXT, DSTOPTS_LEN))
    length_units = buf.u8(offset + 1)
    size = (length_units + 1) * 8
    pkt.layers.append(proto.abbrev)
    ext = node.add_protocol(proto, buf, offset, size)
    next_header = ext.add(nxt_field, offset, 1).value
    ext.add(len_field, offset + 1, 1, label=f"Length: {length_units} ({size} bytes)")
    position, end = offset + 2, offset + size
    while position < end:
        opt_type = buf.u8(position)
        if opt_type == 0:  # Pad1: a single byte
            opt = ext.add_text("Pad1", position, 1)
            opt.add(OPT_TYPE, position, 1)
            position += 1
            continue
        opt_length = buf.u8(position + 1)
        name = OPT_TYPE.strings.get(opt_type, f"Unknown (0x{opt_type:02x})")
        opt = ext.add_text(name, position, 2 + opt_length)
        opt.add(OPT_TYPE, position, 1)
        opt.add(OPT_LENGTH, position + 1, 1)
        if opt_length:
            opt.add(OPT_DATA, position + 2, opt_length)
        position += 2 + opt_length
    return next_header, size


def _routing_header(buf, pkt, node, offset):
    length_units = buf.u8(offset + 1)
    size = (length_units + 1) * 8
    pkt.layers.append(ROUTING.abbrev)
    ext = node.add_protocol(ROUTING, buf, offset, size)
    next_header = ext.add(ROUTING_NXT, offset, 1).value
    ext.add(ROUTING_LEN, offset + 1, 1, label=f"Length: {length_units} ({size} bytes)")
    ext.add(ROUTING_TYPE, offset + 2, 1)
    ext.add(ROUTING_SEGLEFT, offset + 3, 1)
    ext.add(ROUTING_DATA, offset + 4, size - 4)
    return next_header, size


def _fragment_header(buf, pkt, node, offset):
    pkt.layers.append(FRAG.abbrev)
    ext = node.add_protocol(FRAG, buf, offset, 8)
    next_header = ext.add(FRAG_NXT, offset, 1).value
    word = buf.u16(offset + 2)
    fragment_offset = word & 0xFFF8  # already in bytes: the 13-bit count of 8-byte units, << 3
    ext.add(FRAG_OFFSET, offset + 2, 2, value=fragment_offset)
    more = ext.add(FRAG_MORE, offset + 2, 2).value
    ident = ext.add(FRAG_IDENT, offset + 4, 4).value
    return next_header, fragment_offset, more, ident


R.register("ethertype", 0x86DD, "ipv6")
R.register("ip.proto", 41, "ipv6")  # IPv6 in IPv4/IPv6 tunnels
