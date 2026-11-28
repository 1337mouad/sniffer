"""ICMPv6 (RFC 4443) with Neighbor Discovery (RFC 4861) and MLDv2 reports (RFC 3810)."""

from __future__ import annotations

from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Severity

TYPES = {
    1: "Destination Unreachable", 2: "Packet Too Big", 3: "Time Exceeded",
    4: "Parameter Problem", 128: "Echo (ping) request", 129: "Echo (ping) reply",
    130: "Multicast Listener Query", 131: "Multicast Listener Report",
    132: "Multicast Listener Done", 133: "Router Solicitation", 134: "Router Advertisement",
    135: "Neighbor Solicitation", 136: "Neighbor Advertisement", 137: "Redirect",
    143: "Multicast Listener Report Message v2",
}
UNREACHABLE_CODES = {
    0: "no route to destination", 1: "Administratively prohibited",
    2: "beyond scope of source address", 3: "Address unreachable", 4: "Port unreachable",
    5: "Source address failed ingress/egress policy", 6: "Reject route to destination",
}
OPTION_TYPES = {
    1: "Source link-layer address", 2: "Target link-layer address", 3: "Prefix information",
    4: "Redirected header", 5: "MTU", 14: "Nonce", 24: "Route Information",
    25: "Recursive DNS Server", 31: "DNS Search List",
}
MLD_RECORD_TYPES = {
    1: "Mode Is Include", 2: "Mode Is Exclude", 3: "Change To Include Mode",
    4: "Change To Exclude Mode", 5: "Allow New Sources", 6: "Block Old Sources",
}
ECHO, NEIGHBOR_SOLICITATION, NEIGHBOR_ADVERTISEMENT = (128, 129), 135, 136
ROUTER_SOLICITATION, ROUTER_ADVERTISEMENT, MLD_V2_REPORT = 133, 134, 143
ERROR_TYPES = (1, 2, 3, 4)

PROTO = protocol("icmpv6", "Internet Control Message Protocol v6", "ICMPv6")
TYPE = field("icmpv6.type", "Type", strings=TYPES)
CODE = field("icmpv6.code", "Code")
CHECKSUM = field("icmpv6.checksum", "Checksum", base=Base.HEX)
RESERVED = field("icmpv6.reserved", "Reserved", FieldType.BYTES)
MTU = field("icmpv6.mtu", "MTU")
POINTER = field("icmpv6.pointer", "Pointer")
ECHO_IDENT = field("icmpv6.echo.identifier", "Identifier", base=Base.HEX_DEC)
ECHO_SEQ = field("icmpv6.echo.sequence_number", "Sequence", base=Base.DEC_HEX)
NS_TARGET = field("icmpv6.nd.ns.target_address", "Target Address", FieldType.IPV6)
NA_FLAGS = field("icmpv6.nd.na.flag", "Flags", base=Base.HEX)
NA_ROUTER = field("icmpv6.nd.na.flag.r", "Router", FieldType.BOOL, bitmask=0x80000000)
NA_SOLICITED = field("icmpv6.nd.na.flag.s", "Solicited", FieldType.BOOL, bitmask=0x40000000)
NA_OVERRIDE = field("icmpv6.nd.na.flag.o", "Override", FieldType.BOOL, bitmask=0x20000000)
NA_TARGET = field("icmpv6.nd.na.target_address", "Target Address", FieldType.IPV6)
RA_HOP_LIMIT = field("icmpv6.nd.ra.cur_hop_limit", "Cur hop limit")
RA_FLAGS = field("icmpv6.nd.ra.flag", "Flags", base=Base.HEX)
RA_MANAGED = field("icmpv6.nd.ra.flag.m", "Managed address configuration", FieldType.BOOL,
                   bitmask=0x80)
RA_OTHER = field("icmpv6.nd.ra.flag.o", "Other configuration", FieldType.BOOL, bitmask=0x40)
RA_LIFETIME = field("icmpv6.nd.ra.router_lifetime", "Router lifetime", unit=" s")
RA_REACHABLE = field("icmpv6.nd.ra.reachable_time", "Reachable time", unit=" ms")
RA_RETRANS = field("icmpv6.nd.ra.retrans_timer", "Retrans timer", unit=" ms")
OPT_TYPE = field("icmpv6.opt.type", "Type", strings=OPTION_TYPES)
OPT_LENGTH = field("icmpv6.opt.length", "Length")
OPT_LINKADDR = field("icmpv6.opt.linkaddr", "Link-layer address", FieldType.MAC)
OPT_PREFIX_LENGTH = field("icmpv6.opt.prefix.length", "Prefix Length")
OPT_PREFIX_FLAGS = field("icmpv6.opt.prefix.flag", "Flag", base=Base.HEX)
OPT_PREFIX_ONLINK = field("icmpv6.opt.prefix.flag.l", "On-link flag (L)", FieldType.BOOL,
                          bitmask=0x80)
OPT_PREFIX_AUTO = field("icmpv6.opt.prefix.flag.a", "Autonomous address-configuration flag (A)",
                        FieldType.BOOL, bitmask=0x40)
OPT_PREFIX_VALID = field("icmpv6.opt.prefix.valid_lifetime", "Valid Lifetime")
OPT_PREFIX_PREFERRED = field("icmpv6.opt.prefix.preferred_lifetime", "Preferred Lifetime")
OPT_PREFIX = field("icmpv6.opt.prefix", "Prefix", FieldType.IPV6)
OPT_MTU = field("icmpv6.opt.mtu", "MTU")
OPT_RDNSS_LIFETIME = field("icmpv6.opt.rdnss.lifetime", "Lifetime")
OPT_RDNSS = field("icmpv6.opt.rdnss", "Recursive DNS Servers", FieldType.IPV6)
OPT_DATA = field("icmpv6.opt.data", "Data", FieldType.BYTES)
MLDR_COUNT = field("icmpv6.mldr.nb_mcast_records", "Number of Multicast Address Records")
MLDR_RECORD_TYPE = field("icmpv6.mldr.mar.record_type", "Record Type", strings=MLD_RECORD_TYPES)
MLDR_AUX_LEN = field("icmpv6.mldr.mar.aux_data_len", "Aux Data Len")
MLDR_SOURCES = field("icmpv6.mldr.mar.nb_sources", "Number of Sources")
MLDR_ADDRESS = field("icmpv6.mldr.mar.multicast_address", "Multicast Address", FieldType.IPV6)
MLDR_SOURCE = field("icmpv6.mldr.mar.source_address", "Source Address", FieldType.IPV6)


@REGISTRY.dissector(PROTO)
def dissect_icmpv6(buf, pkt, tree):
    kind, code = buf.u8(0), buf.u8(1)
    name = TYPES.get(kind, f"Unknown type {kind}")
    node = tree.add_protocol(PROTO, buf)
    node.add(TYPE, 0, 1)
    code_name = UNREACHABLE_CODES.get(code) if kind == 1 else None
    node.add(CODE, 1, 1, label=f"Code: {code}" + (f" ({code_name})" if code_name else ""))
    node.add(CHECKSUM, 2, 2)
    pkt.columns.set(protocol="ICMPv6", info=f"{name} ({code_name})" if code_name else name)

    if kind in ECHO:
        ident = node.add(ECHO_IDENT, 4, 2).value
        seq = node.add(ECHO_SEQ, 6, 2).value
        info = f"{name} id=0x{ident:04x}, seq={seq}"
        if "ipv6.hlim" in pkt.data:
            info += f", hop limit={pkt.data['ipv6.hlim']}"
        pkt.columns.set(info=info)
        pkt.call_by_name("data", buf.subset(8), node)
    elif kind in ERROR_TYPES:
        if kind == 2:
            node.add(MTU, 4, 4)
        elif kind == 4:
            node.add(POINTER, 4, 4)
        else:
            node.add(RESERVED, 4, 4)
        with pkt.error_packet():
            pkt.call_by_name("ipv6", buf.subset(8), node)
    elif kind == NEIGHBOR_SOLICITATION:
        node.add(RESERVED, 4, 4)
        target = node.add(NS_TARGET, 8, 16).value
        options = _options(buf, node, 24)
        sender = options.get(1)
        pkt.columns.set(info=f"{name} for {target}" + (f" from {sender}" if sender else ""))
    elif kind == NEIGHBOR_ADVERTISEMENT:
        flags = node.add(NA_FLAGS, 4, 4)
        for f in (NA_ROUTER, NA_SOLICITED, NA_OVERRIDE):
            flags.add(f, 4, 4)
        target = node.add(NA_TARGET, 8, 16).value
        options = _options(buf, node, 24)
        set_flags = [s for bit, s in ((0x80, "rtr"), (0x40, "sol"), (0x20, "ovr"))
                     if buf.u8(4) & bit]
        info = f"{name} {target}" + (f" ({', '.join(set_flags)})" if set_flags else "")
        if options.get(2):
            info += f" is at {options[2]}"
        pkt.columns.set(info=info)
    elif kind == ROUTER_SOLICITATION:
        node.add(RESERVED, 4, 4)
        options = _options(buf, node, 8)
        if options.get(1):
            pkt.columns.set(info=f"{name} from {options[1]}")
    elif kind == ROUTER_ADVERTISEMENT:
        node.add(RA_HOP_LIMIT, 4, 1)
        flags = node.add(RA_FLAGS, 5, 1)
        flags.add(RA_MANAGED, 5, 1)
        flags.add(RA_OTHER, 5, 1)
        node.add(RA_LIFETIME, 6, 2)
        node.add(RA_REACHABLE, 8, 4)
        node.add(RA_RETRANS, 12, 4)
        options = _options(buf, node, 16)
        if options.get(1):
            pkt.columns.set(info=f"{name} from {options[1]}")
    elif kind == MLD_V2_REPORT:
        _mld_v2_report(buf, node)
    else:
        pkt.call_by_name("data", buf.subset(4), node)
    return None


def _options(buf, node, offset) -> dict[int, object]:
    """Parse Neighbor Discovery options; returns {1: source MAC, 2: target MAC} when present."""
    found: dict[int, object] = {}
    while offset < buf.reported_length:
        opt_type, units = buf.u8(offset), buf.u8(offset + 1)
        size = units * 8
        name = OPTION_TYPES.get(opt_type, f"Unknown ({opt_type})")
        opt = node.add_text(f"ICMPv6 Option ({name})", offset, max(size, 2))
        opt.add(OPT_TYPE, offset, 1)
        opt.add(OPT_LENGTH, offset + 1, 1, label=f"Length: {units} ({size} bytes)")
        if size == 0:
            opt.add_expert(Severity.ERROR, "Option length is 0; can't continue", offset + 1, 1)
            break
        body = offset + 2
        if opt_type in (1, 2) and size == 8:
            mac = opt.add(OPT_LINKADDR, body, 6).value
            opt.label = f"ICMPv6 Option ({name} : {mac})"
            found[opt_type] = mac
        elif opt_type == 3 and size == 32:
            prefix_length = opt.add(OPT_PREFIX_LENGTH, body, 1).value
            flags = opt.add(OPT_PREFIX_FLAGS, body + 1, 1)
            flags.add(OPT_PREFIX_ONLINK, body + 1, 1)
            flags.add(OPT_PREFIX_AUTO, body + 1, 1)
            opt.add(OPT_PREFIX_VALID, body + 2, 4)
            opt.add(OPT_PREFIX_PREFERRED, body + 6, 4)
            prefix = opt.add(OPT_PREFIX, body + 14, 16).value
            opt.label = f"ICMPv6 Option ({name} : {prefix}/{prefix_length})"
        elif opt_type == 5 and size == 8:
            opt.add(OPT_MTU, body + 2, 4)
        elif opt_type == 25 and size >= 24:
            opt.add(OPT_RDNSS_LIFETIME, body + 2, 4)
            for address in range(offset + 8, offset + size, 16):
                opt.add(OPT_RDNSS, address, 16)
        elif size > 2:
            opt.add(OPT_DATA, body, size - 2)
        offset += size
    return found


def _mld_v2_report(buf, node) -> None:
    node.add(RESERVED, 4, 2)
    count = node.add(MLDR_COUNT, 6, 2).value
    offset = 8
    for _ in range(count):
        record_type, aux_units, sources = buf.u8(offset), buf.u8(offset + 1), buf.u16(offset + 2)
        size = 20 + 16 * sources + 4 * aux_units
        address = buf.ipv6(offset + 4)
        kind = MLD_RECORD_TYPES.get(record_type, str(record_type))
        record = node.add_text(f"Multicast Address Record {kind}: {address}", offset, size)
        record.add(MLDR_RECORD_TYPE, offset, 1)
        record.add(MLDR_AUX_LEN, offset + 1, 1)
        record.add(MLDR_SOURCES, offset + 2, 2)
        record.add(MLDR_ADDRESS, offset + 4, 16)
        for i in range(sources):
            record.add(MLDR_SOURCE, offset + 20 + 16 * i, 16)
        offset += size


REGISTRY.register("ip.proto", 58, "icmpv6")
