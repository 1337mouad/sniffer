"""ICMP for IPv4 (RFC 792): ping, unreachable, TTL exceeded, ..."""

from __future__ import annotations

from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY

TYPES = {
    0: "Echo (ping) reply", 3: "Destination unreachable", 4: "Source quench", 5: "Redirect",
    8: "Echo (ping) request", 9: "Router advertisement", 10: "Router solicitation",
    11: "Time-to-live exceeded", 12: "Parameter problem", 13: "Timestamp request",
    14: "Timestamp reply",
}
CODES = {
    3: {0: "Network unreachable", 1: "Host unreachable", 2: "Protocol unreachable",
        3: "Port unreachable", 4: "Fragmentation needed", 5: "Source route failed",
        6: "Destination network unknown", 7: "Destination host unknown",
        9: "Network administratively prohibited", 10: "Host administratively prohibited",
        13: "Communication administratively filtered"},
    5: {0: "Redirect for network", 1: "Redirect for host",
        2: "Redirect for TOS and network", 3: "Redirect for TOS and host"},
    11: {0: "Time to live exceeded in transit", 1: "Fragment reassembly time exceeded"},
}
ECHO_TYPES = (0, 8)
ERROR_TYPES = (3, 4, 5, 11, 12)  # these quote the start of the packet that caused them

PROTO = protocol("icmp", "Internet Control Message Protocol", "ICMP")
TYPE = field("icmp.type", "Type", strings=TYPES)
CODE = field("icmp.code", "Code")
CHECKSUM = field("icmp.checksum", "Checksum", base=Base.HEX)
IDENT = field("icmp.ident", "Identifier (BE)", base=Base.DEC_HEX)
SEQ = field("icmp.seq", "Sequence Number (BE)", base=Base.DEC_HEX)
UNUSED = field("icmp.unused", "Unused", FieldType.BYTES)
MTU = field("icmp.mtu", "MTU of next hop")
GATEWAY = field("icmp.redir_gw", "Gateway Address", FieldType.IPV4)
POINTER = field("icmp.pointer", "Pointer")


@REGISTRY.dissector(PROTO)
def dissect_icmp(buf, pkt, tree):
    kind, code = buf.u8(0), buf.u8(1)
    name = TYPES.get(kind, f"Unknown type {kind}")
    code_name = CODES.get(kind, {}).get(code)
    node = tree.add_protocol(PROTO, buf)
    node.add(TYPE, 0, 1)
    node.add(CODE, 1, 1, label=f"Code: {code}" + (f" ({code_name})" if code_name else ""))
    node.add(CHECKSUM, 2, 2)
    pkt.columns.set(protocol="ICMP")

    if kind in ECHO_TYPES:
        ident = node.add(IDENT, 4, 2).value
        seq = node.add(SEQ, 6, 2).value
        info = f"{name}  id=0x{ident:04x}, seq={seq}"
        if "ip.ttl" in pkt.data:
            info += f", ttl={pkt.data['ip.ttl']}"
        pkt.columns.set(info=info)
        pkt.call_by_name("data", buf.subset(8), node)
        return None

    pkt.columns.set(info=f"{name} ({code_name})" if code_name else name)
    if kind in ERROR_TYPES:
        if kind == 3 and code == 4:
            node.add(UNUSED, 4, 2)
            node.add(MTU, 6, 2)
        elif kind == 5:
            node.add(GATEWAY, 4, 4)
        elif kind == 12:
            node.add(POINTER, 4, 1)
            node.add(UNUSED, 5, 3)
        else:
            node.add(UNUSED, 4, 4)
        with pkt.error_packet():
            pkt.call_by_name("ip", buf.subset(8), node)
        return None

    pkt.call_by_name("data", buf.subset(4), node)
    return None


REGISTRY.register("ip.proto", 1, "icmp")
