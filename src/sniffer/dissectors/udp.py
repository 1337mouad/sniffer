"""UDP (RFC 768)."""

from __future__ import annotations

from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Severity
from sniffer.dissectors.tcp_analysis import UdpStreams

R = REGISTRY
R.table("udp.port", "UDP port")

PROTO = protocol("udp", "User Datagram Protocol", "UDP")
SRCPORT = field("udp.srcport", "Source Port")
DSTPORT = field("udp.dstport", "Destination Port")
PORT = field("udp.port", "Source or Destination Port")
LENGTH = field("udp.length", "Length")
CHECKSUM = field("udp.checksum", "Checksum", base=Base.HEX)
PAYLOAD_LENGTH = field("udp.payload_len", "UDP payload length", unit=" bytes")
STREAM = field("udp.stream", "Stream index")
PAYLOAD = field("udp.payload", "UDP payload", FieldType.BYTES)


@R.dissector(PROTO)
def dissect_udp(buf, pkt, tree):
    sport, dport, length = buf.u16(0), buf.u16(2), buf.u16(4)
    node = tree.add_protocol(
        PROTO, buf, 0, 8, label=f"User Datagram Protocol, Src Port: {sport}, Dst Port: {dport}"
    )
    node.add(SRCPORT, 0, 2)
    node.add(DSTPORT, 2, 2)
    node.add(PORT, 0, 2, hidden=True)
    node.add(PORT, 2, 2, hidden=True)
    node.add(LENGTH, 4, 2)
    node.add(CHECKSUM, 6, 2)
    pkt.src_port, pkt.dst_port = sport, dport

    if length < 8:
        if length != 0:  # 0 happens with segmentation offload; anything else is bogus
            problem = f"Bogus UDP length ({length}, must be at least 8)"
            node.add_expert(Severity.ERROR, problem, 4, 2)
        length = buf.reported_length
    elif length > buf.reported_length:
        if not pkt.in_error_packet:
            node.add_expert(Severity.WARNING, f"UDP length ({length}) is more than the data "
                            f"available ({buf.reported_length})", 4, 2)
        length = buf.reported_length
    payload_length = length - 8
    node.add_generated(PAYLOAD_LENGTH, payload_length)
    if not pkt.in_error_packet and pkt.net_src is not None:
        streams = pkt.state.setdefault("udp", UdpStreams())
        stream = streams.stream(pkt.frame.number, pkt.net_src, sport, pkt.net_dst, dport)
        node.add_generated(STREAM, stream)
        pkt.data["udp.stream"] = stream  # for protocols on top that follow conversations
    pkt.columns.set(protocol="UDP", info=f"{sport} → {dport} Len={payload_length}")

    if payload_length:
        captured = max(min(buf.captured_length, length) - 8, 0)
        node.add(PAYLOAD, 8, captured, label=f"UDP payload ({payload_length} bytes)")
        payload = buf.subset(8, payload_length)
        pkt.call_ports("udp.port", (sport, dport), payload, tree, heuristics="udp")
    return length


R.register("ip.proto", 17, "udp")
