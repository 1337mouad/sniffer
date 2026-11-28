"""ARP: who has this IPv4 address? (RFC 826)"""

from __future__ import annotations

from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.dissectors.constants import ETHERTYPES

OPCODES = {1: "request", 2: "reply", 3: "reverse request", 4: "reverse reply"}

PROTO = protocol("arp", "Address Resolution Protocol", "ARP")
HW_TYPE = field("arp.hw.type", "Hardware type", strings={1: "Ethernet", 6: "IEEE 802"})
PROTO_TYPE = field("arp.proto.type", "Protocol type", base=Base.HEX, strings=ETHERTYPES)
HW_SIZE = field("arp.hw.size", "Hardware size")
PROTO_SIZE = field("arp.proto.size", "Protocol size")
OPCODE = field("arp.opcode", "Opcode", strings=OPCODES)
SRC_MAC = field("arp.src.hw_mac", "Sender MAC address", FieldType.MAC)
SRC_IP = field("arp.src.proto_ipv4", "Sender IP address", FieldType.IPV4)
DST_MAC = field("arp.dst.hw_mac", "Target MAC address", FieldType.MAC)
DST_IP = field("arp.dst.proto_ipv4", "Target IP address", FieldType.IPV4)
SRC_HW = field("arp.src.hw", "Sender hardware address", FieldType.BYTES)
SRC_PROTO = field("arp.src.proto", "Sender protocol address", FieldType.BYTES)
DST_HW = field("arp.dst.hw", "Target hardware address", FieldType.BYTES)
DST_PROTO = field("arp.dst.proto", "Target protocol address", FieldType.BYTES)


@REGISTRY.dissector(PROTO)
def dissect_arp(buf, pkt, tree):
    hw_size, proto_size, opcode = buf.u8(4), buf.u8(5), buf.u16(6)
    length = 8 + 2 * hw_size + 2 * proto_size
    node = tree.add_protocol(PROTO, buf, 0, length)
    for f, offset, size in ((HW_TYPE, 0, 2), (PROTO_TYPE, 2, 2), (HW_SIZE, 4, 1),
                            (PROTO_SIZE, 5, 1), (OPCODE, 6, 2)):
        node.add(f, offset, size)
    pkt.columns.set(protocol="ARP")

    if hw_size != 6 or proto_size != 4:  # not Ethernet/IPv4: show the raw addresses
        offsets = [8, 8 + hw_size, 8 + hw_size + proto_size, 8 + 2 * hw_size + proto_size]
        for f, offset, size in zip((SRC_HW, SRC_PROTO, DST_HW, DST_PROTO), offsets,
                                   (hw_size, proto_size, hw_size, proto_size), strict=True):
            node.add(f, offset, size)
        node.label = f"Address Resolution Protocol ({OPCODES.get(opcode, opcode)})"
        pkt.columns.set(info=f"ARP {OPCODES.get(opcode, f'opcode {opcode}')}")
        return length

    sender_mac = node.add(SRC_MAC, 8, 6).value
    sender_ip = node.add(SRC_IP, 14, 4).value
    node.add(DST_MAC, 18, 6)
    target_ip = node.add(DST_IP, 24, 4).value

    kind = OPCODES.get(opcode, f"opcode {opcode}")
    if opcode == 1 and sender_ip == target_ip:
        kind, info = "ARP Announcement", f"ARP Announcement for {sender_ip}"
    elif opcode == 1 and int(sender_ip) == 0:
        kind, info = "ARP Probe", f"Who has {target_ip}? (ARP Probe)"
    elif opcode == 1:
        info = f"Who has {target_ip}? Tell {sender_ip}"
    elif opcode == 2:
        info = f"{sender_ip} is at {sender_mac}"
    else:
        info = f"ARP {kind}"
    node.label = f"Address Resolution Protocol ({kind})"
    pkt.columns.set(info=info)
    return length


REGISTRY.register("ethertype", 0x0806, "arp")
