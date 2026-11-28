"""WireGuard VPN: handshakes and encrypted transport packets (UDP 51820, or found by shape).

An example of a full dissector plugin: a protocol, its fields, a port, a heuristic, and a
column. Field names follow Wireshark's (wg.*), so filters you know keep working.
"""

from sniffer.api import (
    Base,
    FieldType,
    add_column,
    dissector,
    field,
    protocol,
    register_heuristic,
    register_port,
)

TYPES = {1: "Handshake Initiation", 2: "Handshake Response", 3: "Cookie Reply",
         4: "Transport Data"}
SIZES = {1: 148, 2: 92, 3: 64}  # transport data: 32 or more, in steps of 16

PROTO = protocol("wg", "WireGuard Protocol", "WireGuard")
TYPE = field("wg.type", "Type", strings=TYPES)
RESERVED = field("wg.reserved", "Reserved", FieldType.BYTES)
SENDER = field("wg.sender", "Sender", base=Base.HEX)
RECEIVER = field("wg.receiver", "Receiver", base=Base.HEX)
EPHEMERAL = field("wg.ephemeral", "Ephemeral", FieldType.BYTES)
STATIC = field("wg.encrypted_static", "Encrypted Static", FieldType.BYTES)
TIMESTAMP = field("wg.encrypted_timestamp", "Encrypted Timestamp", FieldType.BYTES)
EMPTY = field("wg.encrypted_empty", "Encrypted Empty", FieldType.BYTES)
MAC1 = field("wg.mac1", "mac1", FieldType.BYTES)
MAC2 = field("wg.mac2", "mac2", FieldType.BYTES)
NONCE = field("wg.nonce", "Nonce", FieldType.BYTES)
COOKIE = field("wg.encrypted_cookie", "Encrypted Cookie", FieldType.BYTES)
COUNTER = field("wg.counter", "Counter")
PACKET = field("wg.encrypted_packet", "Encrypted Packet", FieldType.BYTES)

# (field, length) after type + reserved, per message type; None = the rest
LAYOUTS = {
    1: [(SENDER, 4), (EPHEMERAL, 32), (STATIC, 48), (TIMESTAMP, 28), (MAC1, 16), (MAC2, 16)],
    2: [(SENDER, 4), (RECEIVER, 4), (EPHEMERAL, 32), (EMPTY, 16), (MAC1, 16), (MAC2, 16)],
    3: [(RECEIVER, 4), (NONCE, 24), (COOKIE, 32)],
    4: [(RECEIVER, 4), (COUNTER, 8), (PACKET, None)],
}


@dissector(PROTO)
def dissect(buf, pkt, tree):
    kind = buf.u8(0)
    name = TYPES.get(kind, f"Unknown ({kind})")
    node = tree.add_protocol(PROTO, buf, label=f"WireGuard Protocol, {name}")
    node.add(TYPE, 0, 1)
    node.add(RESERVED, 1, 3)
    offset = 4
    values = {}
    for f, length in LAYOUTS.get(kind, []):
        length = buf.remaining(offset) if length is None else length
        little = f in (SENDER, RECEIVER, COUNTER)  # WireGuard's integers are little-endian
        values[f] = node.add(f, offset, length, little_endian=little).value
        offset += length
    info = name
    if SENDER in values:
        info += f", sender=0x{values[SENDER]:08x}"
    if RECEIVER in values:
        info += f", receiver=0x{values[RECEIVER]:08x}"
    if COUNTER in values:
        info += f", counter={values[COUNTER]}, datalen={buf.reported_length - 16}"
    pkt.columns.set(protocol="WireGuard", info=info)
    return offset


def looks_like_wireguard(buf, pkt) -> bool:
    size = buf.reported_length
    if size < 32 or buf.captured_length < 4 or buf.get_bytes(1, 3) != b"\x00\x00\x00":
        return False
    kind = buf.u8(0)
    return SIZES.get(kind) == size or (kind == 4 and size % 16 == 0)


register_port("udp.port", 51820, "wg")
register_heuristic("udp", "wg", looks_like_wireguard)
add_column("WG counter", field="wg.counter", visible=False, align="right")
