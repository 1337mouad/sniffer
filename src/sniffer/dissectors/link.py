"""Link layers: Ethernet II / 802.3, 802.1Q VLAN, LLC, Null/Loopback, raw IP."""

from __future__ import annotations

from sniffer.core import linktypes
from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.values import MacAddress
from sniffer.dissectors.constants import ETHERTYPES
from sniffer.resolve import vendors

R = REGISTRY
R.table("link_type", "Link-layer header type (LINKTYPE_*)")
R.table("ethertype", "Ethernet type")
R.table("null.family", "Null/Loopback address family")
R.table("llc.dsap", "LLC destination service access point")

# --- Ethernet -----------------------------------------------------------------------

ETH = protocol("eth", "Ethernet II", "Ethernet")
ETH_DST = field("eth.dst", "Destination", FieldType.MAC)
ETH_SRC = field("eth.src", "Source", FieldType.MAC)
ETH_ADDR = field("eth.addr", "Address", FieldType.MAC)
ETH_TYPE = field("eth.type", "Type", base=Base.HEX, strings=ETHERTYPES)
ETH_LEN = field("eth.len", "Length")
ETH_PADDING = field("eth.padding", "Padding", FieldType.BYTES)
ETH_DST_RESOLVED = field("eth.dst_resolved", "Destination (resolved)", FieldType.STRING)
ETH_SRC_RESOLVED = field("eth.src_resolved", "Source (resolved)", FieldType.STRING)
ETH_DST_VENDOR = field("eth.dst.oui_resolved", "Destination vendor", FieldType.STRING)
ETH_SRC_VENDOR = field("eth.src.oui_resolved", "Source vendor", FieldType.STRING)

MIN_ETHERTYPE = 0x0600  # smaller values are an 802.3 length, not a type


def mac_column(mac: MacAddress) -> str:
    return "Broadcast" if mac.is_broadcast else str(mac)


@R.dissector(ETH)
def dissect_eth(buf, pkt, tree):
    dst, src, type_or_length = buf.mac(0), buf.mac(6), buf.u16(12)
    is_8023 = type_or_length < MIN_ETHERTYPE
    title = "IEEE 802.3 Ethernet" if is_8023 else "Ethernet II"
    db = vendors()
    src_name, dst_name = db.label(src), db.label(dst)

    def shown(name: str, mac) -> str:
        return f"{name} ({mac})" if name != str(mac) else str(mac)

    node = tree.add_protocol(
        ETH, buf, 0, 14, label=f"{title}, Src: {shown(src_name, src)}, Dst: {shown(dst_name, dst)}")
    for f, resolved, vendor_field, mac, offset in ((ETH_DST, dst_name, ETH_DST_VENDOR, dst, 0),
                                                   (ETH_SRC, src_name, ETH_SRC_VENDOR, src, 6)):
        item = node.add(f, offset, 6, label=f"{f.name}: {shown(resolved, mac)}")
        if resolved != str(mac):
            item.add_generated(ETH_SRC_RESOLVED if offset else ETH_DST_RESOLVED, resolved)
        vendor = db.lookup(mac)
        if vendor:
            item.add_generated(vendor_field, vendor)
    node.add(ETH_ADDR, 0, 6, hidden=True)
    node.add(ETH_ADDR, 6, 6, hidden=True)
    pkt.columns.set(source=mac_column(src), destination=mac_column(dst))

    if is_8023:
        node.add(ETH_LEN, 12, 2)
        payload = buf.subset(14, type_or_length)
        used = pkt.call_by_name("llc", payload, tree)
    else:
        node.add(ETH_TYPE, 12, 2)
        payload = buf.subset(14)
        if pkt.lookup("ethertype", type_or_length) is None:
            pkt.columns.set(
                protocol=f"0x{type_or_length:04x}", info=f"Ethernet II, type 0x{type_or_length:04x}"
            )
        used = pkt.call("ethertype", type_or_length, payload, tree)

    if used is not None and used < payload.captured_length:
        node.add(ETH_PADDING, 14 + used, payload.captured_length - used)


R.register("link_type", linktypes.ETHERNET, "eth")

# --- 802.1Q VLAN ----------------------------------------------------------------------

VLAN = protocol("vlan", "802.1Q Virtual LAN", "802.1Q")
VLAN_PRIORITY = field(
    "vlan.priority", "Priority", bitmask=0xE000,
    strings={0: "Best Effort (default)", 1: "Background", 2: "Excellent Effort",
             3: "Critical Applications", 4: "Video", 5: "Voice",
             6: "Internetwork Control", 7: "Network Control"},
)
VLAN_DEI = field("vlan.dei", "DEI", FieldType.BOOL, bitmask=0x1000,
                 strings={0: "Ineligible", 1: "Eligible"})
VLAN_ID = field("vlan.id", "ID", bitmask=0x0FFF)
VLAN_TYPE = field("vlan.etype", "Type", base=Base.HEX, strings=ETHERTYPES)


@R.dissector(VLAN)
def dissect_vlan(buf, pkt, tree):
    tci, ethertype = buf.u16(0), buf.u16(2)
    node = tree.add_protocol(
        VLAN, buf, 0, 4,
        label=f"802.1Q Virtual LAN, PRI: {tci >> 13}, DEI: {(tci >> 12) & 1}, ID: {tci & 0x0FFF}",
    )
    node.add(VLAN_PRIORITY, 0, 2)
    node.add(VLAN_DEI, 0, 2)
    node.add(VLAN_ID, 0, 2)
    node.add(VLAN_TYPE, 2, 2)
    return _end(4, pkt.call("ethertype", ethertype, buf.subset(4), tree))


R.register("ethertype", 0x8100, "vlan")
R.register("ethertype", 0x88A8, "vlan")

# --- LLC (802.2), used by 802.3 frames: spanning tree, NetBIOS, ... ---------------------------

SAP_NAMES = {
    0x00: "NULL LSAP", 0x06: "IP", 0x42: "Spanning Tree BPDU", 0xAA: "SNAP",
    0xE0: "NetWare", 0xF0: "NetBIOS", 0xFE: "ISO Network Layer",
}
LLC = protocol("llc", "Logical-Link Control", "LLC")
LLC_DSAP = field("llc.dsap", "DSAP", base=Base.HEX, strings=SAP_NAMES)
LLC_SSAP = field("llc.ssap", "SSAP", base=Base.HEX, strings=SAP_NAMES)
LLC_CONTROL = field("llc.control", "Control field", base=Base.HEX)
LLC_OUI = field("llc.oui", "Organization Code", base=Base.HEX)
LLC_PID = field("llc.pid", "PID", base=Base.HEX, strings=ETHERTYPES)


@R.dissector(LLC)
def dissect_llc(buf, pkt, tree):
    dsap, ssap, control = buf.u8(0), buf.u8(1), buf.u8(2)
    control_length = 1 if control & 0x03 == 0x03 else 2  # U frames: 1 byte; I/S frames: 2
    header = 2 + control_length
    dsap_name = SAP_NAMES.get(dsap, f"0x{dsap:02x}")
    node = tree.add_protocol(
        LLC, buf, 0, header, label=f"Logical-Link Control, DSAP: {dsap_name}, SSAP: "
        f"{SAP_NAMES.get(ssap, f'0x{ssap:02x}')}",
    )
    node.add(LLC_DSAP, 0, 1)
    node.add(LLC_SSAP, 1, 1)
    node.add(LLC_CONTROL, 2, control_length)
    pkt.columns.set(protocol="LLC", info=f"{dsap_name}, SSAP 0x{ssap:02x}")

    if dsap == 0xAA and ssap == 0xAA:  # SNAP: an ethertype follows
        node.add(LLC_OUI, header, 3)
        node.add(LLC_PID, header + 3, 2)
        node.length = header + 5
        pid = buf.u16(header + 3)
        return _end(header + 5, pkt.call("ethertype", pid, buf.subset(header + 5), tree))
    if dsap == 0x42:
        pkt.columns.set(protocol="STP", info="Spanning Tree BPDU")
    return _end(header, pkt.call("llc.dsap", dsap, buf.subset(header), tree))


# --- Null / Loopback (Npcap's loopback adapter) -------------------------------------------

AF_INET = 2
AF_INET6_VALUES = (10, 23, 24, 28, 30)  # Linux, Windows, BSDs, macOS...
NULL = protocol("null", "Null/Loopback", "Null")
NULL_FAMILY = field(
    "null.family", "Family",
    strings={AF_INET: "IP", **{v: "IPv6" for v in AF_INET6_VALUES}},
)


def _null(buf, pkt, tree, *, network_order: bool):
    family = buf.u32(0) if network_order else buf.u32le(0)
    little = not network_order
    if family > 0xFFFF:  # written by a machine with the other byte order
        little = not little
        family = buf.uint(0, 4, little_endian=little)
    node = tree.add_protocol(NULL, buf, 0, 4, label="Null/Loopback")
    node.add(NULL_FAMILY, 0, 4, little_endian=little)
    return _end(4, pkt.call("null.family", family, buf.subset(4), tree))


@R.dissector(NULL)
def dissect_null(buf, pkt, tree):
    return _null(buf, pkt, tree, network_order=False)


@R.dissector(NULL, name="loop")
def dissect_loop(buf, pkt, tree):
    return _null(buf, pkt, tree, network_order=True)


R.register("link_type", linktypes.NULL, "null")
R.register("link_type", linktypes.LOOP, "loop")
R.register("null.family", AF_INET, "ip")
for _family in AF_INET6_VALUES:
    R.register("null.family", _family, "ipv6")

# --- Raw IP -------------------------------------------------------------------------

RAW = protocol("raw", "Raw packet data", "Raw")


@R.dissector(RAW)
def dissect_raw(buf, pkt, tree):
    tree.add_protocol(RAW, buf, 0, 0, label="Raw packet data")
    version = buf.u8(0) >> 4
    name = {4: "ip", 6: "ipv6"}.get(version, "data")
    return pkt.call_by_name(name, buf, tree)


R.register("link_type", linktypes.RAW, "raw")
R.register("link_type", linktypes.IPV4, "ip")
R.register("link_type", linktypes.IPV6, "ipv6")


def _end(header: int, used: int | None) -> int | None:
    """Bytes used by this layer plus what the next layer reported (None stays None)."""
    return None if used is None else header + used
