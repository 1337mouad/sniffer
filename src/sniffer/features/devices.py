"""Device inventory: every device seen on your local network.

Each device is a MAC address: its vendor, the local IP addresses it used (from IP, ARP
and DHCP), its names (DHCP host name, NetBIOS, mDNS/LLMNR/DNS answers for its addresses),
a guess of its system, when it was first and last seen, and how much it sent. A MAC that
sends from many internet addresses is your router (it forwards everyone else's traffic).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from sniffer.api import add_observer
from sniffer.features.common import is_local
from sniffer.resolve import vendors

ROUTER_THRESHOLD = 3  # distinct internet source addresses behind one MAC


@dataclass
class Device:
    mac: str
    first_ns: int
    last_ns: int = 0
    packets: int = 0
    bytes: int = 0
    addresses: dict = field(default_factory=dict)  # local IP -> last seen
    names: dict = field(default_factory=dict)  # name -> where it came from
    ttls: Counter = field(default_factory=Counter)
    dhcp_vendor: str = ""
    internet_sources: set = field(default_factory=set)  # capped, to spot routers

    @property
    def vendor(self) -> str:
        return vendors().lookup(self.mac) or ""

    @property
    def is_router(self) -> bool:
        return len(self.internet_sources) >= ROUTER_THRESHOLD

    @property
    def system(self) -> str:
        """A guess from the DHCP vendor class, else from the starting TTL of its packets."""
        vendor = self.dhcp_vendor.lower()
        for marker, name in (("msft", "Windows"), ("android", "Android"),
                             ("dhcpcd", "Linux/Android"), ("udhcp", "Linux (embedded)")):
            if marker in vendor:
                return name
        if not self.ttls:
            return ""
        ttl = self.ttls.most_common(1)[0][0]
        return {64: "Linux, macOS, iOS or Android", 128: "Windows",
                255: "Network device"}.get(ttl, "")


def _initial_ttl(ttl: int) -> int:
    return next(start for start in (32, 64, 128, 255) if ttl <= start)


class DeviceInventory:
    def __init__(self, store=None):
        self.store = store
        self.devices: dict[str, Device] = {}

    def packet(self, index: int, d) -> None:
        mac = d.value("eth.src")
        if mac is None or mac.is_multicast:
            return
        key = str(mac)
        now = d.frame.timestamp_ns
        device = self.devices.get(key)
        if device is None:
            device = self.devices[key] = Device(key, now)
        device.last_ns = now
        device.packets += 1
        device.bytes += d.frame.original_length

        source = d.value("ip.src") or d.value("ipv6.src")
        if source is not None:
            if is_local(source) and not source.is_unspecified:
                device.addresses[source] = now
                destination = d.value("ip.dst") or d.value("ipv6.dst")
                ttl = d.value("ip.ttl") or d.value("ipv6.hlim")
                # multicast (mDNS, SSDP...) uses fixed TTLs that say nothing about the system
                unicast = destination is not None and not destination.is_multicast and not (
                    str(destination).endswith(".255"))
                if ttl and unicast:
                    device.ttls[_initial_ttl(ttl)] += 1
            elif len(device.internet_sources) < ROUTER_THRESHOLD:
                device.internet_sources.add(source)
        sender = d.value("arp.src.proto_ipv4")
        if sender is not None and str(sender) != "0.0.0.0" and d.value("arp.src.hw_mac") == mac:
            device.addresses[sender] = now
        if d.value("dhcp.hw.mac_addr") == mac:
            hostname = d.value("dhcp.option.hostname")
            if hostname:
                device.names.setdefault(hostname, "DHCP")
            vendor_class = d.value("dhcp.option.vendor_class_id")
            if vendor_class:
                device.dhcp_vendor = str(vendor_class)
            requested = d.value("dhcp.option.requested_ip_address")
            if requested is not None and str(requested) != "0.0.0.0":
                device.addresses.setdefault(requested, now)
        if d.value("nbns.flags.response") is False and d.value("nbns.flags.opcode") in (5, 8):
            for name in d.values("nbns.name"):  # it registers its own names
                device.names.setdefault(name.split("<")[0], "NetBIOS")

    def rows(self) -> list[Device]:
        """Devices, most recently active first (names from the capture filled in)."""
        names = self.store.names if self.store is not None else {}
        for device in self.devices.values():
            for address in device.addresses:
                name = names.get(str(address))
                if name:
                    device.names.setdefault(name, "DNS")
        return sorted(self.devices.values(), key=lambda dev: dev.last_ns, reverse=True)


add_observer("devices", DeviceInventory)
