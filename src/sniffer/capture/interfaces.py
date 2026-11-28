"""Discover capture interfaces (the equivalent of ``tshark -D``)."""

from __future__ import annotations

import ctypes
import re
import socket
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from ipaddress import IPv4Address, IPv6Address

from sniffer.capture import npcap

if sys.platform == "win32":
    import winreg

IPAddress = IPv4Address | IPv6Address

_CONNECTION_STATUS = {
    npcap.PCAP_IF_CONNECTION_STATUS_UNKNOWN: "unknown",
    npcap.PCAP_IF_CONNECTION_STATUS_CONNECTED: "connected",
    npcap.PCAP_IF_CONNECTION_STATUS_DISCONNECTED: "disconnected",
    npcap.PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE: "not applicable",
}


@dataclass(frozen=True)
class Address:
    """One address assigned to an interface."""

    address: IPAddress
    netmask: IPAddress | None = None
    broadcast: IPAddress | None = None

    @property
    def prefix_length(self) -> int | None:
        if self.netmask is None:
            return None
        return bin(int(self.netmask)).count("1")

    def __str__(self) -> str:
        prefix = self.prefix_length
        return f"{self.address}/{prefix}" if prefix is not None else str(self.address)


@dataclass(frozen=True)
class Interface:
    """A network interface Npcap can capture on."""

    index: int  # 1-based position in the list; what `-i <number>` will refer to
    name: str  # the name pcap opens, e.g. \Device\NPF_{GUID}
    description: str  # adapter model, e.g. "Intel(R) Wi-Fi 6 AX201 160MHz"
    flags: int
    addresses: tuple[Address, ...] = ()
    friendly_name: str | None = None  # e.g. "Wi-Fi", as shown in Windows network settings

    @property
    def display_name(self) -> str:
        return self.friendly_name or self.description or self.name

    @property
    def is_loopback(self) -> bool:
        return bool(self.flags & npcap.PCAP_IF_LOOPBACK)

    @property
    def is_up(self) -> bool:
        return bool(self.flags & npcap.PCAP_IF_UP)

    @property
    def is_running(self) -> bool:
        return bool(self.flags & npcap.PCAP_IF_RUNNING)

    @property
    def is_wireless(self) -> bool:
        return bool(self.flags & npcap.PCAP_IF_WIRELESS)

    @property
    def connection_status(self) -> str:
        return _CONNECTION_STATUS[self.flags & npcap.PCAP_IF_CONNECTION_STATUS]

    @property
    def ipv4(self) -> tuple[Address, ...]:
        return tuple(a for a in self.addresses if a.address.version == 4)

    @property
    def ipv6(self) -> tuple[Address, ...]:
        return tuple(a for a in self.addresses if a.address.version == 6)

    @property
    def ipv4_netmask(self) -> int | None:
        """The first IPv4 netmask as an integer, for BPF's ``ip broadcast``."""
        masks = [a.netmask for a in self.ipv4 if a.netmask is not None]
        return int(masks[0]) if masks else None

    def status_words(self) -> list[str]:
        words = ["up" if self.is_up else "down"]
        if self.connection_status in ("connected", "disconnected"):
            words.append(self.connection_status)
        if self.is_loopback:
            words.append("loopback")
        if self.is_wireless:
            words.append("wireless")
        return words


def list_interfaces(lib: npcap.PcapLibrary | None = None) -> list[Interface]:
    """Every interface the capture library can see, in its order."""
    lib = lib or npcap.load()
    head = ctypes.POINTER(npcap.pcap_if)()
    errbuf = npcap.make_errbuf()
    if lib.dll.pcap_findalldevs(ctypes.byref(head), errbuf) != 0:
        raise npcap.PcapError(lib.decode(errbuf.value) or "pcap_findalldevs failed")
    try:
        found = walk_devices(head, lib.decode)
    finally:
        if head:
            lib.dll.pcap_freealldevs(head)
    return [replace(iface, friendly_name=friendly_name(iface)) for iface in found]


class InterfaceNotFoundError(LookupError):
    """No interface (or more than one) matches what the user asked for."""


def find_interface(query: str, found: Sequence[Interface]) -> Interface:
    """Pick an interface by number (``7``), name (``Ethernet``), description or device name.

    Exact matches (ignoring case) win; otherwise a unique partial match is accepted.
    """
    query = query.strip()
    if query.isdigit():
        for iface in found:
            if iface.index == int(query):
                return iface
        raise InterfaceNotFoundError(f"there is no interface #{query}; {_SEE_LIST}")
    wanted = query.casefold()

    def labels(iface: Interface) -> list[str]:
        return [s.casefold() for s in (iface.friendly_name, iface.description, iface.name) if s]

    matches = [i for i in found if wanted in labels(i)]
    if not matches:
        matches = [i for i in found if any(wanted in label for label in labels(i))]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise InterfaceNotFoundError(f"no interface matches {query!r}; {_SEE_LIST}")
    names = ", ".join(f"#{i.index} {i.display_name}" for i in matches)
    raise InterfaceNotFoundError(f"{query!r} matches several interfaces ({names}); use the number")


def default_interface(found: Sequence[Interface]) -> Interface:
    """The interface your internet traffic leaves through, else the first connected one."""
    local_ip = default_route_ipv4()
    if local_ip is not None:
        for iface in found:
            if any(a.address == local_ip for a in iface.ipv4):
                return iface
    for iface in found:
        usable = [a for a in iface.ipv4 if not a.address.is_link_local]
        if not iface.is_loopback and iface.connection_status != "disconnected" and usable:
            return iface
    if found:
        return found[0]
    raise InterfaceNotFoundError("no capture interfaces found")


def default_route_ipv4() -> IPv4Address | None:
    """The local IPv4 address the OS would use to reach the internet.

    Connecting a UDP socket only asks the routing table; no packet is sent.
    192.0.2.1 is a reserved documentation address.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            return IPv4Address(probe.getsockname()[0])
    except OSError:
        return None


_SEE_LIST = "run 'sniffer interfaces' to see the list"


def walk_devices(head, decode: Callable[[bytes | None], str]) -> list[Interface]:
    """Convert pcap's linked list of ``pcap_if`` structs into Interface objects."""
    found: list[Interface] = []
    node = head
    while node:
        dev = node.contents
        found.append(
            Interface(
                index=len(found) + 1,
                name=decode(dev.name),
                description=decode(dev.description),
                flags=dev.flags,
                addresses=tuple(_walk_addresses(dev.addresses)),
            )
        )
        node = dev.next
    return found


def _walk_addresses(node) -> Iterator[Address]:
    while node:
        entry = node.contents
        ip = sockaddr_to_ip(entry.addr)
        if ip is not None:
            # IPv6 has no broadcast, but Npcap fills one in anyway; drop it.
            broadcast = sockaddr_to_ip(entry.broadaddr) if ip.version == 4 else None
            yield Address(ip, sockaddr_to_ip(entry.netmask), broadcast)
        node = entry.next


# Byte offsets inside sockaddr_in / sockaddr_in6. They are the same on Windows,
# Linux and BSD: the family (+ length on BSD) and port fill the first 4 bytes.
_IPV4_ADDR = slice(4, 8)
_IPV6_ADDR = slice(8, 24)
_IPV6_SCOPE = slice(24, 28)


def sockaddr_to_ip(ptr) -> IPAddress | None:
    """Read an IPv4/IPv6 address out of a ``struct sockaddr *``. Other families give None."""
    if not ptr:
        return None
    family = ptr.contents.sa_family
    if family == socket.AF_INET:
        return IPv4Address(ctypes.string_at(ptr, 8)[_IPV4_ADDR])
    if family == socket.AF_INET6:
        raw = ctypes.string_at(ptr, 28)
        addr = IPv6Address(raw[_IPV6_ADDR])
        scope = int.from_bytes(raw[_IPV6_SCOPE], sys.byteorder)
        if scope and addr.is_link_local:
            return IPv6Address(f"{addr}%{scope}")
        return addr
    return None


# --- Friendly names ("Wi-Fi", "Ethernet") --------------------------------------

_GUID = re.compile(r"\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}")
_NETWORK_KEY = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"


def friendly_name(iface: Interface) -> str | None:
    if sys.platform != "win32":
        return iface.name  # already readable: eth0, wlan0, lo
    name = windows_connection_name(iface.name)
    if name:
        return name
    if iface.is_loopback:
        return "Loopback"  # Npcap's \Device\NPF_Loopback
    return None


def windows_connection_name(device_name: str) -> str | None:
    """The connection name Windows shows for a ``\\Device\\NPF_{GUID}`` device."""
    match = _GUID.search(device_name)
    if match is None:
        return None
    try:
        key_path = rf"{_NETWORK_KEY}\{match.group(0)}\Connection"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            value, _ = winreg.QueryValueEx(key, "Name")
    except OSError:
        return None
    return str(value) or None
