from ipaddress import IPv4Address

import pytest

from sniffer.capture import interfaces, npcap
from sniffer.capture.interfaces import Address, Interface, InterfaceNotFoundError

UP = npcap.PCAP_IF_UP
CONNECTED = UP | npcap.PCAP_IF_CONNECTION_STATUS_CONNECTED
DISCONNECTED = UP | npcap.PCAP_IF_CONNECTION_STATUS_DISCONNECTED


def iface(index, friendly, description, flags=CONNECTED, ip=None, mask="255.255.255.0"):
    addresses = (Address(IPv4Address(ip), IPv4Address(mask)),) if ip else ()
    return Interface(index, rf"\Device\NPF_{{{index:08d}-0000-0000-0000-000000000000}}",
                     description, flags, addresses, friendly)


FOUND = [
    iface(1, "vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter", ip="172.20.0.1"),
    iface(2, "Wi-Fi", "Intel(R) Wi-Fi 6 AX201", DISCONNECTED, ip="169.254.10.20",
          mask="255.255.0.0"),
    iface(6, "Ethernet 2", "VirtualBox Host-Only Ethernet Adapter", ip="192.168.56.1"),
    iface(7, "Ethernet", "Realtek PCIe GbE Family Controller", ip="192.168.1.20"),
    iface(8, "Loopback", "Adapter for loopback traffic capture",
          UP | npcap.PCAP_IF_LOOPBACK, ip="127.0.0.1", mask="255.0.0.0"),
]


@pytest.mark.parametrize(
    ("query", "index"),
    [
        ("7", 7),
        ("ethernet", 7),  # exact name wins over "Ethernet 2" and "vEthernet"
        ("WI-FI", 2),
        ("realtek", 7),  # unique partial description match
        ("VirtualBox Host-Only Ethernet Adapter", 6),
        (FOUND[3].name, 7),  # the raw device name
    ],
)
def test_find_interface(query, index):
    assert interfaces.find_interface(query, FOUND).index == index


def test_find_interface_ambiguous_lists_candidates():
    with pytest.raises(InterfaceNotFoundError, match="several interfaces") as info:
        interfaces.find_interface("ether", FOUND)
    assert "#6 Ethernet 2" in str(info.value) and "#7 Ethernet" in str(info.value)


def test_find_interface_unknown():
    with pytest.raises(InterfaceNotFoundError, match="no interface matches"):
        interfaces.find_interface("bluetooth", FOUND)
    with pytest.raises(InterfaceNotFoundError, match="no interface #99"):
        interfaces.find_interface("99", FOUND)


def test_default_interface_follows_the_route_to_the_internet(monkeypatch):
    monkeypatch.setattr(interfaces, "default_route_ipv4", lambda: IPv4Address("192.168.1.20"))
    assert interfaces.default_interface(FOUND).friendly_name == "Ethernet"


def test_default_interface_without_route_skips_loopback_and_disconnected(monkeypatch):
    monkeypatch.setattr(interfaces, "default_route_ipv4", lambda: None)
    found = [FOUND[1], FOUND[4], FOUND[3]]  # Wi-Fi (disconnected), Loopback, Ethernet
    assert interfaces.default_interface(found).friendly_name == "Ethernet"


def test_default_interface_with_nothing_found():
    with pytest.raises(InterfaceNotFoundError):
        interfaces.default_interface([])


def test_ipv4_netmask_as_integer():
    assert FOUND[3].ipv4_netmask == 0xFFFFFF00
    assert iface(1, "x", "x").ipv4_netmask is None


def test_default_route_ipv4_returns_a_local_address_or_none():
    ip = interfaces.default_route_ipv4()
    assert ip is None or isinstance(ip, IPv4Address)
