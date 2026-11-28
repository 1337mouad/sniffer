import ctypes
import itertools
import sys
from ipaddress import IPv4Address, IPv6Address

import pytest

from sniffer.capture import interfaces, npcap
from sniffer.capture.interfaces import Address, Interface

from fakes import build_device_list, decode, sockaddr_buffer

WIFI_FLAGS = (
    npcap.PCAP_IF_UP
    | npcap.PCAP_IF_RUNNING
    | npcap.PCAP_IF_WIRELESS
    | npcap.PCAP_IF_CONNECTION_STATUS_CONNECTED
)
WIFI_NAME = r"\Device\NPF_{11111111-2222-3333-4444-555555555555}"


def test_walk_devices_reads_names_flags_and_addresses():
    head, _keep = build_device_list(
        [
            (
                WIFI_NAME,
                "Intel(R) Wi-Fi 6 AX201",
                WIFI_FLAGS,
                [
                    ("192.168.1.23", "255.255.255.0", "192.168.1.255"),
                    # Npcap reports an IPv6 "broadcast"; it should be dropped.
                    ("fe80::1%12", "ffff:ffff:ffff:ffff::", "fe80::ffff:ffff:ffff:ffff"),
                ],
            ),
            (r"\Device\NPF_Loopback", "Adapter for loopback traffic capture",
             npcap.PCAP_IF_LOOPBACK | npcap.PCAP_IF_UP, []),
        ]
    )

    wifi, loopback = interfaces.walk_devices(head, decode)

    assert (wifi.index, wifi.name, wifi.description) == (1, WIFI_NAME, "Intel(R) Wi-Fi 6 AX201")
    assert wifi.is_wireless and wifi.is_up and not wifi.is_loopback
    assert wifi.connection_status == "connected"
    assert [str(a) for a in wifi.ipv4] == ["192.168.1.23/24"]
    assert wifi.ipv4[0].broadcast == IPv4Address("192.168.1.255")
    assert [str(a) for a in wifi.ipv6] == ["fe80::1%12/64"]
    assert wifi.ipv6[0].broadcast is None

    assert loopback.index == 2
    assert loopback.is_loopback
    assert loopback.addresses == ()


def test_walk_devices_handles_empty_list():
    assert interfaces.walk_devices(ctypes.POINTER(npcap.pcap_if)(), decode) == []


def test_unknown_address_family_is_ignored():
    buf = sockaddr_buffer("10.0.0.1", family=0)
    assert interfaces.sockaddr_to_ip(ctypes.cast(buf, ctypes.POINTER(npcap.sockaddr))) is None
    assert interfaces.sockaddr_to_ip(ctypes.POINTER(npcap.sockaddr)()) is None


def test_global_ipv6_keeps_no_scope():
    buf = sockaddr_buffer("2001:db8::5")
    ip = interfaces.sockaddr_to_ip(ctypes.cast(buf, ctypes.POINTER(npcap.sockaddr)))
    assert ip == IPv6Address("2001:db8::5")


def test_address_without_netmask_has_no_prefix():
    assert str(Address(IPv4Address("10.0.0.7"))) == "10.0.0.7"


@pytest.mark.parametrize(
    ("flags", "words"),
    [
        (WIFI_FLAGS, ["up", "connected", "wireless"]),
        (npcap.PCAP_IF_CONNECTION_STATUS_DISCONNECTED, ["down", "disconnected"]),
        (npcap.PCAP_IF_UP | npcap.PCAP_IF_LOOPBACK
         | npcap.PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE, ["up", "loopback"]),
    ],
)
def test_status_words(flags, words):
    assert Interface(1, "dev", "", flags).status_words() == words


def test_display_name_falls_back_to_description_then_device():
    assert Interface(1, "dev", "Some adapter", 0, friendly_name="Wi-Fi").display_name == "Wi-Fi"
    assert Interface(1, "dev", "Some adapter", 0).display_name == "Some adapter"
    assert Interface(1, "dev", "", 0).display_name == "dev"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows registry")
def test_npcap_loopback_is_named_loopback():
    iface = Interface(1, r"\Device\NPF_Loopback", "", npcap.PCAP_IF_LOOPBACK)
    assert interfaces.friendly_name(iface) == "Loopback"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows registry")
def test_unknown_guid_has_no_connection_name():
    unknown = r"\Device\NPF_{00000000-0000-0000-0000-000000000000}"
    assert interfaces.windows_connection_name(unknown) is None
    assert interfaces.windows_connection_name("not-a-device") is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows registry")
def test_connection_name_matches_windows_registry():
    import winreg

    # Find any adapter on this machine that has a connection name, and check we read it.
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, interfaces._NETWORK_KEY) as network:
        for i in itertools.count():
            try:
                guid = winreg.EnumKey(network, i)
            except OSError:
                pytest.skip("no named network connections on this machine")
            try:
                with winreg.OpenKey(network, rf"{guid}\Connection") as conn:
                    expected, _ = winreg.QueryValueEx(conn, "Name")
            except OSError:
                continue
            if guid.startswith("{") and expected:
                break

    assert interfaces.windows_connection_name(rf"\Device\NPF_{guid}") == expected


@pytest.mark.npcap
@pytest.mark.skipif(not npcap.is_available(), reason="Npcap/libpcap not installed")
def test_real_interfaces_are_listed():
    found = interfaces.list_interfaces()
    assert found, "Npcap is installed but returned no interfaces"
    assert [i.index for i in found] == list(range(1, len(found) + 1))
    assert all(i.name for i in found)
