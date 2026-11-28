"""Link-layer header types: what the first bytes of each frame are.

Capture files store LINKTYPE_* values (https://www.tcpdump.org/linktypes.html).
Live captures report DLT_* values, which are the same numbers except for a few
platform-dependent ones; :func:`from_dlt` converts.
"""

from __future__ import annotations

NULL = 0  # BSD loopback: 4-byte address family in host byte order (Npcap loopback)
ETHERNET = 1
RAW = 101  # raw IPv4/IPv6, no link header
IEEE802_11 = 105
LOOP = 108  # like NULL, but the family is in network byte order
LINUX_SLL = 113
IEEE802_11_RADIOTAP = 127
IPV4 = 228
IPV6 = 229

NAMES = {
    NULL: "Null/Loopback",
    ETHERNET: "Ethernet",
    RAW: "Raw IP",
    IEEE802_11: "802.11",
    LOOP: "OpenBSD loopback",
    LINUX_SLL: "Linux cooked",
    IEEE802_11_RADIOTAP: "802.11 + radiotap",
    IPV4: "Raw IPv4",
    IPV6: "Raw IPv6",
}

_DLT_RAW = 12  # DLT_RAW on Windows, Linux and macOS


def from_dlt(dlt: int) -> int:
    """Convert a DLT_* value from pcap_datalink() into the LINKTYPE_* value files use."""
    return RAW if dlt == _DLT_RAW else dlt


def name(link_type: int) -> str:
    return NAMES.get(link_type, f"link type {link_type}")
