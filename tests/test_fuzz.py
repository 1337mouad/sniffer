"""Hostile input: cut and corrupt valid packets in many ways; the dissectors must never break.

"Break" means a Python exception escaping a dissector (reported as "Dissector bug"),
as opposed to a malformed-packet report, which is the correct reaction to garbage.
"""

import random
import struct
from ipaddress import IPv4Address, IPv6Address

import pytest

from sniffer.core import linktypes
from sniffer.core.engine import dissect

from packets import (
    QNAME,
    arp,
    dhcp,
    dhcp_option,
    dns_message,
    dns_question,
    dns_rr,
    ethernet,
    frame,
    icmp_echo,
    ipv4,
    ipv6,
    mac,
    null,
    tcp,
    udp,
)

SAMPLES = {
    "tcp-syn": ethernet(ipv4(tcp(1, 443, 0x02, options=bytes([2, 4, 5, 180, 1, 3, 3, 8])), 6),
                        0x0800),
    "dns-response": ethernet(ipv4(udp(53, 5000, dns_message(
        1, 0x8180, [dns_question("www.example.com", 1)],
        [dns_rr(QNAME, 5, b"\x03cdn\xc0\x10"),
         dns_rr(b"\xc0\x2d", 1, IPv4Address("1.2.3.4").packed)])), 17), 0x0800),
    "dhcp": ethernet(ipv4(udp(68, 67, dhcp(1, 1, "02:00:00:00:00:01",
                                           dhcp_option(53, b"\x01") + dhcp_option(12, b"pc")
                                           + b"\xff")), 17), 0x0800),
    "arp": ethernet(arp(1, "02:00:00:00:00:01", "10.0.0.1", "00:00:00:00:00:00", "10.0.0.2"),
                    0x0806),
    "icmpv6-ns": ethernet(ipv6(struct.pack(">BBHI", 135, 0, 0, 0)
                               + IPv6Address("fe80::2").packed + bytes([1, 1])
                               + mac("02:00:00:00:00:01"), 58), 0x86DD),
    "icmp-error": ethernet(ipv4(struct.pack(">BBHI", 3, 3, 0, 0)
                                + ipv4(udp(1, 53, b"q" * 20), 17)[:28], 1), 0x0800),
    "loopback-ping": null(ipv4(icmp_echo(8, 1, 1), 1)),
}


def bugs(data, link_type):
    d = dissect(frame(data, link_type=link_type))
    return [e.label for e in d.experts if "Dissector bug" in e.label]


def link_type_of(name):
    return linktypes.NULL if name == "loopback-ping" else linktypes.ETHERNET


@pytest.mark.parametrize("name", SAMPLES)
def test_every_truncation(name):
    data, lt = SAMPLES[name], link_type_of(name)
    for cut in range(len(data) + 1):
        assert not bugs(data[:cut], lt), f"{name} cut to {cut} bytes"
        # Also as if the snaplen cut it (original length kept):
        d = dissect(frame(data[:cut], link_type=lt, original_length=len(data)))
        assert not [e for e in d.experts if "Dissector bug" in e.label]


@pytest.mark.parametrize("name", SAMPLES)
def test_random_corruption(name):
    data, lt = SAMPLES[name], link_type_of(name)
    rng = random.Random(f"sniffer-{name}")  # reproducible
    for _ in range(300):
        mutated = bytearray(data)
        for _ in range(rng.randint(1, 6)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        assert not bugs(bytes(mutated), lt), f"{name}: {mutated.hex()}"


def test_random_bytes_on_every_link_type():
    rng = random.Random("sniffer-noise")
    for link_type in (linktypes.ETHERNET, linktypes.NULL, linktypes.RAW, linktypes.LOOP):
        for _ in range(300):
            noise = bytes(rng.randrange(256) for _ in range(rng.randint(0, 120)))
            assert not bugs(noise, link_type), f"link type {link_type}: {noise.hex()}"
