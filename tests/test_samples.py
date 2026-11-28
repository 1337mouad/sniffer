"""Real-world captures from wiki.wireshark.org/SampleCaptures (see tests/captures/README.md).

They aren't committed; each test skips when its file is missing.
"""

from ipaddress import IPv4Address
from pathlib import Path

import pytest

from sniffer.core.engine import Session
from sniffer.fileio.pcap import PcapReader

CAPTURES = Path(__file__).parent / "captures"


def dissect_file(name):
    path = CAPTURES / name
    if not path.exists():
        pytest.skip(f"{name} not downloaded (see tests/captures/README.md)")
    session = Session()
    with PcapReader(path) as reader:
        return [session.dissect(frame) for frame in reader]


def test_dhcp_exchange():
    packets = dissect_file("dhcp.pcap")
    assert [d.columns.info for d in packets] == [
        "DHCP Discover - Transaction ID 0x00003d1d",
        "DHCP Offer - Transaction ID 0x00003d1d",
        "DHCP Request - Transaction ID 0x00003d1e",
        "DHCP ACK - Transaction ID 0x00003d1e",
    ]
    discover, offer, request, ack = packets
    assert str(discover.value("dhcp.hw.mac_addr")) == "00:0b:82:01:fc:42"
    assert offer.value("dhcp.ip.your") == IPv4Address("192.168.0.10")
    assert offer.value("dhcp.option.ip_address_lease_time") == 3600
    assert request.value("dhcp.option.requested_ip_address") == IPv4Address("192.168.0.10")
    assert ack.values("dhcp.option.type") == [53, 58, 59, 51, 54, 1, 255]
    assert all(not d.experts for d in packets)


def test_dns_queries_and_answers():
    packets = dissect_file("dns.cap")
    assert len(packets) == 38
    assert all(d.columns.protocol == "DNS" and not d.experts for d in packets)
    queries = [d for d in packets if not d.value("dns.flags.response")]
    responses = [d for d in packets if d.value("dns.flags.response")]
    assert len(queries) == len(responses) == 19
    info = {d.frame.number: d.columns.info for d in packets}
    assert info[1] == "Standard query 0x1032 TXT google.com"
    assert info[10] == "Standard query response 0x75c0 A www.netbsd.org A 204.152.190.12"
    assert info[16] == "Standard query response 0x8db3 AAAA www.google.com CNAME www.l.google.com"
    assert info[22] == "Standard query response 0x266d No such name AAAA www.example.notginh"
    assert info[26] == "Standard query response 0x5a53 PTR 1.0.0.127.in-addr.arpa PTR localhost"
    assert len(packets[3].values("dns.mx.mail_exchange")) == 6
    assert packets[11].value("dns.aaaa").compressed == "2001:4f8:4:7:2e0:81ff:fe52:9a6b"


def test_ipv4_fragments():
    first, second, reply = dissect_file("ipv4frags.pcap")
    assert (first.value("ip.flags.mf"), first.value("ip.frag_offset")) == (True, 0)
    assert (second.value("ip.flags.mf"), second.value("ip.frag_offset")) == (False, 976)
    assert first.value("ip.id") == second.value("ip.id") == 0xB5D0
    assert first.columns.info == "Fragmented IP protocol (proto=ICMP 1, off=0, ID=b5d0)"
    assert reply.columns.info == "Echo (ping) reply  id=0x13c2, seq=1, ttl=64"
