"""Built-in dissectors, checked field by field on hand-built packets."""

import struct
from ipaddress import IPv4Address, IPv6Address

from sniffer.core import linktypes
from sniffer.core.engine import dissect
from sniffer.core.tree import Severity
from sniffer.core.values import MacAddress

from packets import (
    QNAME,
    arp,
    dhcp,
    dhcp_option,
    dns_message,
    dns_name,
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

SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


def eth(payload, ethertype=0x0800, **kwargs):
    return dissect(frame(ethernet(payload, ethertype, **kwargs)))


def no_problems(d):
    return all(e.severity <= Severity.NOTE for e in d.experts)


# --- link layer -------------------------------------------------------------------------


def test_ethernet_fields_and_padding():
    data = ethernet(ipv4(tcp(443, 50932, ACK), 6), 0x0800)
    d = dissect(frame(data + bytes(60 - len(data))))
    assert d.value("eth.type") == 0x0800
    assert d.value("eth.src") == MacAddress.parse("02:00:00:00:00:01")
    assert d.values("eth.addr") == [d.value("eth.dst"), d.value("eth.src")]
    assert d.find("eth.padding").length == 6
    assert d.columns.info == "443 → 50932 [ACK] Seq=1 Ack=1 Win=64240 Len=0"  # no padding
    assert no_problems(d)


def test_broadcast_shows_as_broadcast_in_the_list():
    d = eth(ipv4(udp(68, 67), 17), dst="ff:ff:ff:ff:ff:ff")
    assert d.find("eth.dst").text == "Destination: Broadcast (ff:ff:ff:ff:ff:ff)"
    assert d.value("eth.dst_resolved") == "Broadcast"


def test_vlan_tag():
    d = eth(ipv4(udp(1, 2), 17), vlan=10)
    assert d.value("vlan.id") == 10
    assert d.protocols == "frame:eth:vlan:ip:udp"


def test_unknown_ethertype_is_named_by_number():
    d = eth(bytes(4), 0x9000)
    assert (d.columns.protocol, d.protocols) == ("0x9000", "frame:eth:data")


def test_8023_frame_with_spanning_tree():
    bpdu = bytes([0x42, 0x42, 0x03]) + bytes(35)
    data = mac("01:80:c2:00:00:00") + mac("02:00:00:00:00:01") + struct.pack(">H", len(bpdu))
    d = dissect(frame(data + bpdu))
    assert d.value("eth.len") == 38
    assert d.value("llc.dsap") == 0x42
    assert d.columns.protocol == "STP"


def test_npcap_loopback_ping():
    data = null(ipv4(icmp_echo(8, 1, 7), 1, src="127.0.0.1", dst="127.0.0.1"))
    d = dissect(frame(data, link_type=linktypes.NULL))
    assert d.columns.info == "Echo (ping) request  id=0x0001, seq=7, ttl=64"
    assert d.protocols == "frame:null:ip:icmp:data"
    assert d.value("null.family") == 2


def test_loopback_ipv6_with_windows_family_number():
    data = null(ipv6(udp(1, 2), 17, src="::1", dst="::1"), family=23)
    d = dissect(frame(data, link_type=linktypes.NULL))
    assert d.value("ipv6.src") == IPv6Address("::1")


def test_raw_ip_link_type():
    d = dissect(frame(ipv4(udp(1, 123), 17), link_type=linktypes.RAW))
    assert d.protocols == "frame:raw:ip:udp"


def test_unknown_link_type():
    d = dissect(frame(bytes(10), link_type=4242))
    assert (d.columns.protocol, d.protocols) == ("link type 4242", "frame:data")


# --- ARP ---------------------------------------------------------------------------------


def test_arp_request_reply_and_announcement():
    request = eth(arp(1, "02:00:00:00:00:01", "192.168.1.2", "00:00:00:00:00:00",
                      "192.168.1.1"), 0x0806, dst="ff:ff:ff:ff:ff:ff")
    assert (request.columns.source, request.columns.destination) == (
        "02:00:00:00:00:01", "Broadcast")
    assert request.columns.info == "Who has 192.168.1.1? Tell 192.168.1.2"
    assert request.value("arp.opcode") == 1
    assert request.find("arp").text == "Address Resolution Protocol (request)"

    reply = eth(arp(2, "02:00:00:00:00:09", "192.168.1.1", "02:00:00:00:00:01", "192.168.1.2"),
                0x0806)
    assert reply.columns.info == "192.168.1.1 is at 02:00:00:00:00:09"

    announce = eth(arp(1, "02:00:00:00:00:09", "192.168.1.9", "00:00:00:00:00:00",
                       "192.168.1.9"), 0x0806)
    assert announce.columns.info == "ARP Announcement for 192.168.1.9"


# --- IPv4 / IPv6 ----------------------------------------------------------------------------


def test_ipv4_fields():
    d = eth(ipv4(udp(1, 2), 17, src="10.0.0.1", dst="10.0.0.2"))
    assert d.value("ip.version") == 4
    assert d.value("ip.hdr_len") == 20
    assert d.value("ip.ttl") == 64
    assert d.value("ip.src") == IPv4Address("10.0.0.1")
    assert d.values("ip.addr") == [IPv4Address("10.0.0.1"), IPv4Address("10.0.0.2")]
    assert d.find("ip.proto").text == "Protocol: UDP (17)"
    assert d.find("ip.hdr_len").text == ".... 0101 = Header Length: 20 bytes"
    assert (d.columns.source, d.columns.destination) == ("10.0.0.1", "10.0.0.2")


def test_ipv4_fragment_is_not_dissected_further():
    d = eth(ipv4(bytes(16), 17, fragment=185))
    assert d.value("ip.frag_offset") == 1480
    assert d.columns.info == "Fragmented IP protocol (proto=UDP 17, off=1480, ID=1234)"
    assert d.protocols == "frame:eth:ip:data"


def test_ipv4_bogus_version_and_header_length():
    d = eth(b"\x55" + ipv4(udp(1, 2), 17)[1:])
    assert d.columns.info == "Bogus IP version (5, must be 4)"
    assert any(e.severity is Severity.ERROR for e in d.experts)
    d = eth(b"\x43" + ipv4(udp(1, 2), 17)[1:])
    assert "Bogus IP header length (12" in d.columns.info


def test_ipv4_total_length_zero_from_segmentation_offload():
    packet = bytearray(ipv4(tcp(50000, 4443, ACK, b"x" * 100), 6))
    packet[2:4] = b"\x00\x00"
    d = eth(bytes(packet))
    assert d.columns.info == "50000 → 4443 [ACK] Seq=1 Ack=1 Win=64240 Len=100"
    assert any(e.severity is Severity.NOTE and "offload" in e.label for e in d.experts)


def test_ipv6_hop_by_hop_and_mdns_question():
    hop_by_hop = bytes([17, 0, 1, 4, 0, 0, 0, 0])  # next=UDP, PadN option with 4 bytes
    query = dns_message(0, 0, [dns_question("_googlecast._tcp.local", 12, qclass=0x8001)])
    d = eth(ipv6(udp(5353, 5353, query), 0, extensions=hop_by_hop), 0x86DD)
    assert d.protocols == "frame:eth:ipv6:ipv6.hopopts:udp:mdns"
    assert d.value("ipv6.opt.type") == 1
    assert d.columns.protocol == "MDNS"
    assert d.columns.info == "Standard query 0x0000 PTR _googlecast._tcp.local"
    assert d.value("dns.qry.qu") is True
    assert d.value("dns.qry.class") == 1
    assert d.find("ipv6").length == 48  # header + extension header


def test_ipv6_fragment():
    fragment = bytes([17, 0]) + struct.pack(">HI", (185 << 3) | 1, 0xABCD)
    d = eth(ipv6(bytes(16), 44, extensions=fragment), 0x86DD)
    assert d.value("ipv6.fraghdr.offset") == 1480
    assert d.value("ipv6.fraghdr.more") is True
    assert d.columns.info.startswith("IPv6 fragment (off=1480 more=True ident=0x0000abcd nxt=17")


# --- ICMP / ICMPv6 ---------------------------------------------------------------------------


def test_icmp_error_quotes_the_original_packet_without_touching_columns():
    original = ipv4(udp(53000, 53, b"q" * 20), 17, src="192.168.1.2", dst="1.1.1.1")[:28]
    message = struct.pack(">BBHI", 3, 3, 0, 0) + original
    d = eth(ipv4(message, 1, src="1.1.1.1", dst="192.168.1.2"))
    assert (d.columns.source, d.columns.destination, d.columns.protocol) == (
        "1.1.1.1", "192.168.1.2", "ICMP")
    assert d.columns.info == "Destination unreachable (Port unreachable)"
    assert d.values("ip.src") == [IPv4Address("1.1.1.1"), IPv4Address("192.168.1.2")]
    assert d.values("udp.dstport") == [53]
    assert no_problems(d)  # a short quoted packet is normal, not malformed


def test_icmpv6_neighbor_solicitation():
    target = IPv6Address("fe80::2").packed
    body = struct.pack(">BBHI", 135, 0, 0, 0) + target + bytes([1, 1]) + mac("02:00:00:00:00:01")
    d = eth(ipv6(body, 58, dst="ff02::1:ff00:2"), 0x86DD)
    assert d.columns.info == "Neighbor Solicitation for fe80::2 from 02:00:00:00:00:01"
    assert d.value("icmpv6.nd.ns.target_address") == IPv6Address("fe80::2")


def test_icmpv6_router_advertisement_with_prefix():
    body = struct.pack(">BBHBBHII", 134, 0, 0, 64, 0x40, 1800, 0, 0)
    body += struct.pack(">BBBBII4s16s", 3, 4, 64, 0xC0, 2592000, 604800, bytes(4),
                        IPv6Address("2001:db8::").packed)
    body += bytes([1, 1]) + mac("02:00:00:00:00:fe")
    d = eth(ipv6(body, 58, dst="ff02::1"), 0x86DD)
    assert d.columns.info == "Router Advertisement from 02:00:00:00:00:fe"
    assert d.value("icmpv6.nd.ra.flag.o") is True
    assert d.value("icmpv6.opt.prefix") == IPv6Address("2001:db8::")
    assert any("2001:db8::/64" in n.text for n in d.walk())


def test_icmpv6_zero_length_option_stops_safely():
    body = struct.pack(">BBHI", 133, 0, 0, 0) + bytes([1, 0, 0, 0, 0, 0, 0, 0])
    d = eth(ipv6(body, 58), 0x86DD)
    assert any("Option length is 0" in e.label for e in d.experts)


# --- TCP / UDP --------------------------------------------------------------------------------


def test_tcp_syn_with_options():
    options = (struct.pack(">BBH", 2, 4, 1460) + b"\x01" + bytes([3, 3, 8]) + bytes([4, 2])
               + struct.pack(">BBII", 8, 10, 12345, 0))
    d = eth(ipv4(tcp(51000, 443, SYN, options=options), 6))
    assert d.columns.info == "51000 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 WS=256 SACK_PERM"
    assert d.value("tcp.hdr_len") == 40
    assert d.value("tcp.options.mss_val") == 1460
    assert d.value("tcp.options.wscale.multiplier") == 256
    assert d.value("tcp.options.timestamp.tsval") == 12345
    assert (d.value("tcp.flags.syn"), d.value("tcp.flags.ack")) == (True, False)
    assert d.value("tcp.flags.str") == "··········S·"
    assert d.find("tcp.options").text.startswith(
        "Options: (20 bytes), Maximum segment size, No-Operation (NOP), Window scale")
    assert d.values("tcp.port") == [51000, 443]


def test_tcp_flags_in_wireshark_order_and_payload():
    d = eth(ipv4(tcp(51000, 4443, FIN | PSH | ACK, b"x" * 10), 6))
    assert d.columns.info == "51000 → 4443 [FIN, PSH, ACK] Seq=1 Ack=1 Win=64240 Len=10"
    assert d.find("tcp.flags").text == "Flags: 0x019 (FIN, PSH, ACK)"
    assert d.value("tcp.payload") == b"x" * 10
    assert d.protocols == "frame:eth:ip:tcp:data"


def test_tcp_bad_option_length_is_flagged_and_payload_still_shown():
    d = eth(ipv4(tcp(1, 2, ACK, b"abc", options=bytes([2, 1, 0, 0])), 6))
    assert any("bad length 1" in e.label for e in d.experts)
    assert d.value("data.data") == b"abc"


def test_tcp_bogus_header_length():
    segment = bytearray(tcp(1, 2, ACK))
    segment[12] = 0x30  # 3 words = 12 bytes
    d = eth(ipv4(bytes(segment), 6))
    assert "[Bogus TCP header length]" in d.columns.info


def test_udp_length_and_ports():
    d = eth(ipv4(udp(40000, 9999, b"hello"), 17))
    assert d.columns.info == "40000 → 9999 Len=5"
    assert d.value("udp.length") == 13
    assert d.values("udp.port") == [40000, 9999]


# --- DNS ---------------------------------------------------------------------------------


def dns_over_udp(message, sport=53000, dport=53):
    return eth(ipv4(udp(sport, dport, message), 17))


def test_dns_query():
    d = dns_over_udp(dns_message(0x1A2B, 0x0100, [dns_question("example.com", 1)]))
    assert d.columns.protocol == "DNS"
    assert d.columns.info == "Standard query 0x1a2b A example.com"
    assert d.value("dns.qry.name") == "example.com"
    assert (d.value("dns.flags.response"), d.value("dns.flags.recdesired")) == (False, True)
    assert d.find("dns").text == "Domain Name System (query)"


def test_dns_response_with_compressed_names():
    # The question name "www.example.com" starts at offset 12; "example.com" at 16.
    # Answer 1 starts at 33 (12 + 21) and its RDATA at 45 (0x2d).
    cname = dns_rr(QNAME, 5, b"\x03cdn\xc0\x10")
    a = dns_rr(b"\xc0\x2d", 1, IPv4Address("93.184.216.34").packed)
    msg = dns_message(0x1A2B, 0x8180, [dns_question("www.example.com", 1)], [cname, a])
    d = dns_over_udp(msg, sport=53, dport=53000)
    assert d.columns.info == (
        "Standard query response 0x1a2b A www.example.com CNAME cdn.example.com A 93.184.216.34")
    assert d.values("dns.resp.name") == ["www.example.com", "cdn.example.com"]
    assert d.value("dns.cname") == "cdn.example.com"
    assert d.value("dns.a") == IPv4Address("93.184.216.34")
    assert d.find("dns.resp.ttl").text == "Time to live: 300 (5 minutes)"
    assert no_problems(d)


def test_dns_record_types():
    answers = [
        dns_rr(QNAME, 28, IPv6Address("2001:db8::1").packed),
        dns_rr(QNAME, 15, struct.pack(">H", 10) + dns_name("mail.example.com")),
        dns_rr(QNAME, 16, b"\x05hello\x05world"),
        dns_rr(QNAME, 33, struct.pack(">HHH", 0, 5, 443) + dns_name("srv.example.com")),
        dns_rr(QNAME, 65, struct.pack(">H", 1) + b"\x00"
               + struct.pack(">HH", 1, 6) + b"\x02h3\x02h2"
               + struct.pack(">HH", 4, 4) + IPv4Address("1.2.3.4").packed),
    ]
    soa = dns_rr(QNAME, 6, dns_name("ns1.example.com") + dns_name("admin.example.com")
                 + struct.pack(">IIIII", 2026112501, 7200, 3600, 1209600, 300))
    opt = dns_name("") + struct.pack(">HHIH", 41, 1232, 0x00008000, 4) + struct.pack(">HH", 10, 0)
    msg = dns_message(7, 0x8180, [dns_question("example.com", 255)], answers, [soa], [opt])
    d = dns_over_udp(msg, sport=53, dport=53000)
    assert d.value("dns.aaaa") == IPv6Address("2001:db8::1")
    assert (d.value("dns.mx.preference"), d.value("dns.mx.mail_exchange")) == (
        10, "mail.example.com")
    assert d.values("dns.txt") == ["hello", "world"]
    assert (d.value("dns.srv.port"), d.value("dns.srv.target")) == (443, "srv.example.com")
    assert d.values("dns.svcb.svcparam.alpn.id") == ["h3", "h2"]
    assert d.value("dns.svcb.svcparam.ipv4hint.ip") == IPv4Address("1.2.3.4")
    assert d.value("dns.soa.serial_number") == 2026112501
    assert d.value("dns.rr.udp_payload_size") == 1232
    assert d.value("dns.resp.z.do") is True
    assert d.value("dns.opt.code") == 10
    assert "MX 10 mail.example.com" in d.columns.info
    assert "SRV 0 5 443 srv.example.com" in d.columns.info
    assert no_problems(d)


def test_dns_error_reply_in_info():
    msg = dns_message(0x266D, 0x8183, [dns_question("nope.example", 28)])
    d = dns_over_udp(msg, sport=53, dport=53000)
    assert d.columns.info == "Standard query response 0x266d No such name AAAA nope.example"
    assert d.value("dns.flags.rcode") == 3


def test_dns_compression_loop_is_malformed_and_does_not_hang():
    points_at_itself = b"\xc0\x0c\x00\x01\x00\x01"  # name at offset 12 = pointer to offset 12
    msg = dns_message(1, 0x0100)[:4] + struct.pack(">HHHH", 1, 0, 0, 0) + points_at_itself
    d = dns_over_udp(msg)
    assert d.malformed
    assert any("compression pointers form a loop" in e.label for e in d.experts)
    assert d.columns.info.endswith("[Malformed Packet]")


def test_dns_over_tcp():
    msg = dns_message(0x4242, 0x0100, [dns_question("example.com", 1)])
    d = eth(ipv4(tcp(50000, 53, PSH | ACK, struct.pack(">H", len(msg)) + msg), 6))
    assert d.protocols == "frame:eth:ip:tcp:dns"
    assert d.columns.info == "Standard query 0x4242 A example.com"
    dns = d.find("dns")
    assert dns.children[0].field.abbrev == "dns.length"
    assert d.value("dns.length") == len(msg)


def test_dns_over_tcp_split_across_segments():
    d = eth(ipv4(tcp(50000, 53, PSH | ACK, struct.pack(">H", 500) + bytes(20)), 6))
    assert d.columns.info.endswith("[TCP segment of a reassembled PDU]")
    assert d.value("tcp.pdu.size") == 502
    assert not d.malformed


def test_llmnr_query():
    d = dns_over_udp(dns_message(5, 0, [dns_question("printer", 1)]), dport=5355)
    assert (d.columns.protocol, d.columns.info) == ("LLMNR", "Standard query 0x0005 A printer")


# --- DHCP --------------------------------------------------------------------------------


def dhcp_over_udp(payload, sport=68, dport=67):
    return eth(ipv4(udp(sport, dport, payload), 17, src="0.0.0.0", dst="255.255.255.255"))


def test_dhcp_discover():
    options = (dhcp_option(53, b"\x01") + dhcp_option(61, b"\x01" + mac("02:00:00:00:00:01"))
               + dhcp_option(12, b"DESKTOP-TEST") + dhcp_option(55, bytes([1, 3, 6, 15]))
               + b"\xff" + bytes(4))
    d = dhcp_over_udp(dhcp(1, 0x3D1D, "02:00:00:00:00:01", options))
    assert d.columns.protocol == "DHCP"
    assert d.columns.info == "DHCP Discover - Transaction ID 0x00003d1d"
    assert d.find("dhcp").text == "Dynamic Host Configuration Protocol (Discover)"
    assert d.value("dhcp.hw.mac_addr") == MacAddress.parse("02:00:00:00:00:01")
    assert d.value("dhcp.option.hostname") == "DESKTOP-TEST"
    assert d.values("dhcp.option.request_list_item") == [1, 3, 6, 15]
    assert d.value("dhcp.option.client_id.mac") == MacAddress.parse("02:00:00:00:00:01")
    assert d.values("dhcp.option.type") == [53, 61, 12, 55, 255]
    assert d.value("dhcp.flags.bc") is True
    assert d.find("dhcp.option.padding").length == 4
    assert d.find("dhcp.server").text == "Server host name not given"
    assert no_problems(d)


def test_dhcp_ack_with_lease_and_servers():
    ip = lambda text: IPv4Address(text).packed  # noqa: E731
    options = (dhcp_option(53, b"\x05") + dhcp_option(1, ip("255.255.255.0"))
               + dhcp_option(3, ip("192.168.1.1")) + dhcp_option(6, ip("1.1.1.1") + ip("8.8.8.8"))
               + dhcp_option(51, struct.pack(">I", 86400)) + dhcp_option(54, ip("192.168.1.1"))
               + b"\xff")
    d = dhcp_over_udp(dhcp(2, 7, "02:00:00:00:00:01", options, your_ip="192.168.1.50"),
                      sport=67, dport=68)
    assert d.columns.info == "DHCP ACK - Transaction ID 0x00000007"
    assert d.value("dhcp.ip.your") == IPv4Address("192.168.1.50")
    assert d.value("dhcp.option.subnet_mask") == IPv4Address("255.255.255.0")
    assert d.values("dhcp.option.domain_name_server") == [IPv4Address("1.1.1.1"),
                                                          IPv4Address("8.8.8.8")]
    assert d.find("dhcp.option.ip_address_lease_time").text == (
        "IP Address Lease Time: 86400 (1 day)")
    assert d.find("dhcp.option.type").text == "Option: (53) DHCP Message Type (ACK)"


def test_bootp_without_magic_cookie():
    d = dhcp_over_udp(dhcp(1, 9, "02:00:00:00:00:01", b"", cookie=0))
    assert d.columns.protocol == "BOOTP"
    assert d.columns.info == "Boot Request - Transaction ID 0x00000009"


def test_dhcp_option_running_past_the_end_is_malformed():
    d = dhcp_over_udp(dhcp(1, 9, "02:00:00:00:00:01", dhcp_option(53, b"\x01") + b"\x0c\x32ab"))
    assert d.malformed
