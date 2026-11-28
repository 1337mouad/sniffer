"""Display filters: a matrix of filters x packets, and the errors bad filters produce."""

import struct
from ipaddress import IPv4Address

import pytest

from sniffer.core import linktypes
from sniffer.core.engine import Session
from sniffer.filter import FilterError, compile_filter

from packets import (
    QNAME,
    TS,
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

ME, ROUTER = "02:00:00:00:00:01", "02:00:00:00:00:09"
SYN, ACK, PSH = 0x02, 0x10, 0x08
HALF_SECOND = 500_000_000


def build_packets():
    """(name, bytes, link type) in capture order; frame i arrives at TS + i * 0.5 s."""
    query = dns_message(0x1A2B, 0x0100, [dns_question("example.com", 1)])
    reply = dns_message(0x1A2C, 0x8180, [dns_question("www.example.com", 1)], [
        dns_rr(QNAME, 5, b"\x03cdn\xc0\x10"),
        dns_rr(b"\xc0\x2d", 1, IPv4Address("93.184.216.34").packed)])
    nxdomain = dns_message(0x266D, 0x8183, [dns_question("nope.example", 28)])
    mdns = dns_message(0, 0, [dns_question("_googlecast._tcp.local", 12, qclass=0x8001)])
    dhcp_discover = dhcp(1, 0x3D1D, ME, dhcp_option(53, b"\x01")
                         + dhcp_option(12, b"DESKTOP-TEST") + b"\xff")
    quoted = ipv4(udp(53000, 53, b"q" * 20), 17, src="192.168.1.2", dst="1.1.1.1")[:28]
    mss = struct.pack(">BBH", 2, 4, 1460)

    def out(payload, proto, dst_ip):  # from this machine to the router
        return ethernet(ipv4(payload, proto, src="192.168.1.2", dst=dst_ip), 0x0800,
                        src=ME, dst=ROUTER)

    def back(payload, proto, src_ip):  # from the router to this machine
        return ethernet(ipv4(payload, proto, src=src_ip, dst="192.168.1.2"), 0x0800,
                        src=ROUTER, dst=ME)

    eth = linktypes.ETHERNET
    return [
        ("dns_query", out(udp(53000, 53, query), 17, "1.1.1.1"), eth),
        ("dns_reply", back(udp(53, 53000, reply), 17, "1.1.1.1"), eth),
        ("nxdomain", back(udp(53, 53001, nxdomain), 17, "1.1.1.1"), eth),
        ("tcp_syn", out(tcp(51000, 443, SYN, options=mss), 6, "93.184.216.34"), eth),
        ("tcp_data", back(tcp(443, 51000, PSH | ACK, b"hello world"), 6, "93.184.216.34"), eth),
        ("arp", ethernet(arp(1, ME, "192.168.1.2", "00:00:00:00:00:00", "192.168.1.1"), 0x0806,
                         src=ME, dst="ff:ff:ff:ff:ff:ff"), eth),
        ("ping", null(ipv4(icmp_echo(8, 1, 7), 1, src="127.0.0.1", dst="127.0.0.1")),
         linktypes.NULL),
        ("mdns", ethernet(ipv6(udp(5353, 5353, mdns), 17, src="fe80::1", dst="ff02::fb"),
                          0x86DD, src=ME, dst="33:33:00:00:00:fb"), eth),
        ("dhcp", ethernet(ipv4(udp(68, 67, dhcp_discover), 17, src="0.0.0.0",
                               dst="255.255.255.255"), 0x0800, src=ME, dst="ff:ff:ff:ff:ff:ff"),
         eth),
        ("icmp_error", back(struct.pack(">BBHI", 3, 3, 0, 0) + quoted, 1, "1.1.1.1"), eth),
    ]


@pytest.fixture(scope="module")
def dissected():
    session = Session()
    return {
        name: session.dissect(frame(data, number=i + 1, timestamp_ns=TS + i * HALF_SECOND,
                                    link_type=link_type))
        for i, (name, data, link_type) in enumerate(build_packets())
    }


NAMES = [name for name, _, _ in build_packets()]
ALL = set(NAMES)
IPV4 = ALL - {"arp", "mdns"}

MATRIX = [
    # presence of protocols and fields
    ("", ALL),
    ("frame", ALL),
    ("eth", ALL - {"ping"}),
    ("ip", IPV4),
    ("ipv6", {"mdns"}),
    ("dns", {"dns_query", "dns_reply", "nxdomain"}),
    ("mdns", {"mdns"}),
    ("dns.qry.name", {"dns_query", "dns_reply", "nxdomain", "mdns"}),
    ("tcp", {"tcp_syn", "tcp_data"}),
    ("udp", {"dns_query", "dns_reply", "nxdomain", "mdns", "dhcp", "icmp_error"}),
    ("icmp", {"ping", "icmp_error"}),
    ("arp", {"arp"}),
    ("dhcp", {"dhcp"}),
    ("data", {"ping"}),
    ("tls", {"tcp_data"}),  # bytes on port 443 that are not TLS: "Ignored Unknown Record"
    # logic and precedence
    ("not ip", {"arp", "mdns"}),
    ("!tcp && !udp", {"arp", "ping"}),
    ("not not arp", {"arp"}),
    ("arp or icmp and ip.src == 1.1.1.1", {"arp", "icmp_error"}),
    ("(arp or icmp) and ip.src == 1.1.1.1", {"icmp_error"}),
    ("dns xor udp", {"mdns", "dhcp", "icmp_error"}),
    ("udp.port eq 53 and not ip.src eq 1.1.1.1", {"dns_query"}),
    ("dns || arp", {"dns_query", "dns_reply", "nxdomain", "arp"}),
    # IPv4 / IPv6 addresses and networks
    ("ip.src == 192.168.1.2", {"dns_query", "tcp_syn", "icmp_error"}),
    ("ip.addr == 192.168.1.2",
     {"dns_query", "dns_reply", "nxdomain", "tcp_syn", "tcp_data", "icmp_error"}),
    ("ip.addr == 192.168.0.0/16",
     {"dns_query", "dns_reply", "nxdomain", "tcp_syn", "tcp_data", "icmp_error"}),
    ("ip.addr == 1.1.1.1", {"dns_query", "dns_reply", "nxdomain", "icmp_error"}),
    ("ip.addr != 1.1.1.1", ALL - {"dns_query", "dns_reply", "nxdomain", "icmp_error"}),
    ("ip.src == 1.1.1.1", {"dns_reply", "nxdomain", "icmp_error"}),
    ("ip.src === 1.1.1.1", {"dns_reply", "nxdomain"}),  # every ip.src
    ("ip.src ~= 1.1.1.1", {"dns_query", "tcp_syn", "tcp_data", "ping", "dhcp", "icmp_error"}),
    ("ip.src !== 1.1.1.1", {"dns_query", "tcp_syn", "tcp_data", "ping", "dhcp", "icmp_error"}),
    ("ip.dst == 127.0.0.0/8", {"ping"}),
    # Any pair counts: the ICMP error's outer source is the quoted packet's destination.
    ("ip.src == ip.dst", {"ping", "icmp_error"}),
    ("ip.dst > 200.0.0.0", {"dhcp"}),
    ("ipv6.dst == ff02::/16", {"mdns"}),
    ("ipv6.src == fe80::1", {"mdns"}),
    # MAC addresses and bytes
    ("eth.dst == ff:ff:ff:ff:ff:ff", {"arp", "dhcp"}),
    ("eth.src == 02-00-00-00-00-09", {"dns_reply", "nxdomain", "tcp_data", "icmp_error"}),
    ("eth.addr == 0200.0000.0009",
     {"dns_query", "dns_reply", "nxdomain", "tcp_syn", "tcp_data", "icmp_error"}),
    ("eth.dst contains 33:33", {"mdns"}),
    ('tcp.payload contains "hello"', {"tcp_data"}),
    ("tcp.payload contains 68:65:6c:6c:6f", {"tcp_data"}),
    ('frame contains "hello"', {"tcp_data"}),
    ('tcp contains "world"', {"tcp_data"}),
    ('frame matches "h.llo w"', {"tcp_data"}),
    ('data.data == "abcd"', {"ping"}),
    # ports, sets and ranges
    ("udp.port == 53", {"dns_query", "dns_reply", "nxdomain", "icmp_error"}),
    ("udp.dstport == 53", {"dns_query", "icmp_error"}),
    ("tcp.port in {80 443}", {"tcp_syn", "tcp_data"}),
    ("tcp.port in {1..1024}", {"tcp_syn", "tcp_data"}),
    ("tcp.port in {1 .. 100, 400 .. 500}", {"tcp_syn", "tcp_data"}),
    ("udp.port in {67, 68, 5353}", {"dhcp", "mdns"}),
    ("udp.srcport == udp.dstport", {"mdns"}),
    ("tcp.port == 80", set()),
    ("tcp.port != 80", ALL),  # no tcp.port is 80 (true even without TCP, like Wireshark)
    ("443 == tcp.port", {"tcp_syn", "tcp_data"}),
    ("1000 > tcp.srcport", {"tcp_data"}),
    # numbers, booleans and bits
    ("tcp.flags.syn == 1", {"tcp_syn"}),
    ("tcp.flags.syn", {"tcp_syn", "tcp_data"}),  # the field exists in both
    ("tcp.flags.syn == True && tcp.flags.ack == 0", {"tcp_syn"}),
    ("tcp.flags & 0x02", {"tcp_syn"}),
    ("tcp.flags & 0x18", {"tcp_data"}),
    ("tcp.options.mss_val >= 1400", {"tcp_syn"}),
    ("ip.ttl < 65", IPV4),
    ("ip.ttl in {60..70}", IPV4),
    ("ip.ttl == 0100", IPV4),  # octal, as in Wireshark
    ("ip.ttl == 0x40", IPV4),
    ("frame.len < 50", {"arp", "ping"}),
    ("frame.number == 3", {"nxdomain"}),
    ("count(ip.addr) == 4", {"icmp_error"}),
    ("count(ip.addr) == 2", IPV4 - {"icmp_error"}),
    # names instead of numbers
    ("ip.proto == UDP", {"dns_query", "dns_reply", "nxdomain", "dhcp", "icmp_error"}),
    ("ip.proto == udp", {"dns_query", "dns_reply", "nxdomain", "dhcp", "icmp_error"}),
    ("dns.qry.type == AAAA", {"nxdomain"}),
    ("dns.qry.type == 1", {"dns_query", "dns_reply"}),
    ('dns.flags.rcode == "No such name"', {"nxdomain"}),
    ("arp.opcode == request", {"arp"}),
    ('icmp.type == "Echo (ping) request"', {"ping"}),
    ("dhcp.option.dhcp == Discover", {"dhcp"}),
    ("dns.flags.response == 1 && dns.flags.rcode == 0", {"dns_reply"}),
    # text
    ('dns.qry.name == "example.com"', {"dns_query"}),
    ("dns.qry.name == www.example.com", {"dns_reply"}),
    ('dns.qry.name contains "example"', {"dns_query", "dns_reply", "nxdomain"}),
    (r'dns.qry.name matches "^(www\.)?example\.com$"', {"dns_query", "dns_reply"}),
    ('dns.qry.name matches "(?i)GOOGLECAST"', {"mdns"}),
    ('lower(dns.qry.name) == "_googlecast._tcp.local"', {"mdns"}),
    ('upper(dns.qry.name) contains "NOPE"', {"nxdomain"}),
    ("len(dns.qry.name) > 15", {"mdns"}),
    ("dns.cname contains cdn", {"dns_reply"}),
    ("dns.a == 93.184.216.34", {"dns_reply"}),
    ("dns.qry.qu", {"mdns"}),
    ('dhcp.option.hostname == "DESKTOP-TEST"', {"dhcp"}),
    ('frame.protocols contains "icmp:ip"', {"icmp_error"}),
    # times (frame i arrives at i * 0.5 s)
    ("frame.time_relative >= 2", set(NAMES[4:])),
    ("frame.time_relative < 0.75", {"dns_query", "dns_reply"}),
    ("frame.time_delta == 0.5", set(NAMES[1:])),
    ('frame.time > "2020-01-01"', ALL),
    ('frame.time < "2020-01-01 12:00"', set()),
]


@pytest.mark.parametrize(("text", "expected"), MATRIX, ids=[t or "<empty>" for t, _ in MATRIX])
def test_filter_matrix(dissected, text, expected):
    display_filter = compile_filter(text)
    matched = {name for name, d in dissected.items() if display_filter.matches(d)}
    assert matched == expected


def test_filter_remembers_its_fields():
    assert compile_filter("dns && ip.src == 1.1.1.1").fields == {"dns", "ip.src"}
    assert compile_filter("   ").fields == frozenset()


# --- errors ----------------------------------------------------------------------------------

END = object()
ERRORS = [
    # (filter, the part that should be underlined (END = end of text), message fragment)
    ("ip.srcc == 1.2.3.4", "ip.srcc", 'unknown field "ip.srcc" (did you mean "ip.src"?)'),
    ("ip.src == ", END, 'expected a value after "=="'),
    ("ip.src == 1.2.3.400", "1.2.3.400", "isn't a valid value for ip.src"),
    ("tcp.port == web", "web", "isn't a valid value for tcp.port, which holds a number"),
    ("dns.qry.type == AAAAA", "AAAAA", "use a number or a name: A, NS, CNAME"),
    ("(dns", "(", "never closed"),
    ("dns)", ")", "unexpected \")\""),
    ("dns &&", END, "expected a field or a value"),
    ('dns.qry.name matches "("', '"("', "invalid regular expression"),
    ("tcp.port contains 80", "80", "'contains' works on text and bytes"),
    ("ip.src > ff02::1", "ff02::1", "is an IPv6 address, but ip.src holds IPv4"),
    ('"abc"', '"abc"', "a value on its own isn't a test"),
    ("10.0.0.1", "10.0.0.1", "on its own isn't a test"),
    ('dns.qry.name == "unterminated', '"unterminated', "missing its closing quote"),
    ("frame.len in {1..}", "1..", "complete range"),
    ("udp.port in {}", "{", "empty"),
    ("ip.dst in 1", "1", "expected a set"),
    ("foo(ip.src) > 1", "foo(ip.src)", 'unknown function "foo()"'),
    ("lower(ip.src) == x", "ip.src", "lower() works on text fields"),
    ("ip.src @ 1", "@", "unexpected character '@'"),
    ("1.2.3.4 == 5", "1.2.3.4", "neither side here is a field"),
    ("ip.src == ipv6.src", "ipv6.src", "can't compare ip.src (an IPv4 address) with ipv6.src"),
    ("ip.addr < 10.0.0.0/8", "10.0.0.0/8", "use == with a network"),
    ("tcp.flags.syn == maybe", "maybe", "use 1/0 or True/False"),
    ("frame.time > yesterday", "yesterday", "in local time"),
    ("eth.src == 00:11:22", "00:11:22", "isn't a valid value for eth.src"),
    ("frame contains cafez", "cafez", 'put text in quotes: "GET"'),
    ('dns.qry.name == "ends with a backslash\\', '"ends with a backslash\\',
     "missing its closing quote"),
    ("dns.qry.name contains", END, 'expected a value after "contains"'),
]


@pytest.mark.parametrize(("text", "underlined", "message"), ERRORS,
                         ids=[e[0] for e in ERRORS])
def test_filter_errors_point_at_the_problem(text, underlined, message):
    with pytest.raises(FilterError) as info:
        compile_filter(text)
    error = info.value
    assert message in error.message
    if underlined is END:
        assert error.position == len(text)
    else:
        assert text[error.position:error.position + error.length] == underlined


def test_caret_underlines_the_problem():
    with pytest.raises(FilterError) as info:
        compile_filter("dns && ip.srcc == 1.2.3.4")
    assert info.value.caret("  ") == ("  dns && ip.srcc == 1.2.3.4\n"
                                      "         ^~~~~~~")
    assert str(info.value).endswith("(column 8)")


def test_string_escapes_and_raw_strings(dissected):
    assert compile_filter('frame contains "hello\\x20world"').matches(dissected["tcp_data"])
    assert compile_filter(r'frame matches r"hello\sworld"').matches(dissected["tcp_data"])
    assert compile_filter('frame contains "\\150ello"').matches(dissected["tcp_data"])  # octal h
    # Unknown escapes keep their backslash, so regexes read naturally:
    assert compile_filter('dns.qry.name matches "example\\.com$"').matches(dissected["dns_query"])
    assert not compile_filter('dns.qry.name matches "example\\.co$"').matches(
        dissected["dns_query"])


def test_store_runs_a_filter_over_a_whole_capture(tmp_path):
    from sniffer.core.store import PacketStore
    from sniffer.fileio import PcapngWriter

    path = tmp_path / "mix.pcapng"
    with PcapngWriter(path) as writer:
        for i, (_, data, link_type) in enumerate(build_packets()):
            writer.write(frame(data, number=i + 1, timestamp_ns=TS + i * HALF_SECOND,
                               link_type=link_type))
    with PacketStore.open(path) as store:
        hits = list(store.matching(compile_filter("dns || arp")))
        assert [NAMES[i] for i in hits] == ["dns_query", "dns_reply", "nxdomain", "arp"]
        assert list(store.matching(compile_filter("udp"), indices=[0, 3, 7])) == [0, 7]
        assert mac(ME) in store.frame(5).data  # the ARP sender
