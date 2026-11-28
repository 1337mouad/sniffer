"""Analysis tools: TCP analysis, stream indexes, passive names, MAC vendors, coloring,
follow stream, statistics, and "Apply as Filter" expressions."""

import struct
from ipaddress import IPv4Address

import pytest

from sniffer import resolve
from sniffer.analysis.coloring import (
    ColoringRule,
    Colorizer,
    default_rules,
    load_rules,
    rules_path,
    save_rules,
)
from sniffer.analysis.follow import follow, stream_of
from sniffer.analysis.stats import Statistics
from sniffer.core.engine import Session, dissect
from sniffer.core.store import PacketStore
from sniffer.core.tree import Severity
from sniffer.fileio import PcapngWriter
from sniffer.filter import compile_filter, field_filter
from sniffer.ui.stats_dialog import conversation_filter
from test_filter import HALF_SECOND, build_packets

from packets import (
    QNAME,
    TS,
    dhcp,
    dhcp_option,
    dns_message,
    dns_question,
    dns_rr,
    ethernet,
    frame,
    ipv4,
    tcp,
    udp,
)
from tcp_scenario import REQUEST, A, B, C, D, frames


@pytest.fixture(scope="module")
def scenario():
    session = Session()
    return {f.number: session.dissect(f) for f in frames()}


def flags(d) -> list[str]:
    node = d.find("tcp.analysis.flags")
    return [c.field.abbrev.removeprefix("tcp.analysis.") for c in node.children
            if "duplicate_ack_" not in c.field.abbrev] if node else []


def write(path, packets):
    with PcapngWriter(path) as writer:
        for f in packets:
            writer.write(f)
    return path


# --- TCP analysis -------------------------------------------------------------------------


def test_relative_sequence_numbers_and_handshake(scenario):
    syn, syn_ack, ack, request = (scenario[n] for n in (1, 2, 3, 4))
    assert syn.columns.info == "50000 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 WS=256"
    assert syn_ack.columns.info == (
        "80 → 50000 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0 MSS=1460 WS=128")
    assert ack.columns.info == "50000 → 80 [ACK] Seq=1 Ack=1 Win=128512 Len=0"
    assert (ack.value("tcp.window_size"), ack.value("tcp.window_size_scalefactor")) == (128512, 256)
    assert (request.value("tcp.seq"), request.value("tcp.nxtseq"), request.value("tcp.ack")) == (
        1, 19, 1)
    assert request.value("tcp.seq_raw") == 1001  # raw stays available
    assert {d.value("tcp.stream") for n, d in scenario.items() if n <= 17} == {0}


def test_ack_rtt_and_bytes_in_flight(scenario):
    ack = scenario[5]
    assert ack.value("tcp.analysis.acks_frame") == 4
    assert ack.value("tcp.analysis.ack_rtt") == 1_000_000  # 1 ms after the request
    assert scenario[8].value("tcp.analysis.acks_frame") == 6
    assert scenario[7].value("tcp.analysis.bytes_in_flight") == 200  # A and B, unACKed


@pytest.mark.parametrize(("number", "expected", "prefix"), [
    (9, ["duplicate_ack"], "[TCP Dup ACK 8#1] "),
    (10, ["duplicate_ack"], "[TCP Dup ACK 8#2] "),
    (11, ["fast_retransmission"], "[TCP Fast Retransmission] "),
    (12, ["spurious_retransmission"], "[TCP Spurious Retransmission] "),
    (13, ["zero_window"], "[TCP ZeroWindow] "),
    (14, ["lost_segment"], "[TCP Previous segment not captured] "),
    (15, ["out_of_order"], "[TCP Out-Of-Order] "),
    (16, ["keep_alive"], "[TCP Keep-Alive] "),
])
def test_analysis_flags(scenario, number, expected, prefix):
    d = scenario[number]
    assert flags(d) == expected
    assert d.columns.info.startswith(prefix)
    assert compile_filter(f"tcp.analysis.{expected[0]}").matches(d)
    assert compile_filter("tcp.analysis.flags").matches(d)
    assert d.experts and all(e.severity in (Severity.NOTE, Severity.WARNING) for e in d.experts)


def test_clean_segments_have_no_flags(scenario):
    for number in (1, 2, 3, 4, 5, 6, 7, 8, 17):
        assert flags(scenario[number]) == [], number
    assert scenario[9].value("tcp.analysis.duplicate_ack_frame") == 8


def test_port_reuse_after_reset_starts_a_new_stream(scenario):
    assert scenario[18].value("tcp.stream") == 1
    assert scenario[18].value("tcp.seq") == 0


def test_capture_starting_mid_connection():
    data = ethernet(ipv4(tcp(443, 50000, ACK := 0x10, b"x" * 10, seq=777, ack=888), 6), 0x0800)
    d = dissect(frame(data))
    assert (d.value("tcp.seq"), d.value("tcp.ack")) == (1, 1)
    assert d.value("tcp.window_size_scalefactor") == -1  # unknown: no SYN seen
    assert ACK == 0x10


def test_store_catches_up_before_dissecting_out_of_order(tmp_path):
    path = write(tmp_path / "tcp.pcapng", frames())
    with PacketStore.open(path) as store:
        assert store.analyzed == 0
        d = store.dissect(10)  # frame 11 first, as if clicked in the GUI
        assert flags(d) == ["fast_retransmission"]
        assert store.analyzed == 11
        assert flags(store.dissect(10)) == ["fast_retransmission"]  # same answer again
        assert store.analyze() == len(store)


def test_udp_stream_indexes():
    session = Session()
    a = session.dissect(frame(ethernet(ipv4(udp(1000, 53), 17, src="10.0.0.1", dst="1.1.1.1"),
                                       0x0800), number=1))
    b = session.dissect(frame(ethernet(ipv4(udp(1001, 53), 17, src="10.0.0.1", dst="1.1.1.1"),
                                       0x0800), number=2))
    back = session.dissect(frame(ethernet(ipv4(udp(53, 1000), 17, src="1.1.1.1", dst="10.0.0.1"),
                                          0x0800), number=3))
    assert [d.value("udp.stream") for d in (a, b, back)] == [0, 1, 0]


# --- passive names and vendors ----------------------------------------------------------------


def test_names_learned_from_dns_answers_are_shown_later():
    session = Session()
    answer = dns_message(1, 0x8180, [dns_question("example.com", 1)],
                         [dns_rr(QNAME, 1, IPv4Address("93.184.216.34").packed)])
    session.dissect(frame(ethernet(ipv4(udp(53, 5000, answer), 17, src="1.1.1.1",
                                        dst="10.0.0.1"), 0x0800), number=1))
    later = session.dissect(frame(ethernet(ipv4(tcp(5001, 443, 0x02), 6, src="10.0.0.1",
                                                dst="93.184.216.34"), 0x0800), number=2))
    assert session.state["names"]["93.184.216.34"] == "example.com"
    assert later.value("ip.dst_host") == "example.com"
    assert compile_filter('ip.host == "example.com"').matches(later)
    assert later.find("ip.host").hidden


def test_names_learned_from_dhcp_requests():
    options = (dhcp_option(53, b"\x03") + dhcp_option(50, IPv4Address("192.168.1.50").packed)
               + dhcp_option(12, b"my-laptop") + b"\xff")
    session = Session()
    session.dissect(frame(ethernet(ipv4(udp(68, 67, dhcp(1, 7, "02:00:00:00:00:01", options)),
                                        17, src="0.0.0.0", dst="255.255.255.255"), 0x0800)))
    assert session.state["names"] == {"192.168.1.50": "my-laptop"}


def test_vendor_labels_builtin():
    db = resolve.vendors()
    assert db.label("08:00:27:12:34:56") == "VirtualBox_12:34:56"
    assert db.label("ff:ff:ff:ff:ff:ff") == "Broadcast"
    assert db.label("01:00:5e:7f:ff:fa") == "IPv4mcast_7f:ff:fa"
    assert db.label("33:33:00:00:00:fb") == "IPv6mcast_00:00:00:fb"
    assert db.label("00:1b:21:aa:bb:cc") == "00:1b:21:aa:bb:cc"  # unknown without the IEEE list
    d = dissect(frame(ethernet(b"", 0x9000, src="08:00:27:00:00:01")))
    assert d.find("eth").text.startswith(
        "Ethernet II, Src: VirtualBox_00:00:01 (08:00:27:00:00:01)")
    assert d.value("eth.src.oui_resolved") == "VirtualBox"


def ieee_csv(rows: int) -> str:
    lines = ["Registry,Assignment,Organization Name,Organization Address"]
    lines.append('MA-L,001B21,"Intel Corporate",Somewhere')
    lines += [f"MA-L,{i:06X},Vendor{i} Inc,Address" for i in range(0x100000, 0x100000 + rows)]
    return "\n".join(lines)


def test_ieee_list_is_loaded_from_the_config_folder(isolated_config):
    (isolated_config / "oui.csv").write_text(ieee_csv(10), encoding="utf-8")
    resolve.vendors.cache_clear()
    assert resolve.vendors().label("00:1b:21:aa:bb:cc") == "Intel_aa:bb:cc"
    assert resolve.short_name("TP-LINK TECHNOLOGIES CO.,LTD.") == "TP-LINK"


def test_ieee_download(tmp_path, isolated_config):
    source = tmp_path / "remote.csv"
    source.write_text(ieee_csv(1500), encoding="utf-8")
    assert resolve.download_ieee(url=source.as_uri()) == 1501
    assert (isolated_config / "oui.csv").exists()
    small = tmp_path / "small.csv"
    small.write_text(ieee_csv(5), encoding="utf-8")
    with pytest.raises(ValueError, match="only 6 vendors"):
        resolve.download_ieee(url=small.as_uri())
    assert resolve.vendors().lookup("00:1b:21:00:00:00") == "Intel"  # old list kept


# --- coloring -------------------------------------------------------------------------------


def test_default_rules_compile_and_first_match_wins(scenario):
    colorizer = Colorizer(default_rules())
    assert colorizer.errors == {}
    names = [rule.name for rule in default_rules()]
    assert names[colorizer(scenario[1])] == "TCP SYN/FIN"
    assert names[colorizer(scenario[11])] == "Bad TCP"
    assert names[colorizer(scenario[17])] == "TCP RST"
    assert names[colorizer(scenario[16])] == "HTTP"  # port 80; keep-alives aren't "Bad TCP"


def test_invalid_rules_are_skipped():
    rules = [ColoringRule("broken", "tcp.nope == 1"), ColoringRule("all", "frame")]
    colorizer = Colorizer(rules)
    assert "unknown field" in colorizer.errors[0]
    assert colorizer(dissect(frame(ethernet(b"", 0x9000)))) == 1


def test_rules_file_round_trip(isolated_config):
    assert load_rules() == default_rules()  # nothing saved yet
    custom = [ColoringRule("mine", "dns", "#000000", "#ffcc00", enabled=False)]
    assert save_rules(custom) == rules_path()
    assert load_rules() == custom
    rules_path().write_text("{not json", encoding="utf-8")
    assert load_rules() == default_rules()


# --- follow stream ----------------------------------------------------------------------------


def test_follow_tcp_reassembles_in_order_without_duplicates(tmp_path):
    with PacketStore.open(write(tmp_path / "tcp.pcapng", frames())) as store:
        assert stream_of(store.dissect(3)) == ("tcp", 0)
        stream = follow(store, "tcp", 0)
    assert stream.endpoints == ("10.0.0.1:50000", "10.0.0.2:80")
    assert stream.data(0) == REQUEST
    assert stream.data(1) == A + B + C + D  # retransmissions dropped, the late gap put back
    assert stream.text(0) == "GET / HTTP/1.1\r\n\r\n"
    assert [c.direction for c in stream.chunks] == [0, 1]
    assert stream.filter == "tcp.stream == 0"
    assert "00000000  47 45 54 20" in stream.text(0, hex_dump=True)


def test_follow_udp_and_missing_streams(tmp_path):
    packets = [frame(ethernet(ipv4(udp(5000, 9999, b"ping"), 17), 0x0800), number=1),
               frame(ethernet(ipv4(udp(9999, 5000, b"pong"), 17, src="93.184.216.34",
                                   dst="192.168.1.2"), 0x0800), number=2)]
    with PacketStore.open(write(tmp_path / "udp.pcapng", packets)) as store:
        stream = follow(store, "udp", 0)
        assert (stream.data(0), stream.data(1)) == (b"ping", b"pong")
        with pytest.raises(LookupError, match="no TCP stream 0"):
            follow(store, "tcp", 0)


# --- statistics -------------------------------------------------------------------------------


def test_statistics_over_a_mixed_capture(tmp_path):
    packets = [frame(data, number=i + 1, timestamp_ns=TS + i * HALF_SECOND, link_type=lt)
               for i, (_, data, lt) in enumerate(build_packets())]
    with PacketStore.open(write(tmp_path / "mix.pcapng", packets)) as store:
        stats = Statistics.of_store(store)
    assert (stats.packets, stats.duration_ns) == (10, 9 * HALF_SECOND)
    assert stats.hierarchy.packets == 10
    ip = stats.hierarchy.children["eth"].children["ip"]
    assert ip.children["udp"].packets == 4  # the ICMP error's UDP sits under icmp > ip
    assert ip.children["icmp"].children["ip"].children["udp"].packets == 1
    assert stats.hierarchy.children["null"].packets == 1
    busiest = stats.conversation_list("ipv4")[0]
    assert {busiest.a, busiest.b} == {"192.168.1.2", "1.1.1.1"}
    assert busiest.packets == 4  # DNS query, reply, NXDOMAIN reply, ICMP error
    assert conversation_filter("ipv4", busiest) == (
        f"ip.addr == {busiest.a} && ip.addr == {busiest.b}")
    tcp_conv = stats.conversation_list("tcp")[0]
    assert conversation_filter("tcp", tcp_conv) == "tcp.stream == 0"
    me = stats.endpoints["ipv4"]["192.168.1.2"]
    assert (me.tx_packets, me.rx_packets) == (2, 4)
    assert [packets for packets, _ in stats.io] == [2] * 5  # 2 packets per second
    assert stats.experts == []


def test_statistics_collect_expert_info(scenario):
    stats = Statistics()
    for d in scenario.values():
        stats.add(d)
    messages = {e.message for e in stats.experts}
    assert "This frame is a (suspected) fast retransmission" in messages
    assert {e.protocol for e in stats.experts} == {"TCP"}


def test_statistics_can_be_cancelled(tmp_path):
    with PacketStore.open(write(tmp_path / "tcp.pcapng", frames())) as store:
        assert Statistics.of_store(store, progress=lambda done, total: False) is None


# --- "Apply as Filter" ------------------------------------------------------------------------


def all_dissections():
    session = Session()
    packets = [frame(data, number=i + 1, link_type=lt)
               for i, (_, data, lt) in enumerate(build_packets())]
    for f in [*packets, *frames()]:
        yield session.dissect(f)


def test_every_field_turns_into_a_filter_that_matches_its_packet():
    checked = 0
    for d in all_dissections():
        for node in d.walk():
            expression = field_filter(node)
            if expression is None:
                continue
            assert compile_filter(expression).matches(d), (expression, node.text)
            checked += 1
    assert checked > 1000


def test_field_filter_examples():
    d = next(all_dissections())  # the DNS query
    assert field_filter(d.find("ip.src")) == "ip.src == 192.168.1.2"
    assert field_filter(d.find("dns.qry.name")) == 'dns.qry.name == "example.com"'
    assert field_filter(d.find("dns.id")) == "dns.id == 0x1a2b"
    assert field_filter(d.find("dns.flags.recdesired")) == "dns.flags.recdesired == 1"
    assert field_filter(d.find("dns")) == "dns"
    assert field_filter(d.find("eth.src")) == "eth.src == 02:00:00:00:00:01"
    assert struct  # keep the import used
