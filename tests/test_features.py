"""Monitoring and data features: alerts, device inventory, domains, bandwidth, processes, GeoIP,
exporters, the console, and their command-line commands."""

import base64
import csv
import gzip
import io
import json
import os
import socket
import sys
from ipaddress import ip_address

import pytest

from sniffer import cli, geo
from sniffer.analysis.alerts import AlertEngine, configured_rules, save_config
from sniffer.api import add_alert
from sniffer.core.frame import Frame
from sniffer.core.store import PacketStore
from sniffer.extensions import EXTENSIONS
from sniffer.features import attach_features, load_features
from sniffer.features import processes as proc
from sniffer.features.alert_rules import learn_domains, load_known_domains
from sniffer.features.common import base_domain, is_domain
from sniffer.features.console import namespace
from sniffer.features.domains import domain_filter
from sniffer.features.exporters import export_packets, find_exporter
from sniffer.features.geoip import as_column, country_column
from sniffer.fileio import PcapngWriter, open_capture
from sniffer.filter import compile_filter

import mmdb_writer
from conversation import Conversation
from packets import (
    TS,
    arp,
    dhcp,
    dhcp_option,
    dns_message,
    dns_question,
    dns_rr,
    ethernet,
    icmp_echo,
    ipv4,
    tcp,
    udp,
)
from tls_messages import client_hello, record

MS = 1_000_000
load_features()


def renumber(*groups, gap_ms=1):
    """Frames from several builders, numbered and timed in one sequence."""
    out = []
    for group in groups:
        for f in group:
            n = len(out) + 1
            out.append(Frame(n, TS + n * gap_ms * MS, f.data if isinstance(f, Frame) else f,
                             len(f.data if isinstance(f, Frame) else f), 1))
    return out


def store_of(tmp_path, frames, name="c.pcapng"):
    path = tmp_path / name
    with PcapngWriter(path) as writer:
        for f in frames:
            writer.write(f)
    store = PacketStore.open(path)
    attach_features(store)
    store.analyze()
    return store


def syn(src, dst, sport, dport, mac_src="02:00:00:00:00:01"):
    return ethernet(ipv4(tcp(sport, dport, 0x02), 6, src=src, dst=dst), 0x0800, src=mac_src)


def alerts_of(store, rule=None):
    return [a for a in store.observers["alerts"].alerts if rule is None or a.rule == rule]


# --- alerts --------------------------------------------------------------------------------------


def test_port_scan_alerts_once(tmp_path):
    probes = [syn("10.0.0.66", "10.0.0.9", 40000 + i, 1 + i) for i in range(30)]
    normal = [syn("10.0.0.5", "10.0.0.9", 50000 + i, 443) for i in range(30)]
    with store_of(tmp_path, renumber(probes, normal)) as store:
        [alert] = alerts_of(store, "Port scan")
        assert alert.message == "Port scan: 10.0.0.66 probed 20 ports of 10.0.0.9 within 10 s"
        assert alert.severity == "warning" and alert.number == 20


def test_lan_sweep_and_ping_sweep(tmp_path):
    sweep = [syn("192.168.1.50", f"192.168.1.{i}", 41000 + i, 445) for i in range(1, 41)]
    pings = [ethernet(ipv4(icmp_echo(8, 7, i), 1, src="192.168.1.60", dst=f"192.168.1.{i}"),
                      0x0800) for i in range(1, 41)]
    with store_of(tmp_path, renumber(sweep, pings)) as store:
        messages = [a.message for a in alerts_of(store, "LAN sweep")]
        assert messages == ["LAN sweep: 192.168.1.50 probed 30 hosts (port 445) within 10 s",
                            "LAN sweep: 192.168.1.60 probed 30 hosts (ping) within 10 s"]


def test_arp_spoofing(tmp_path):
    frames = [ethernet(arp(2, mac, "192.168.1.1", "02:00:00:00:00:09", "192.168.1.9"), 0x0806,
                       src=mac)
              for mac in ("02:aa:00:00:00:01", "02:aa:00:00:00:01", "02:bb:00:00:00:02")]
    with store_of(tmp_path, renumber(frames)) as store:
        [alert] = alerts_of(store, "ARP spoofing")
        assert alert.severity == "critical" and alert.number == 3
        assert "192.168.1.1 moved from 02:aa:00:00:00:01 to 02:bb:00:00:00:02" in alert.message


def cleartext_frames():
    basic = Conversation(client=("10.0.0.1", 50001))
    basic.send(b"GET /admin HTTP/1.1\r\nHost: router.lan\r\nAuthorization: Basic "
               + base64.b64encode(b"admin:hunter2") + b"\r\n\r\n")
    form = Conversation(client=("10.0.0.1", 50002))
    body = b"user=bob&password=hunter2"
    form.send(b"POST /login HTTP/1.1\r\nHost: shop.example\r\nContent-Type: "
              b"application/x-www-form-urlencoded\r\nContent-Length: "
              + str(len(body)).encode() + b"\r\n\r\n" + body)
    groups = [basic.frames, form.frames]
    for port, lines in ((21, [b"USER bob\r\n", b"PASS hunter2\r\n"]),
                        (23, [b"bob\r\n"]), (143, [b"a1 LOGIN bob hunter2\r\n"]),
                        (587, [b"AUTH PLAIN AGJvYgBodW50ZXIy\r\n"])):
        c = Conversation(client=("10.0.0.1", 50100 + port), server=("10.0.0.2", port))
        for line in lines:
            c.send(line)
        groups.append(c.frames)
    return renumber(*groups)


def test_cleartext_credentials(tmp_path):
    with store_of(tmp_path, cleartext_frames()) as store:
        messages = [a.message for a in alerts_of(store, "Cleartext credentials")]
    assert messages == [
        "HTTP Basic login for 'admin' sent in cleartext to router.lan",
        "Password in an HTTP form sent in cleartext to shop.example/login",
        "FTP password sent in cleartext to 10.0.0.2",
        "Telnet session to 10.0.0.2: everything typed, passwords included, is cleartext",
        "IMAP password sent in cleartext to 10.0.0.2",
        "SMTP password sent in cleartext to 10.0.0.2",
    ]
    assert not any("hunter2" in m for m in messages)


def dns_query(name, number_src="192.168.1.2"):
    return ethernet(ipv4(udp(53000, 53, dns_message(1, 0x0100, [dns_question(name, 1)])), 17,
                         src=number_src, dst="1.1.1.1"), 0x0800)


def test_new_domains_and_learning(tmp_path):
    tls = Conversation(client=("10.0.0.1", 50500), server=("93.184.216.34", 443))
    tls.send(record(22, client_hello("www.example.com")))
    frames = renumber([dns_query("news.example.org"), dns_query("mail.example.com"),
                       dns_query("printer.local"), dns_query("cdn.Example.ORG.")], tls.frames)
    with store_of(tmp_path, frames) as store:
        engine = store.observers["alerts"]
        messages = [a.message for a in alerts_of(store, "New domain")]
        assert messages == ["First contact with example.org (news.example.org)",
                            "First contact with example.com (mail.example.com)"]
        assert learn_domains(engine.state("New domain")["seen"]) == 2
    assert load_known_domains() == {"example.org", "example.com"}
    with store_of(tmp_path, frames, "again.pcapng") as store:
        assert alerts_of(store, "New domain") == []


def test_domain_helpers():
    assert base_domain("www.mail.google.com") == "google.com"
    assert base_domain("news.bbc.co.uk") == "bbc.co.uk"
    assert base_domain("Example.COM.") == "example.com"
    assert not is_domain("printer.local") and not is_domain("10.0.0.1") and not is_domain("pc")
    assert is_domain("a.b")


def test_filter_rules_from_a_plugin_and_cooldown(tmp_path):
    with EXTENSIONS.owned("test-plugin"):
        add_alert("Telnet seen", filter="tcp.dstport == 23", severity="info",
                  message=lambda d: f"telnet from {d.value('ip.src')}",
                  key=lambda d: d.value("ip.src"))
        add_alert("Broken", func=lambda d, state: 1 / 0)
    try:
        frames = renumber([syn("10.0.0.7", "10.0.0.2", 40000 + i, 23) for i in range(5)])
        with store_of(tmp_path, frames) as store:
            engine = store.observers["alerts"]
            assert [a.message for a in alerts_of(store, "Telnet seen")] == ["telnet from 10.0.0.7"]
            assert engine.errors == {"Broken": "ZeroDivisionError: division by zero"}
    finally:
        EXTENSIONS.remove_owner("test-plugin")


def test_saved_rule_choices_and_thresholds(tmp_path):
    rules = configured_rules()
    for rule in rules:
        if rule.name == "New domain":
            rule.enabled = False
        if rule.name == "Port scan":
            rule.settings["ports"] = 5
    save_config(rules)
    again = {r.name: r for r in configured_rules()}
    assert not again["New domain"].enabled and again["Port scan"].settings["ports"] == 5
    assert next(r for r in EXTENSIONS.alerts if r.name == "Port scan").settings["ports"] == 20
    frames = renumber([syn("10.0.0.66", "10.0.0.9", 40000 + i, 1 + i) for i in range(6)],
                      [dns_query("x.example.net")])
    with store_of(tmp_path, frames) as store:
        assert [a.rule for a in alerts_of(store)] == ["Port scan"]


def test_alert_engine_reports_each_alert_to_a_listener():
    heard = []
    rule = next(r for r in EXTENSIONS.alerts if r.name == "ARP spoofing")
    engine = AlertEngine([rule], heard.append)
    from sniffer.core.engine import Session

    session = Session()
    for i, mac in enumerate(("02:aa:00:00:00:01", "02:bb:00:00:00:02")):
        data = ethernet(arp(2, mac, "192.168.1.1", "02:00:00:00:00:09", "192.168.1.9"), 0x0806)
        engine.packet(i, session.dissect(Frame(i + 1, TS + i, data, len(data), 1)))
    assert [a.rule for a in heard] == ["ARP spoofing"]
    assert engine.counts() == {"info": 0, "warning": 0, "critical": 1}


# --- devices, domains, bandwidth ------------------------------------------------------------------


def test_device_inventory(tmp_path):
    laptop = "02:aa:bb:cc:dd:01"
    options = (dhcp_option(53, b"\x03") + dhcp_option(12, b"laptop")
               + dhcp_option(60, b"MSFT 5.0") + dhcp_option(50, bytes([192, 168, 1, 77]))
               + b"\xff")
    request = ethernet(ipv4(udp(68, 67, dhcp(1, 9, laptop, options)), 17, src="0.0.0.0",
                            dst="255.255.255.255"), 0x0800, src=laptop, dst="ff:ff:ff:ff:ff:ff")
    later = ethernet(ipv4(tcp(50000, 443, 0x02), 6, src="192.168.1.77", dst="8.8.8.8"), 0x0800,
                     src=laptop)
    router = [ethernet(ipv4(udp(53, 53000, b"x"), 17, src=a, dst="192.168.1.77"), 0x0800,
                       src="02:00:00:00:00:fe") for a in ("8.8.8.8", "1.1.1.1", "9.9.9.9")]
    with store_of(tmp_path, renumber([request, later], router)) as store:
        devices = {d.mac: d for d in store.observers["devices"].rows()}
    pc = devices[laptop]
    assert pc.names == {"laptop": "DHCP"}
    assert [str(a) for a in pc.addresses] == ["192.168.1.77"]
    assert pc.system == "Windows" and pc.packets == 2 and not pc.is_router
    assert devices["02:00:00:00:00:fe"].is_router


def test_domains_by_name_and_by_domain(tmp_path):
    tls = Conversation(client=("10.0.0.1", 50600), server=("93.184.216.34", 443))
    tls.send(record(22, client_hello("www.example.com")))
    answer = dns_message(2, 0x8180, [dns_question("cdn.example.com", 1)],
                         [dns_rr(b"\xc0\x0c", 1, ip_address("93.184.216.35").packed)])
    dns = ethernet(ipv4(udp(53, 53000, answer), 17, src="1.1.1.1", dst="192.168.1.2"), 0x0800)
    cdn = Conversation(client=("10.0.0.1", 50601), server=("93.184.216.35", 443))
    cdn.send(b"\x17\x03\x03\x00\x02hi")
    web = Conversation(client=("10.0.0.1", 50602))
    web.send(b"GET / HTTP/1.1\r\nHost: www.example.org:8080\r\n\r\n")
    with store_of(tmp_path, renumber([dns], tls.frames, cdn.frames, web.frames)) as store:
        observer = store.observers["domains"]
        names = {r.name: r for r in observer.rows()}
        assert {"www.example.com", "cdn.example.com", "www.example.org", "1.1.1.1"} <= set(names)
        assert names["1.1.1.1"].named is False
        assert "tls" in names["www.example.com"].protocols
        domains = {r.name: r for r in observer.rows(by_domain=True)}
        assert domains["example.com"].connections == 2
        assert domain_filter(domains["example.com"]) == (
            "ip.addr in {93.184.216.34 93.184.216.35}")
        assert compile_filter(domain_filter(domains["example.com"]))


def test_bandwidth(tmp_path):
    frames = []
    for second in range(5):
        for i in range(second + 1):
            data = ethernet(ipv4(udp(5000, 5001, bytes(100)), 17, dst="10.0.0.9"), 0x0800)
            n = len(frames) + 1
            frames.append(Frame(n, TS + second * 1_000_000_000 + i, data, len(data), 1))
    with store_of(tmp_path, frames) as store:
        bandwidth = store.observers["bandwidth"]
        size = len(frames[0].data)
        assert bandwidth.total_packets == 15 and bandwidth.total_bytes == 15 * size
        assert [b for _, b in bandwidth.series(5)] == [size * n for n in range(1, 6)]
        assert bandwidth.rate() == pytest.approx(15 * size / 5)
        [(host, total, _rate)] = [t for t in bandwidth.top("hosts") if t[0] == "10.0.0.9"]
        assert total == 15 * size
        assert bandwidth.top("protocols")[0][0] == "UDP"


# --- processes ------------------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="Windows connection tables")
def test_real_connection_tables_name_this_process():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    client = socket.create_connection(listener.getsockname())
    server, _ = listener.accept()
    datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    datagram.bind(("127.0.0.1", 0))
    try:
        sockets = proc.snapshot()
        port = client.getsockname()[1]
        assert sockets[("tcp", "127.0.0.1", port)] == os.getpid()
        assert sockets[("udp", "127.0.0.1", datagram.getsockname()[1])] == os.getpid()
        assert proc.process_name(os.getpid()).lower().endswith("python.exe")
        assert proc.process_name(4) == "System"
    finally:
        for s in (client, server, listener, datagram):
            s.close()


def fake_monitor(sockets):
    names = {1234: "chrome.exe", 99: "dnscache.exe"}
    return proc.ProcessMonitor(reader=lambda: dict(sockets), namer=names.__getitem__)


def test_monitor_lookups_wildcards_and_history():
    sockets = {("tcp", "10.0.0.1", 50000): 1234, ("udp", "0.0.0.0", 5353): 99,
               ("tcp", "10.0.0.1", 50001): 0}
    monitor = fake_monitor(sockets)
    monitor.refresh()
    assert monitor.lookup("tcp", ip_address("10.0.0.1"), 50000) == proc.Process("chrome.exe", 1234)
    assert monitor.lookup("udp", "192.168.1.2", 5353).name == "dnscache.exe"  # bound to any
    assert monitor.lookup("tcp", "10.0.0.1", 50001) is None  # TIME_WAIT
    sockets.clear()
    monitor.refresh()
    assert monitor.lookup("tcp", "10.0.0.1", 50000).pid == 1234  # closed, still remembered


def test_process_column_and_saved_comments(tmp_path):
    first = Conversation(client=("10.0.0.1", 50000))
    first.send(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
    other = Conversation(client=("10.0.0.1", 50009))
    other.send(b"hello")
    frames = renumber(first.frames, other.frames)
    monitor = fake_monitor({("tcp", "10.0.0.1", 50000): 1234})
    monitor.refresh()
    with proc.using_monitor(monitor), store_of(tmp_path, frames) as store:
        mapping = store.observers["processes"]
        texts = [proc.process_column(store.dissect(i), store) for i in range(len(store))]
        assert texts[:4] == ["chrome.exe"] * 4 and texts[4:] == [""] * 4
        assert store.observers["bandwidth"].top("processes")[0][0] == "chrome.exe"
        saved = tmp_path / "saved.pcapng"
        store.export(saved, extra_comments=mapping.comments_for)
    with open_capture(saved) as reader:
        comments = [r.comments for r in reader.records()]
    assert comments[0] == ("Process: chrome.exe (PID 1234)",)
    assert all(c == () for c in comments[1:])
    with PacketStore.open(saved) as reopened:  # no monitor now: the comments tell
        attach_features(reopened)
        reopened.analyze()
        assert proc.process_column(reopened.dissect(3), reopened) == "chrome.exe"
        assert reopened.observers["processes"].comments_for(0) == ()  # not written twice


# --- GeoIP ----------------------------------------------------------------------------------------

NETWORKS = [("93.184.216.0/24", {**mmdb_writer.country("US", "United States")}),
            ("2606:2800::/32", {**mmdb_writer.country("US", "United States")}),
            ("185.15.58.0/23", {**mmdb_writer.country("NL", "Netherlands")})]
ASNS = [("93.184.216.0/24", mmdb_writer.asn(15133, "Edgecast")),
        ("185.15.58.0/23", mmdb_writer.asn(14907, "Wikimedia Foundation"))]


@pytest.mark.parametrize("record_size", [24, 28, 32])
def test_maxmind_reader(tmp_path, record_size):
    path = tmp_path / "test.mmdb"
    path.write_bytes(mmdb_writer.build(NETWORKS, record_size=record_size))
    db = geo.MaxMindDB(path)
    assert db.lookup("93.184.216.34")["country"]["iso_code"] == "US"
    assert db.lookup("2606:2800:220:1::1")["country"]["names"]["en"] == "United States"
    assert db.lookup("185.15.59.224")["country"]["iso_code"] == "NL"
    assert db.lookup("8.8.8.8") is None
    assert db.metadata["languages"] == ["en"]


def test_ipv4_only_database(tmp_path):
    path = tmp_path / "v4.mmdb"
    path.write_bytes(mmdb_writer.build(ASNS, ip_version=4, database_type="Test-ASN"))
    db = geo.MaxMindDB(path)
    assert db.lookup("185.15.58.224")["autonomous_system_number"] == 14907
    assert db.lookup("2606:2800::1") is None


def install_geoip(folder):
    target = folder / "geoip"
    target.mkdir(exist_ok=True)
    (target / "country.mmdb").write_bytes(mmdb_writer.build(NETWORKS))
    (target / "asn.mmdb").write_bytes(mmdb_writer.build(ASNS, database_type="Test-ASN"))
    (target / "broken.mmdb").write_bytes(b"not a database")
    return geo.reload_databases()


def test_geoip_in_the_ip_layer_and_columns(isolated_config):
    databases = install_geoip(isolated_config)
    assert list(databases.errors) == ["broken.mmdb"]
    from sniffer.core.engine import dissect

    from packets import frame

    d = dissect(frame(ethernet(ipv4(udp(5000, 53, b"x"), 17), 0x0800)))
    assert d.value("ip.geoip.dst_country_iso") == "US"
    assert d.value("ip.geoip.dst_asnum") == 15133
    assert d.value("ip.geoip.src_country") is None  # 192.168.1.2 is private
    labels = [n.text for n in d.walk()]
    assert "[Destination GeoIP: United States, ASN 15133, Edgecast]" in labels
    assert compile_filter('ip.geoip.country == "United States" && ip.geoip.org contains '
                          '"Edge"').matches(d)
    assert country_column(d) == "US"
    assert as_column(d) == "AS15133 Edgecast"
    both = dissect(frame(ethernet(ipv4(udp(5000, 53, b"x"), 17, src="185.15.58.224"), 0x0800)))
    assert country_column(both) == "NL → US"


def test_geoip_download_falls_back_a_month(isolated_config, monkeypatch):
    from datetime import date

    served = {}

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def urlopen(request, timeout):
        url = request.full_url
        served[url] = True
        if "2026-12" in url:
            raise OSError("404")
        build = mmdb_writer.build(ASNS if "asn" in url else NETWORKS,
                                  database_type="DBIP-ASN-Lite" if "asn" in url else "Country")
        return Response(gzip.compress(build))

    monkeypatch.setattr(geo.urllib.request, "urlopen", urlopen)
    saved = geo.download_dbip(today=date(2026, 12, 2))
    assert [p.name for p in saved] == ["dbip-country-lite.mmdb", "dbip-asn-lite.mmdb"]
    assert any("2026-11" in url for url in served)
    assert geo.locate("185.15.58.1").org == "Wikimedia Foundation"
    assert not geo.locate("10.0.0.1")


# --- exporters -----------------------------------------------------------------------------------


def http_frames():
    c = Conversation()
    c.send(b"GET /page?q=1&lang=en HTTP/1.1\r\nHost: example.com\r\nCookie: a=1\r\n\r\n")
    c.send(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello",
           from_client=False)
    c.send(b"GET /logo.png HTTP/1.1\r\nHost: example.com\r\n\r\n")
    c.send(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 4\r\n\r\n\x89PNG",
           from_client=False)
    return c.frames


def test_json_export(tmp_path):
    with store_of(tmp_path, http_frames()) as store:
        store.set_comments(0, ["start"])
        out = tmp_path / "out.json"
        assert export_packets(store, find_exporter("json"), out) == len(store)
    packets = json.loads(out.read_text(encoding="utf-8"))
    assert packets[0]["comments"] == ["start"]
    assert packets[0]["layers"]["tcp"]["tcp.flags.syn"] is True
    request = packets[3]
    assert request["layers"]["http"]["http.request.method"] == "GET"
    assert request["layers"]["ip"]["ip.src"] == "10.0.0.1"
    assert request["layers"]["ip"]["ip.addr"] == ["10.0.0.1", "10.0.0.2"]
    assert request["columns"]["info"] == "GET /page?q=1&lang=en HTTP/1.1"
    assert request["time"].endswith("Z") and request["protocols"].endswith(":http")


def test_csv_export_with_extra_columns(tmp_path):
    from sniffer.analysis.columns import field_column

    with store_of(tmp_path, http_frames()) as store:
        out = tmp_path / "out.csv"
        export_packets(store, find_exporter(".csv"), out, [3, 4],
                       columns=[field_column("http.host", "Host")])
    rows = list(csv.reader(out.open(encoding="utf-8")))
    assert rows[0] == ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Host",
                       "Info"]
    assert rows[1][0] == "4" and rows[1][6] == "example.com" and rows[1][7].startswith("GET")


def test_har_export(tmp_path):
    with store_of(tmp_path, http_frames()) as store:
        out = tmp_path / "out.har"
        export_packets(store, find_exporter("HAR"), out)
    log = json.loads(out.read_text(encoding="utf-8"))["log"]
    assert log["version"] == "1.2" and log["creator"]["name"] == "sniffer"
    page, logo = log["entries"]
    assert page["request"]["url"] == "http://example.com/page?q=1&lang=en"
    assert page["request"]["queryString"] == [{"name": "q", "value": "1"},
                                              {"name": "lang", "value": "en"}]
    assert {"name": "Host", "value": "example.com"} in page["request"]["headers"]
    assert page["request"]["cookies"] == [{"name": "a", "value": "1"}]
    assert page["response"]["status"] == 200
    assert page["response"]["content"] == {"size": 5, "mimeType": "text/html", "text": "hello"}
    assert page["serverIPAddress"] == "10.0.0.2" and page["time"] == 1.0
    assert logo["response"]["content"]["encoding"] == "base64"
    assert base64.b64decode(logo["response"]["content"]["text"]) == b"\x89PNG"


# --- console --------------------------------------------------------------------------------------


def test_console_namespace(tmp_path):
    with store_of(tmp_path, http_frames()) as store:
        names = namespace(store)
        assert names["dissect"](1).frame.number == 1
        assert names["count"]("http.request") == 2
        assert names["values"]("http.request.uri", "http") == ["/page?q=1&lang=en", "/logo.png"]
        assert [d.mac for d in names["devices"]()] == ["02:00:00:00:00:01"]
        assert [a.message for a in names["alerts"]()] == ["First contact with example.com"]
        assert names["domains"]()[0].name == "example.com"


# --- command line ---------------------------------------------------------------------------------


def run_cli(capsys, *args):
    code = cli.main([str(a) for a in args])
    out = capsys.readouterr()
    return code, out.out, out.err


def write_frames(path, frames):
    with PcapngWriter(path) as writer:
        for f in frames:
            writer.write(f)
    return path


def test_cli_alerts_devices_domains(tmp_path, capsys):
    path = write_frames(tmp_path / "c.pcapng", cleartext_frames())
    code, out, _ = run_cli(capsys, "alerts", path)
    assert code == 0 and "critical  Cleartext credentials: FTP password" in out
    assert "alerts: 6 critical" in out
    code, out, _ = run_cli(capsys, "alerts", "--rules")
    assert "[on ] Port scan" in out and "(ports=20, window=10)" in out
    code, out, _ = run_cli(capsys, "devices", path)
    assert "02:00:00:00:00:01" in out and "1 devices" in out
    code, out, _ = run_cli(capsys, "domains", path)
    assert out.splitlines()[1].startswith("10.0.0.2") and "router.lan" in out


def test_cli_export_and_read_columns(tmp_path, capsys, isolated_config):
    install_geoip(isolated_config)
    path = write_frames(tmp_path / "h.pcapng", http_frames())
    out_file = tmp_path / "x.har"
    code, out, _ = run_cli(capsys, "export", path, "-F", "har", "-o", out_file, "-Y", "http")
    assert code == 0 and "4 packets exported" in out
    assert len(json.loads(out_file.read_text(encoding="utf-8"))["log"]["entries"]) == 2
    code, out, _ = run_cli(capsys, "read", path, "-Y", "http.request", "-C", "field:http.host",
                           "-C", "Country")
    lines = out.splitlines()
    assert "Host" in lines[0] and "Country" in lines[0] and lines[0].endswith("Info")
    assert "example.com" in lines[1]
    code, out, _ = run_cli(capsys, "read", path, "-Y", "http", "-e", "frame.number",
                           "-e", "http.request.uri")
    assert out.splitlines()[0] == "4\t/page?q=1&lang=en"
    code, _, err = run_cli(capsys, "read", path, "-C", "Nope")
    assert code == 1 and "no column called 'Nope'" in err
    code, out, _ = run_cli(capsys, "read", path, "-c", "1", "--alerts")
    assert code == 0


def test_cli_read_prints_alerts(tmp_path, capsys):
    path = write_frames(tmp_path / "c.pcapng", cleartext_frames())
    code, out, _ = run_cli(capsys, "read", path, "--alerts", "-Y", "tcp.port == 21")
    assert "  !! [critical] Cleartext credentials: FTP password sent in cleartext" in out


def test_cli_plugins_and_no_plugins(tmp_path, capsys, monkeypatch):
    folder = tmp_path / "plugins"
    folder.mkdir()
    (folder / "hello.py").write_text('"""Says hello."""\nfrom sniffer.api import *\n'
                                     'add_column("Hello", func=lambda d: "hi")\n')
    (folder / "broken.py").write_text("raise ValueError('nope')\n")
    monkeypatch.setenv("SNIFFER_PLUGIN_PATH", str(folder))
    try:
        code, out, err = run_cli(capsys, "plugins")
        assert code == 1
        assert "hello                1 column" in out and "Says hello." in out
        assert "broken               ERROR: ValueError (line 1): nope" in out
        assert "warning: plugin broken didn't load" in err
        path = write_frames(tmp_path / "h.pcapng", http_frames())
        code, out, _ = run_cli(capsys, "read", path, "-c", "1", "-C", "Hello")
        assert "hi" in out.splitlines()[1]
        from sniffer.plugins import default_manager

        default_manager().unload_all()  # a new process would start with none
        code, out, err = run_cli(capsys, "--no-plugins", "read", path, "-c", "1", "-C", "Hello")
        assert code == 1 and "no column called 'Hello'" in err
    finally:
        from sniffer.plugins import default_manager

        default_manager().unload_all()


def test_cli_geoip_lookup(capsys, isolated_config):
    code, _, err = run_cli(capsys, "geoip", "lookup", "8.8.8.8")
    assert code == 1 and "sniffer geoip update" in err
    install_geoip(isolated_config)
    code, out, _ = run_cli(capsys, "geoip", "lookup", "93.184.216.34")
    assert out.strip() == "United States, ASN 15133, Edgecast"
    code, out, _ = run_cli(capsys, "geoip", "lookup", "192.168.1.1")
    assert out.startswith("not found")


def test_an_address_in_the_host_header_is_not_a_name(tmp_path):
    web = Conversation(client=("10.0.0.1", 50700), server=("192.168.1.10", 80))
    web.send(b"GET / HTTP/1.1\r\nHost: 192.168.1.10\r\n\r\n")
    other = Conversation(client=("10.0.0.1", 50701), server=("192.168.1.10", 80))
    other.send(b"hello")
    with store_of(tmp_path, renumber(web.frames, other.frames)) as store:
        observer = store.observers["domains"]
        assert [(r.name, r.named) for r in observer.rows()] == [("192.168.1.10", False)]
        assert len(observer.rows(by_domain=True)) == 1
    assert base_domain("192.168.1.10") == "192.168.1.10"


def test_multicast_ttl_does_not_decide_the_system(tmp_path):
    from packets import ipv6

    phone = "02:aa:bb:cc:dd:07"
    mdns = ethernet(ipv6(udp(5353, 5353, dns_message(0, 0x8400)), 17, src="fe80::7",
                         dst="ff02::fb"), 0x86DD, src=phone)  # hop limit 255, by the rules
    unicast = ethernet(ipv4(tcp(50000, 443, 0x02), 6, src="192.168.1.7", dst="8.8.8.8"),
                       0x0800, src=phone)  # TTL 64
    with store_of(tmp_path, renumber([mdns, mdns, mdns, unicast])) as store:
        [device] = [d for d in store.observers["devices"].rows() if d.mac == phone]
    assert device.system == "Linux, macOS, iOS or Android"
