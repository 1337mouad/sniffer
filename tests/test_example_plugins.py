"""The example plugins in the project's plugins/ folder load and do what they say."""

import copy
import os
import struct
from pathlib import Path

import pytest

from sniffer.analysis.alerts import AlertEngine
from sniffer.core.engine import Session
from sniffer.core.frame import Frame
from sniffer.core.store import PacketStore
from sniffer.extensions import EXTENSIONS
from sniffer.features import attach_features
from sniffer.features.exporters import export_packets, find_exporter
from sniffer.fileio import PcapngWriter
from sniffer.filter import compile_filter
from sniffer.plugins import PluginManager

from conversation import Conversation
from packets import TS, dns_message, dns_question, ethernet, ipv4, udp
from tls_messages import client_hello, record

FOLDER = Path(__file__).resolve().parents[1] / "plugins"


@pytest.fixture(scope="module")
def loaded():
    manager = PluginManager([FOLDER])
    found = manager.load_all()
    yield {p.name: p for p in found}
    manager.unload_all()


def datagram(number, payload, dport, src="10.0.0.1", dst="203.0.113.7"):
    data = ethernet(ipv4(udp(51000, dport, payload), 17, src=src, dst=dst), 0x0800)
    return Frame(number, TS + number, data, len(data), 1)


def test_all_examples_load(loaded):
    assert sorted(loaded) == ["markdown_export", "more_alerts", "tls_clients", "wireguard"]
    assert all(p.error is None for p in loaded.values())
    assert loaded["wireguard"].summary() == "1 dissector, 15 fields, 1 port, 1 heuristic, 1 column"


def test_wireguard(loaded):
    initiation = bytes([1, 0, 0, 0]) + struct.pack("<I", 0x11223344) + bytes(140)
    transport = bytes([4, 0, 0, 0]) + struct.pack("<IQ", 0xAABBCCDD, 7) + bytes(32)
    session = Session()
    first = session.dissect(datagram(1, initiation, 51820))
    assert first.columns.protocol == "WireGuard"
    assert first.columns.info == "Handshake Initiation, sender=0x11223344"
    assert first.value("wg.sender") == 0x11223344
    second = session.dissect(datagram(2, transport, 40000))  # found by its shape
    assert second.columns.info == ("Transport Data, receiver=0xaabbccdd, counter=7, "
                                   "datalen=32")
    assert compile_filter("wg.counter == 7").matches(second)


def test_more_alerts(loaded):
    rules = [copy.copy(r) for r in EXTENSIONS.alerts if r.owner == "more_alerts"]
    for rule in rules:
        rule.settings = dict(rule.settings)
        if rule.name == "Big upload":
            rule.settings["megabytes"] = 0.0002  # 200 bytes
    engine = AlertEngine(rules)
    session = Session()
    query = dns_message(1, 0x0100, [dns_question("example.com", 1)])
    frames = [datagram(1, query, 53, src="192.168.1.2", dst="1.1.1.1"),
              datagram(2, query, 53, src="192.168.1.2", dst="192.168.1.1"),
              *(datagram(3 + i, bytes(100), 9000, src="192.168.1.2", dst="93.184.216.34")
                for i in range(3))]
    for i, f in enumerate(frames):
        engine.packet(i, session.dissect(f))
    assert [a.rule for a in engine.alerts] == ["Plain DNS to the internet", "Big upload"]
    assert engine.alerts[0].message.startswith("Unencrypted DNS to 1.1.1.1")
    assert engine.alerts[1].message == ("192.168.1.2 sent over 0.0002 MB to 93.184.216.34 in "
                                        "one connection")


def test_tls_clients_and_markdown(loaded, tmp_path):
    c = Conversation(server=("93.184.216.34", 443))
    c.send(record(22, client_hello("www.example.com")))
    path = tmp_path / "t.pcapng"
    with PcapngWriter(path) as writer:
        for f in c.frames:
            writer.write(f)
    with PacketStore.open(path) as store:
        attach_features(store)
        store.analyze()
        [(ja4, entry)] = store.observers["tls_clients"].clients.items()
        assert ja4.startswith("t13d") and entry["servers"] == {"www.example.com"}
        out = tmp_path / "packets.md"
        export_packets(store, find_exporter("markdown"), out)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "| No. | Time | Source | Destination | Protocol | Length | Info |"
    assert lines[1] == "|---:|---:|---|---|---|---:|---|"
    assert "Client Hello (SNI=www.example.com)" in lines[-1]


def test_tls_clients_panel(loaded, tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    QApplication.instance() or QApplication([])
    spec = next(p for p in EXTENSIONS.panels if p.title == "TLS Clients")

    class Context:
        def __init__(self):
            self.filters = []

        def observer(self, name):
            observer = EXTENSIONS.observers[[o.name for o in EXTENSIONS.observers]
                                            .index("tls_clients")].factory()
            observer.clients = {"t13d_x": {"hellos": 2, "servers": {"a.com", "b.com"}}}
            return observer

        def apply_filter(self, text):
            self.filters.append(text)

    context = Context()
    panel = spec.factory(context)
    panel.refresh()
    assert panel.item(0, 0).text() == "t13d_x" and panel.item(0, 2).text() == "a.com, b.com"
    panel.filter_row(0, 0)
    assert context.filters == ['tls.handshake.ja4 == "t13d_x"']
