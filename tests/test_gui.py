"""The GUI, driven offscreen: packet list, details, linked hex view, filters, live capture."""

import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import QSettings, Qt  # noqa: E402
from PySide6.QtGui import QColor  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from sniffer.capture import npcap  # noqa: E402
from sniffer.core.store import PacketStore  # noqa: E402
from sniffer.fileio import PcapngWriter, open_capture  # noqa: E402
from sniffer.filter import field_filter  # noqa: E402
from sniffer.ui.coloring_dialog import ColoringRulesDialog  # noqa: E402
from sniffer.ui.hex_view import ASCII_START, HexView, byte_at, format_line, hex_column  # noqa: E402
from sniffer.ui.main_window import MainWindow  # noqa: E402
from sniffer.ui.packet_list import (  # noqa: E402
    DESTINATION,  # noqa: E402
    PROTOCOL,
    PacketListModel,
)
from sniffer.ui.theme import INVALID, THEMES, VALID, pick  # noqa: E402
from test_filter import HALF_SECOND, NAMES, build_packets  # noqa: E402

from conversation import Conversation  # noqa: E402
from loopback import UdpTraffic, loopback_interface  # noqa: E402
from packets import TS, frame  # noqa: E402


@pytest.fixture(scope="session")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def capture_file(tmp_path):
    path = tmp_path / "mix.pcapng"
    with PcapngWriter(path) as writer:
        for i, (_, data, link_type) in enumerate(build_packets()):
            writer.write(frame(data, number=i + 1, timestamp_ns=TS + i * HALF_SECOND,
                               link_type=link_type))
    return str(path)


@pytest.fixture
def window(app, tmp_path):
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    w = MainWindow(settings)
    w.errors = []
    w._error = lambda title, text: w.errors.append((title, text))  # no modal dialogs in tests
    yield w
    if w.capturing:
        w.stop_capture()
    w.unsaved = False
    w.close()


def wait_until(condition, timeout=10.0):
    end = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > end:
            raise AssertionError("timed out waiting for the GUI")
        QApplication.processEvents()
        time.sleep(0.01)


def row_of(window, name):
    return window.model.row_of(NAMES.index(name))


# --- hex view ----------------------------------------------------------------------------


def test_hex_layout_maps_every_byte_both_ways():
    assert len(format_line(0, bytes(16))) == ASCII_START + 16
    start = "0020  41 42"
    assert format_line(0x20, b"AB") == start + " " * (ASCII_START - len(start)) + "AB"
    for offset in range(40):
        line, i = divmod(offset, 16)
        assert byte_at(line, hex_column(i), 40) == offset
        assert byte_at(line, hex_column(i) + 1, 40) == offset
        assert byte_at(line, ASCII_START + i, 40) == offset
    assert byte_at(0, 2, 40) is None  # the offset column
    assert byte_at(2, hex_column(9), 40) is None  # past the end of the data


def test_hex_highlight_spans_lines(app):
    view = HexView()
    view.set_data(bytes(range(0x40, 0x68)))
    view.highlight(14, 4)
    assert view.highlighted == (14, 4)
    assert view.highlighted_text() == ["4e 4f", "NO", "50 51", "PQ"]
    view.highlight(38, 10)  # runs past the end: clipped
    assert view.highlighted == (38, 2)


# --- packet list model ---------------------------------------------------------------------


def test_packet_list_model(app, capture_file):
    model = PacketListModel()
    with PacketStore.open(capture_file) as store:
        model.set_store(store)
        assert model.sync() == 10 and model.rowCount() == 10
        assert model.data(model.index(0, PROTOCOL)) == "DNS"
        assert model.headerData(0, Qt.Orientation.Horizontal) == "No."
        model.start_filtered()
        model.append([1, 3, 7])
        assert model.rowCount() == 3
        assert (model.packet_index(1), model.row_of(3), model.row_of(2)) == (3, 1, -1)
        model.set_store(None)


# --- main window -------------------------------------------------------------------------


def test_open_select_and_link_fields_and_bytes_both_ways(window, capture_file):
    assert window.open_file(capture_file, ask=False)
    window.updater.run_until_caught_up()
    assert window.model.rowCount() == 10
    assert window.windowTitle() == "mix.pcapng - sniffer"

    window.packet_list.selectRow(row_of(window, "dns_query"))
    top = [window.details.topLevelItem(i).text(0)
           for i in range(window.details.topLevelItemCount())]
    assert top[0].startswith("Frame 1: ") and top[-1] == "Domain Name System (query)"

    window.details.select_field("ip.src")  # field -> bytes
    assert window.hex_view.highlighted == (26, 4)
    assert window.hex_view.highlighted_text() == ["c0 a8 01 02", "...."]
    assert "Source Address (ip.src), 4 bytes" in window.statusBar().currentMessage()

    window.hex_view.byteClicked.emit(31)  # bytes -> field
    assert window.details.selected_node().field.abbrev == "ip.dst"
    assert window.hex_view.highlighted == (30, 4)

    window.packet_list.selectRow(row_of(window, "tcp_syn"))
    window.hex_view.byteClicked.emit(14 + 20 + 13)  # the TCP flags byte
    assert window.details.selected_node().field.abbrev == "tcp.flags"


def test_clicking_in_the_hex_view_selects_the_field(window, capture_file):
    window.open_file(capture_file, ask=False)
    window.updater.run_until_caught_up()
    window.packet_list.selectRow(0)
    view = window.hex_view
    # Click on the ASCII column of byte 0x2a (42): the first byte of the DNS message.
    cursor = view._cursor(42 // 16, ASCII_START + 42 % 16, ASCII_START + 42 % 16)
    point = view.cursorRect(cursor).center()
    point.setX(point.x() + 2)
    QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=point)
    assert window.details.selected_node().field.abbrev == "dns.id"


def test_reassembled_bytes_get_their_own_tab(window, tmp_path):
    body = b"<html>" + b"x" * 300 + b"</html>\n"
    c = Conversation()
    c.send(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    numbers = c.send(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
                     + str(len(body)).encode() + b"\r\n\r\n" + body, from_client=False,
                     size=120)
    path = tmp_path / "http.pcapng"
    with PcapngWriter(path) as writer:
        for f in c.frames:
            writer.write(f)
    window.open_file(str(path), ask=False)
    window.updater.run_until_caught_up()
    pane = window.bytes_pane

    window.packet_list.selectRow(0)
    assert pane.count() == 1 and pane.tabBar().isHidden()  # only the frame: no tabs

    window.packet_list.selectRow(window.model.row_of(numbers[-1] - 1))
    assert pane.count() == 2
    assert pane.tabText(0).startswith("Frame (")
    assert pane.tabText(1).startswith("Reassembled TCP (")
    window.details.select_field("http.response.code")  # it's in the reassembled bytes
    assert pane.currentIndex() == 1
    assert pane.views[1].highlighted_text()[0] == "32 30 30"  # "200"
    assert "of Reassembled TCP" in window.statusBar().currentMessage()

    window.details.select_field("ip.src")  # back to the frame's own bytes
    assert pane.currentIndex() == 0
    assert pane.views[1].highlighted is None

    pane.views[1].byteClicked.emit(0)  # a click in the reassembled tab
    assert window.details.selected_node().field.abbrev == "http.response.version"


def test_expanded_layers_stay_expanded(window, capture_file):
    window.open_file(capture_file, ask=False)
    window.updater.run_until_caught_up()
    window.packet_list.selectRow(0)
    window.details.topLevelItem(2).setExpanded(True)  # Internet Protocol Version 4
    window.packet_list.selectRow(1)
    assert window.details.topLevelItem(2).text(0).startswith("Internet Protocol Version 4")
    assert window.details.topLevelItem(2).isExpanded()
    assert not window.details.topLevelItem(1).isExpanded()  # Ethernet stays closed


def test_display_filter_keeps_the_selection(window, capture_file):
    window.open_file(capture_file, ask=False)
    window.updater.run_until_caught_up()
    window.packet_list.selectRow(row_of(window, "dns_reply"))

    window.filter_bar.set_text("dns")
    assert window.filter_bar.edit.state == "valid"
    assert window.filter_bar.apply()
    window.updater.run_until_caught_up()
    QApplication.processEvents()
    assert window.model.rowCount() == 3
    assert "Displayed: 3 (30.0%)" in window.counts_label.text()
    assert window._selected_packet() == NAMES.index("dns_reply")

    window.filter_bar.clear()
    window.updater.run_until_caught_up()
    QApplication.processEvents()
    assert window.model.rowCount() == 10
    assert window._selected_packet() == NAMES.index("dns_reply")


def test_invalid_filters_turn_red_and_do_not_apply(window):
    bar = window.filter_bar
    bar.set_text("dns.qry.nam == 1")
    assert bar.edit.state == "invalid"
    assert 'did you mean "dns.qry.name"' in bar.edit.toolTip()
    assert bar.edit.styleSheet().endswith(f"background-color: {pick(INVALID)}; }}")
    assert not bar.apply()
    bar.set_text("dns")
    assert bar.edit.styleSheet().endswith(f"background-color: {pick(VALID)}; }}")
    window.capture_filter.setText("tcp prot 80")
    assert window.capture_filter.state == "invalid"
    assert "syntax error" in window.capture_filter.problem


def test_field_name_completion(window):
    bar = window.filter_bar
    bar.edit.setText("udp && dns.qry.na")
    bar.edit.setCursorPosition(len(bar.edit.text()))
    bar._insert_completion("dns.qry.name")
    assert bar.edit.text() == "udp && dns.qry.name"


def test_save_and_export_displayed(window, capture_file, tmp_path):
    window.open_file(capture_file, ask=False)
    window.updater.run_until_caught_up()
    # The capture mixes Ethernet and loopback packets: .pcap can't hold both.
    assert not window.save_to(str(tmp_path / "copy.pcap"))
    assert "save as .pcapng" in window.errors[-1][1]
    assert window.save_to(str(tmp_path / "copy.pcapng"))
    with open_capture(tmp_path / "copy.pcapng") as reader:
        assert len(list(reader)) == 10
    window.filter_bar.set_text("arp or icmp")
    window.filter_bar.apply()
    window.updater.run_until_caught_up()
    shown = [window.model.packet_index(r) for r in range(window.model.rowCount())]
    assert window.save_to(str(tmp_path / "some.pcapng"), shown)
    with open_capture(tmp_path / "some.pcapng") as reader:
        assert len(list(reader)) == 3


def test_problems_are_reported_not_raised(window, tmp_path):
    junk = tmp_path / "junk.pcap"
    junk.write_text("not a capture")
    assert not window.open_file(str(junk), ask=False)
    assert window.errors and "not a pcap or pcapng file" in window.errors[0][1]


def test_theme_switching(window):
    window.filter_bar.set_text("dns")
    for theme in (*THEMES, "system"):
        window.set_theme(theme)
        QApplication.processEvents()
        assert window.theme_actions[theme].isChecked()
        assert window.filter_bar.edit.styleSheet().endswith(f"{pick(VALID)}; }}")


# --- Colors, names, follow, statistics --------------------------------------------------------


def test_packets_are_colored_by_the_rules(window, capture_file):
    window.open_file(capture_file, ask=False)
    window.updater.run_until_caught_up()
    syn = window.model.index(row_of(window, "tcp_syn"), 0)
    arp = window.model.index(row_of(window, "arp"), 0)
    assert window.model.data(syn, Qt.ItemDataRole.BackgroundRole) == QColor("#a0a0a0")
    assert window.model.data(arp, Qt.ItemDataRole.BackgroundRole) == QColor("#fafff0")
    window.colorize_action.setChecked(False)
    window.apply_coloring()
    assert window.model.data(syn, Qt.ItemDataRole.BackgroundRole) is None


def test_name_resolution_in_the_packet_list(window, capture_file):
    window.open_file(capture_file, ask=False)
    window.updater.run_until_caught_up()
    syn = window.model.index(row_of(window, "tcp_syn"), DESTINATION)
    assert window.model.data(syn) == "93.184.216.34"
    window.resolve_names_action.setChecked(True)
    window.update_resolution()
    assert window.model.data(syn) == "cdn.example.com"  # from the DNS answer earlier on


def test_follow_stream_window(window, tmp_path):
    from tcp_scenario import REQUEST, A, B, C, D, frames

    path = tmp_path / "tcp.pcapng"
    with PcapngWriter(path) as writer:
        for f in frames():
            writer.write(f)
    window.open_file(str(path), ask=False)
    window.updater.run_until_caught_up()
    window.packet_list.selectRow(3)
    assert window.follow_stream("udp") is None  # it's TCP
    dialog = window.follow_stream("tcp")
    # The text box shows "\r\n" as one line break, like Wireshark.
    assert dialog.shown_text() == (REQUEST + A + B + C + D).decode().replace("\r", "")
    dialog.side.setCurrentIndex(1)  # only side A
    assert dialog.shown_text() == REQUEST.decode().replace("\r", "")
    dialog.format.setCurrentIndex(1)  # hex dump
    assert dialog.shown_text().startswith("00000000  47 45 54 20 2f")
    dialog._filter()
    window.updater.run_until_caught_up()
    assert window.filter_bar.applied_text == "tcp.stream == 0"
    assert window.model.rowCount() == 17  # everything but the new connection in frame 18
    dialog.close()


def test_statistics_window(window, capture_file):
    window.open_file(capture_file, ask=False)
    window.updater.run_until_caught_up()
    dialog = window.show_statistics("conversations")
    assert dialog.tabs.currentIndex() == 1
    assert dialog.hierarchy_tree.topLevelItem(0).text(0) == "frame"
    assert dialog.hierarchy_tree.topLevelItem(0).text(2) == "10"
    ipv4 = dialog.conversation_tabs.widget(1)
    assert ipv4.rowCount() == 4
    dialog._filter_row(ipv4, 0)
    window.updater.run_until_caught_up()
    assert window.filter_bar.applied_text.startswith("ip.addr == ")
    assert dialog.stats.interval_ns == 100_000_000  # 4.5 s of packets: 100 ms buckets
    assert len(dialog.io_series.points()) == 2 * len(dialog.stats.io) == 2 * 46  # steps
    dialog.close()


def test_apply_as_filter_from_the_details(window, capture_file):
    window.open_file(capture_file, ask=False)
    window.updater.run_until_caught_up()
    window.packet_list.selectRow(row_of(window, "dns_query"))
    node = window.details.select_field("dns.qry.name")
    window._field_filter(field_filter(node), True)
    window.updater.run_until_caught_up()
    assert window.filter_bar.applied_text == 'dns.qry.name == "example.com"'
    assert window.model.rowCount() == 1
    assert window.go_to_packet(1) and not window.go_to_packet(2)  # 2 is filtered out


def test_coloring_rules_editor(app):
    from sniffer.analysis.coloring import default_rules

    dialog = ColoringRulesDialog(default_rules())
    assert dialog.rules() == default_rules()
    dialog.table.item(0, 2).setText("tcp.nope")
    assert dialog.table.item(0, 2).background().color() == QColor(pick(INVALID))
    dialog.table.selectRow(1)
    dialog._move(-1)
    assert dialog.rules()[0].name == "ICMP errors"


# --- live capture --------------------------------------------------------------------------


@pytest.mark.npcap
@pytest.mark.skipif(not npcap.is_available(), reason="Npcap/libpcap not installed")
@pytest.mark.parametrize("separate", [True, False], ids=["capture-process", "in-process"])
def test_live_capture_then_click_a_packet_and_a_field(window, tmp_path, separate):
    """Capture live, click a packet, click a field: its bytes light up. The capture runs in
    its own process by default; in-process still works."""
    from sniffer.ui.capture_worker import CaptureWorker, ProcessCaptureWorker

    window.separate_process_action.setChecked(separate)
    loop = loopback_interface()
    with UdpTraffic() as traffic:
        assert window.start_capture(loop.name, f"udp port {traffic.port}", ask=False), window.errors
        assert isinstance(window.worker, ProcessCaptureWorker if separate else CaptureWorker)
        assert not window.separate_process_action.isEnabled()  # not while capturing
        assert window.capturing and not window.start_action.isEnabled()
        wait_until(lambda: window.model.rowCount() >= 3)
        window.stop_capture()
    assert not window.capturing and window.start_action.isEnabled()
    assert window.windowTitle().endswith("(stopped) * - sniffer")  # unsaved
    assert "Dropped: 0" in window.counts_label.text()

    window.packet_list.selectRow(0)
    assert window.details.topLevelItem(1).text(0) == "Null/Loopback"
    window.details.select_field("udp.dstport")
    assert window.hex_view.highlighted == (4 + 20 + 2, 2)
    port = window.hex_view.highlighted_text()[0].replace(" ", "")
    assert int(port, 16) == traffic.port

    assert window.save_to(str(tmp_path / "live.pcapng"))
    assert not window.unsaved
    with open_capture(tmp_path / "live.pcapng") as reader:
        assert len(list(reader)) == len(window.store)
        assert reader.interfaces[0].filter == f"udp port {traffic.port}"


@pytest.mark.npcap
@pytest.mark.skipif(not npcap.is_available(), reason="Npcap/libpcap not installed")
def test_live_capture_with_a_display_filter_and_restart(window):
    loop = loopback_interface()
    with UdpTraffic() as traffic:
        window.filter_bar.set_text(f"udp.dstport == {traffic.port}")
        window.filter_bar.apply()
        assert window.start_capture(loop.name, "udp", ask=False)
        wait_until(lambda: window.model.rowCount() >= 2)
        first_store = window.store
        window.restart_capture()
        assert window.capturing and window.store is not first_store
        wait_until(lambda: window.model.rowCount() >= 2)
        window.stop_capture()
    assert window.model.filtered
    assert all(window.store.dissect(window.model.packet_index(r)).value("udp.dstport")
               == traffic.port for r in range(window.model.rowCount()))
