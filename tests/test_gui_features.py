"""Features in the window: panels, extra columns, marks and comments, export, plugins
with hot reload, alert rules, the Python console."""

import json
import os
import textwrap
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import QSettings  # noqa: E402
from PySide6.QtGui import QColor  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from sniffer import plugins  # noqa: E402
from sniffer.features.exporters import find_exporter  # noqa: E402
from sniffer.fileio import PcapngWriter, open_capture  # noqa: E402
from sniffer.ui.main_window import MainWindow  # noqa: E402
from sniffer.ui.packet_list import MARKED_COLORS  # noqa: E402
from sniffer.ui.plugin_dialogs import AlertRulesDialog, PluginsDialog  # noqa: E402
from test_features import cleartext_frames, http_frames, renumber  # noqa: E402

from conversation import Conversation  # noqa: E402

BUILTIN_PANELS = ["Alerts", "Bookmarks", "Devices", "Domains", "Bandwidth", "Python Console"]


@pytest.fixture(scope="session")
def app():
    return QApplication.instance() or QApplication([])


def make_window(tmp_path):
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    w = MainWindow(settings)
    w.errors = []
    w._error = lambda title, text: w.errors.append((title, text))
    return w


@pytest.fixture
def window(app, tmp_path):
    w = make_window(tmp_path)
    yield w
    if w.capturing:
        w.stop_capture()
    w.unsaved = False
    w.close()


def open_frames(window, tmp_path, frames, name="c.pcapng"):
    path = tmp_path / name
    with PcapngWriter(path) as writer:
        for f in frames:
            writer.write(f)
    window.open_file(str(path), ask=False)
    window.updater.run_until_caught_up()
    window.store.analyze()
    window.features.refresh()
    return path


# --- panels ---------------------------------------------------------------------------------------


def test_builtin_panels_fill_from_the_capture(window, tmp_path):
    assert [s.title for s in window.features.docks] == BUILTIN_PANELS
    open_frames(window, tmp_path, cleartext_frames())
    features = window.features
    for title in BUILTIN_PANELS:
        features.show_panel(title)
    alerts = features.panel("Alerts")
    rules = [alerts.table.item(r, 3).text() for r in range(alerts.table.rowCount())]
    assert rules.count("Cleartext credentials") == 6 and rules.count("New domain") == 1
    assert "7 alerts: 6 critical, 0 warnings, 1 info" in alerts.summary.text()
    assert features.alert_button.isVisibleTo(window)
    assert features.alert_button.text() == "⚠ 7 alerts"
    devices = features.panel("Devices")
    assert devices.table.item(0, 0).text() == "02:00:00:00:00:01"
    domains = features.panel("Domains")
    names = [domains.table.item(r, 0).text() for r in range(domains.table.rowCount())]
    assert "router.lan" in names and "shop.example" in names
    assert "packets" in features.panel("Bandwidth").summary.text()
    alerts.activated(alerts.payload(2))  # double-click: go to that packet
    assert window._selected_packet() + 1 == alerts.payload(2)


def test_domains_panel_double_click_filters(window, tmp_path):
    open_frames(window, tmp_path, http_frames())
    window.features.show_panel("Domains")
    panel = window.features.panel("Domains")
    panel.activated(panel.payload(0))
    window.updater.run_until_caught_up()
    assert window.filter_bar.edit.text() == "ip.addr == 10.0.0.2"


# --- columns --------------------------------------------------------------------------------------


def test_apply_as_column_and_hide_it(window, tmp_path, isolated_config):
    open_frames(window, tmp_path, http_frames())
    window.features.add_user_column("http.host")
    model = window.model
    assert model.titles() == ["No.", "Time", "Source", "Destination", "Protocol", "Length",
                              "Host", "Info"]
    assert model.data(model.index(3, 6)) == "example.com"
    assert model.data(model.index(3, 7)).startswith("GET /page")
    saved = json.loads((isolated_config / "columns.json").read_text(encoding="utf-8"))
    assert saved == {"columns": [{"title": "Host", "field": "http.host"}], "shown": ["Host"],
                     "hidden": []}
    window.features.set_column_visible("Host", False)
    assert "Host" not in model.titles()
    window.features.set_column_visible("Country", True)
    assert model.titles()[6] == "Country"
    window.features.remove_user_column(window.features.user_columns[0])
    assert window.features.user_columns == []


def test_process_column_appears_when_capturing_starts(window, monkeypatch):
    from sniffer.features import processes

    started = []
    monkeypatch.setattr(processes, "start_monitor", lambda: started.append(1) or object())
    window.features.capture_started()
    assert started and "Process" in window.model.titles()
    window.features.set_column_visible("Process", False)
    window.features.capture_started()  # you hid it: it stays hidden
    assert "Process" not in window.model.titles()


# --- marks and comments ---------------------------------------------------------------------------


def test_marks_comments_and_saving(window, tmp_path):
    open_frames(window, tmp_path, http_frames())
    features = window.features
    window.packet_list.selectRow(3)
    features.toggle_mark()
    model = window.model
    assert model.data(model.index(3, 0), 8) == MARKED_COLORS[1]  # BackgroundRole
    assert model.data(model.index(3, 0), 9) == QColor("#ffffff")  # ForegroundRole
    window.packet_list.selectRow(0)
    assert features.go_to_mark(1) and window._selected_packet() == 3
    features.set_comments(3, ["first request", "check this"])
    assert window.unsaved
    assert window.details.topLevelItem(0).text(0) == "Packet comments"
    features.show_panel("Bookmarks")
    bookmarks = features.panel("Bookmarks")
    assert bookmarks.table.item(0, 2).text() == "first request  |  check this"
    out = tmp_path / "saved.pcapng"
    assert window.save_to(str(out))
    with open_capture(out) as reader:
        assert [r.comments for r in reader.records()][3] == ("first request", "check this")
    features.unmark_all()
    assert not window.store.marked


# --- export ---------------------------------------------------------------------------------------


def test_export_displayed_packets(window, tmp_path):
    open_frames(window, tmp_path, http_frames())
    window.filter_bar.set_text("http")
    window.filter_bar.apply()
    window.updater.run_until_caught_up()
    out = tmp_path / "http.csv"
    assert window.features.export_with(find_exporter("csv"), str(out)) == 4
    assert out.read_text(encoding="utf-8").count("\n") == 5
    window.features._fill_export_menu()
    assert [a.text() for a in window.features.export_menu.actions()] == [
        "As JSON...", "As CSV...", "As HAR..."]


# --- plugins --------------------------------------------------------------------------------------

PLUGIN = '''
"""Shows payload sizes."""
from sniffer.api import *
from PySide6.QtWidgets import QLabel

add_column("Payload", func=lambda d: d.value("tcp.len") or "")
add_color_rule("Big", "tcp.len > 30", "#000000", "#ffaa00")
add_alert("Has payload", filter="tcp.len > 0", message="payload!", severity="info",
          key=lambda d: d.value("tcp.stream"))

class Panel(QLabel):
    def refresh(self):
        self.setText(f"{len(self.context.store or [])} packets")

def make(context):
    panel = Panel()
    panel.context = context
    return panel

add_panel("Sizes", make)
'''


def test_plugins_load_and_hot_reload(app, tmp_path, monkeypatch):
    folder = tmp_path / "plugins"
    folder.mkdir()
    path = folder / "sizes.py"
    path.write_text(textwrap.dedent(PLUGIN), encoding="utf-8")
    monkeypatch.setenv(plugins.ENV_VAR, str(folder))
    window = make_window(tmp_path)
    try:
        features = window.features
        assert "Payload" in window.model.titles()
        assert [s.title for s in features.docks][-1] == "Sizes"
        open_frames(window, tmp_path, http_frames())
        model = window.model
        assert model.data(model.index(3, 6)) == str(window.store.dissect(3).value("tcp.len"))
        assert model.colors[0] == (QColor("#000000"), QColor("#ffaa00"))
        features.show_panel("Sizes")
        assert features.panel("Sizes").text() == f"{len(window.store)} packets"
        messages = [a.message for a in window.store.observers["alerts"].alerts]
        assert messages.count("payload!") == 1  # once per conversation (its key)

        path.write_text(textwrap.dedent(PLUGIN).replace('"Payload"', '"Bytes"'),
                        encoding="utf-8")
        os.utime(path, (time.time() + 5, time.time() + 5))
        assert features.reload_plugins() == ["sizes"]
        assert "Bytes" in model.titles() and "Payload" not in model.titles()
        assert "Reloaded plugin: sizes" in window.statusBar().currentMessage()

        path.write_text("raise RuntimeError('half-written file')\n", encoding="utf-8")
        os.utime(path, (time.time() + 10, time.time() + 10))
        features.reload_plugins()
        assert "Bytes" not in model.titles()
        assert "Sizes" not in [s.title for s in features.docks]
        assert "failed: sizes: RuntimeError (line 1)" in window.statusBar().currentMessage()
        dialog = PluginsDialog(features.manager, window)
        assert dialog.table.item(0, 1).text() == "Error"
        dialog.close()
    finally:
        window.unsaved = False
        window.close()
        plugins.default_manager().unload_all()


# --- alert rules, console -------------------------------------------------------------------------


def test_alert_rules_dialog(window):
    from sniffer.analysis.alerts import configured_rules

    dialog = AlertRulesDialog(configured_rules(), window)
    row = next(r for r in range(dialog.table.rowCount())
               if dialog.table.item(r, 0).text() == "Port scan")
    dialog.table.item(row, 3).setText("ports=5, window=2.5")
    rules = {r.name: r for r in dialog.rules()}
    assert rules["Port scan"].settings == {"ports": 5, "window": 2.5}
    dialog.table.item(row, 3).setText("ports=lots")
    with pytest.raises(ValueError):
        dialog.rules()
    dialog.restore_defaults()
    assert dialog.table.item(row, 3).text() == "ports=20, window=10"
    dialog.close()


def test_python_console(window, tmp_path):
    open_frames(window, tmp_path, http_frames())
    window.features.show_panel("Python Console")
    console = window.features.panel("Python Console")
    console.refresh()
    console.run_line("count('http.request')")
    assert console.output.toPlainText().rstrip().endswith("2")
    assert console.run_line("for d in packets('http.response'):") is True
    console.run_line("    print(d.value('http.response.code'))")
    console.run_line("")
    assert console.output.toPlainText().rstrip().endswith("200\n200")
    window.packet_list.selectRow(3)
    console.run_line("selected().frame.number")
    assert console.output.toPlainText().rstrip().endswith("4")
    console.run_line("1/0")
    assert "ZeroDivisionError" in console.output.toPlainText()


def test_learning_domains_from_the_window(window, tmp_path, isolated_config):
    c = Conversation()
    c.send(b"GET / HTTP/1.1\r\nHost: www.example.net\r\n\r\n")
    open_frames(window, tmp_path, renumber(c.frames))
    assert window.store.observers["alerts"].alerts[0].message.startswith("First contact")
    assert window.features.learn_domains() == 1
    window.store.analyze()
    assert window.store.observers["alerts"].alerts == []


def test_switching_profiles(window, tmp_path):
    from sniffer import paths
    from sniffer.analysis.coloring import ColoringRule, save_rules
    from sniffer.ui.plugin_dialogs import ProfilesDialog

    open_frames(window, tmp_path, http_frames())
    features = window.features
    features.add_user_column("http.host")
    assert features.profile_button.text() == "Profile: Default"
    names = iter([("Audit", True), ("Audit 2", True)])
    dialog = ProfilesDialog(window, ask=lambda *a, **k: next(names))
    dialog.new()  # an empty profile
    dialog.copy()  # a copy of the selected one (Audit)
    assert paths.list_profiles() == ["Default", "Audit", "Audit 2"]
    dialog.close()
    paths.set_active_profile("Audit")
    save_rules([ColoringRule("Only DNS", "dns", "#000000", "#00ff00")])
    paths.set_active_profile("Default")
    features.switch_profile("Audit")
    assert features.profile_button.text() == "Profile: Audit"
    assert "Host" not in window.model.titles()  # Audit has no extra columns
    assert window.rules[0].name == "Only DNS"
    features.switch_profile("Default")
    assert "Host" in window.model.titles()
    assert window.rules[0].name != "Only DNS"


def test_window_and_app_icon(window):
    from PySide6.QtCore import QSize

    from sniffer.ui.icons import RESOURCES, app_icon, use_own_taskbar_identity

    assert (RESOURCES / "icon.png").is_file() and (RESOURCES / "icon.ico").is_file()
    icon = app_icon()
    assert not icon.isNull()
    assert QSize(16, 16) in icon.availableSizes() and QSize(256, 256) in icon.availableSizes()
    assert not window.windowIcon().isNull()
    use_own_taskbar_identity()  # harmless to call again
