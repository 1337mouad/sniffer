"""The plugin system: loading, what a plugin registers, unloading and hot reload; and
the store features plugins build on (observers, extra columns, marks, comments)."""

import os
import textwrap
import time

import pytest

from sniffer import plugins
from sniffer.core.engine import Session
from sniffer.core.fields import FIELDS
from sniffer.core.registry import REGISTRY
from sniffer.core.store import MARKED, PacketStore
from sniffer.extensions import EXTENSIONS
from sniffer.fileio import PcapngWriter, open_capture
from sniffer.filter import compile_filter

from packets import TS, ethernet, frame, ipv4, udp

MYPROTO = '''
"""My protocol: a test plugin."""
from sniffer.api import *

PROTO = protocol("myproto", "My Protocol", "MYPROTO")
VERSION = field("myproto.version", "Version")

@dissector(PROTO)
def dissect(buf, pkt, tree):
    node = tree.add_protocol(PROTO, buf)
    version = node.add(VERSION, 0, 1).value
    pkt.columns.set(protocol="MYPROTO", info=f"version {version}")

register_port("udp.port", 9999, "myproto")
add_column("Ver", field="myproto.version")
add_column("Len x2", func=lambda d: d.frame.original_length * 2)
add_color_rule("Mine", "myproto", "#000000", "#ffcc00")
add_alert("Old version", filter="myproto.version < 2", message="old myproto",
          severity="info")
add_exporter("Versions", ".txt", lambda packets, out, context: None)
'''


def write_plugin(folder, name, text):
    path = folder / f"{name}.py"
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


@pytest.fixture
def manager(tmp_path):
    folder = tmp_path / "plugins"
    folder.mkdir()
    m = plugins.PluginManager([folder])
    m.folder = folder
    yield m
    m.unload_all()


def myproto_packet(version=1, number=1):
    return frame(ethernet(ipv4(udp(5000, 9999, bytes([version, 0, 0])), 17), 0x0800),
                 number=number)


# --- loading and unloading --------------------------------------------------------------------


def test_plugin_registers_and_unloads_everything(manager):
    write_plugin(manager.folder, "myproto", MYPROTO)
    [plugin] = manager.load_all()
    assert plugin.loaded and plugin.error is None
    assert plugin.description == "My protocol: a test plugin."
    assert "myproto" in REGISTRY.dissectors and "myproto.version" in FIELDS
    assert REGISTRY.lookup("udp.port", 9999).name == "myproto"
    owned = EXTENSIONS.owned_by("myproto")
    assert [c.title for c in owned["columns"]] == ["Ver", "Len x2"]
    assert len(owned["alerts"]) == len(owned["color_rules"]) == len(owned["exporters"]) == 1
    assert plugin.summary() == ("1 dissector, 2 fields, 1 port, 2 columns, 1 color rule, "
                                "1 alert, 1 exporter")

    d = Session().dissect(myproto_packet(3))
    assert d.columns.info == "version 3"
    assert compile_filter("myproto.version == 3").matches(d)

    manager.unload("myproto")
    assert "myproto" not in REGISTRY.dissectors and "myproto.version" not in FIELDS
    assert REGISTRY.lookup("udp.port", 9999) is None
    assert not any(EXTENSIONS.owned_by("myproto").values())


def test_overriding_a_builtin_port_is_restored(manager):
    write_plugin(manager.folder, "grab80", """
        from sniffer.api import register_port
        register_port("tcp.port", 80, "data")
    """)
    manager.load_all()
    assert REGISTRY.lookup("tcp.port", 80).name == "data"
    manager.unload("grab80")
    assert REGISTRY.lookup("tcp.port", 80).name == "http"


def test_replacing_a_builtin_heuristic_is_restored(manager):
    original = [n for _, n in REGISTRY.heuristics["tcp"]]
    write_plugin(manager.folder, "heur", """
        from sniffer.api import register_heuristic
        register_heuristic("tcp", "http", lambda buf, pkt: False)
    """)
    manager.load_all()
    manager.unload("heur")
    assert sorted(n for _, n in REGISTRY.heuristics["tcp"]) == sorted(original)


@pytest.mark.parametrize(("source", "expected"), [
    ("from sniffer.api import *\nPROTO = protocol('half', 'Half', 'HALF')\n1 / 0\n",
     "ZeroDivisionError (line 3): division by zero"),
    ("def broken(:\n", "SyntaxError (line 1)"),
    ("import sys\nsys.exit(1)\n", "SystemExit (line 2)"),
])
def test_a_broken_plugin_reports_and_leaves_nothing(manager, source, expected):
    (manager.folder / "bad.py").write_text(source, encoding="utf-8")
    [plugin] = manager.load_all()
    assert not plugin.loaded
    assert plugin.error.startswith(expected)
    assert "half" not in FIELDS
    assert "half" not in REGISTRY.dissectors


def test_hot_reload_picks_up_edits_new_and_deleted_files(manager):
    path = write_plugin(manager.folder, "myproto", MYPROTO)
    manager.load_all()
    assert manager.reload_changed() == []
    write_plugin(manager.folder, "myproto", MYPROTO.replace("version {version}", "v{version}"))
    os.utime(path, (time.time() + 5, time.time() + 5))  # make sure the time stamp moves
    write_plugin(manager.folder, "extra", "from sniffer.api import *\n"
                 "add_column('Extra', func=lambda d: 'x')\n")
    notified = []
    EXTENSIONS.subscribe(lambda: notified.append(1))
    try:
        assert sorted(manager.reload_changed()) == ["extra", "myproto"]
    finally:
        EXTENSIONS._listeners.pop()
    assert notified == [1]
    assert Session().dissect(myproto_packet(2)).columns.info == "v2"
    assert len(EXTENSIONS.owned_by("myproto")["columns"]) == 2  # not doubled
    path.unlink()
    assert manager.reload_changed() == ["myproto"]
    assert "myproto" not in REGISTRY.dissectors


def test_folder_plugins_and_skipped_files(manager):
    package = manager.folder / "bundle"
    package.mkdir()
    (package / "__init__.py").write_text("from .part import NAME\n"
                                         "from sniffer.api import add_column\n"
                                         "add_column(NAME, func=lambda d: '')\n")
    (package / "part.py").write_text("NAME = 'From a folder'\n")
    write_plugin(manager.folder, "_draft", "raise RuntimeError('not loaded')")
    manager.load_all()
    assert list(manager.plugins) == ["bundle"]
    assert [c.title for c in EXTENSIONS.owned_by("bundle")["columns"]] == ["From a folder"]


def test_default_plugin_dirs(monkeypatch, tmp_path):
    monkeypatch.setenv(plugins.ENV_VAR, os.pathsep.join([str(tmp_path / "a"), str(tmp_path)]))
    assert plugins.default_plugin_dirs() == [tmp_path / "a", tmp_path]
    monkeypatch.delenv(plugins.ENV_VAR)
    dirs = plugins.default_plugin_dirs()
    assert dirs[0].name == "plugins" and dirs[0].parent.name  # the config folder's
    assert dirs[-1].name == "plugins"  # and the project's (running from source)


# --- the store features plugins use -------------------------------------------------------------


def write_capture(path, count=5):
    with PcapngWriter(path) as writer:
        for i in range(count):
            writer.write(frame(ethernet(ipv4(udp(5000, 53 + i, b"x"), 17), 0x0800),
                               number=i + 1, timestamp_ns=TS + i * 1000))
    return path


class Recorder:
    def __init__(self):
        self.seen = []

    def packet(self, index, dissection):
        self.seen.append((index, dissection.frame.number))


def test_observers_see_each_packet_once_in_order(tmp_path):
    with PacketStore.open(write_capture(tmp_path / "c.pcapng")) as store:
        recorder = store.attach_observer("rec", Recorder)
        store.dissect(2)  # catches up 0 and 1 first
        store.dissect(0)  # a revisit: not seen again
        store.analyze()
        assert recorder.seen == [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)]
        store.reset_analysis()
        fresh = store.observers["rec"]
        assert fresh is not recorder and fresh.seen == []
        store.analyze()
        assert len(fresh.seen) == 5


def test_a_broken_observer_is_switched_off(tmp_path):
    class Broken:
        def packet(self, index, dissection):
            raise ValueError("oops")

    with PacketStore.open(write_capture(tmp_path / "c.pcapng")) as store:
        store.attach_observer("broken", Broken)
        store.attach_observer("rec", Recorder)
        store.analyze()
        assert store.observer_errors == {"broken": "ValueError: oops"}
        assert len(store.observers["rec"].seen) == 5


def test_extra_columns_and_marks(tmp_path):
    from sniffer.analysis.columns import field_column
    from sniffer.extensions import ColumnSpec

    with PacketStore.open(write_capture(tmp_path / "c.pcapng")) as store:
        store.set_columns([field_column("udp.dstport"),
                           ColumnSpec("Store", lambda d, s: len(s)),
                           ColumnSpec("Broken", lambda d: 1 / 0)])
        assert store.row(1).extra == ("54", "5", "[error: ZeroDivisionError]")
        assert store.toggle_mark(1) is True
        assert store.row(1).color == MARKED
        assert compile_filter("frame.marked == 1").matches(store.dissect(1))
        assert not compile_filter("frame.marked == 1").matches(store.dissect(0))
        store.toggle_mark(1)
        assert store.row(1).color != MARKED


def test_comments_are_edited_and_saved(tmp_path):
    with PacketStore.open(write_capture(tmp_path / "c.pcapng")) as store:
        store.set_comments(3, ["  suspicious  ", "", "check later"])
        assert store.comments(3) == ("suspicious", "check later")
        assert store.modified and store.commented() == [3]
        assert compile_filter('frame.comment contains "susp"').matches(store.dissect(3))
        out = tmp_path / "out.pcapng"
        store.export(out, extra_comments=lambda i: ("Process: x.exe (PID 1)",) if i == 0 else ())
    with open_capture(out) as reader:
        saved = [r.comments for r in reader.records()]
    assert saved[0] == ("Process: x.exe (PID 1)",)
    assert saved[3] == ("suspicious", "check later")
