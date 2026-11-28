"""The plugin API: everything a plugin file needs, in one import.

Drop a ``.py`` file in your plugins folder (``%APPDATA%\\sniffer\\plugins`` or the
project's ``plugins/``) and it's loaded at start; save it again and the window reloads it.

    from sniffer.api import *

    PROTO = protocol("myproto", "My Protocol", "MYPROTO")
    VERSION = field("myproto.version", "Version")

    @dissector(PROTO)
    def dissect(buf, pkt, tree):
        node = tree.add_protocol(PROTO, buf)
        node.add(VERSION, 0, 1)
        pkt.columns.set(protocol="MYPROTO", info="hello")

    register_port("udp.port", 9999, "myproto")
    add_column("Version", field="myproto.version")
    add_alert("Old version", filter="myproto.version < 2", severity="info")

Everything a plugin registers is undone when it's unloaded or reloaded.
"""

from __future__ import annotations

from collections.abc import Callable

from sniffer.analysis.columns import field_column, field_values
from sniffer.core.buffer import Buffer, DissectionError
from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY, HeuristicCheck
from sniffer.core.tree import Severity
from sniffer.extensions import (
    EXTENSIONS,
    AlertRule,
    ColorRuleSpec,
    ColumnSpec,
    ExporterSpec,
    ObserverSpec,
    PanelSpec,
)
from sniffer.filter import compile_filter

__all__ = [
    "Base", "Buffer", "DissectionError", "FieldType", "Severity", "add_alert", "add_color_rule",
    "add_column", "add_exporter", "add_observer", "add_panel", "compile_filter", "dissector",
    "field", "field_values", "protocol", "register_field", "register_heuristic",
    "register_port",
]

register_field = field  # the same thing, under the name the plan uses


def dissector(proto, *, name: str | None = None, pdu_length: Callable | None = None):
    """Decorator: register a dissector for a protocol (see README, "Writing a dissector").
    ``pdu_length(data)`` turns on TCP reassembly for it."""
    return REGISTRY.dissector(proto, name=name, pdu_length=pdu_length)


def register_port(table: str, key, dissector_name: str) -> None:
    """Send what ``table`` maps ``key`` to (e.g. "udp.port" 9999) to a dissector."""
    REGISTRY.register(table, key, dissector_name)


def register_heuristic(table: str, dissector_name: str, check: HeuristicCheck) -> None:
    """Try a dissector on any packet of ``table`` ("tcp" or "udp") that ``check`` accepts."""
    REGISTRY.heuristic(table, dissector_name, check)


def add_column(title: str, field: str | None = None, *, func: Callable | None = None,
               width: int | None = None, align: str = "left", visible: bool = True,
               description: str = "") -> ColumnSpec:
    """A packet-list column: a field's values (``field="dns.qry.name"``), or what
    ``func(dissection)`` / ``func(dissection, store)`` returns."""
    if (field is None) == (func is None):
        raise ValueError("add_column needs either field= or func=")
    if field is not None:
        spec = field_column(field, title)
        spec.width, spec.visible = width, visible
        spec.description = description or spec.description
        if align != "left":
            spec.align = align
    else:
        spec = ColumnSpec(title, func, width=width, align=align, visible=visible,
                          description=description)
    return EXTENSIONS.add("columns", spec)


def add_color_rule(name: str, filter: str, foreground: str = "#000000",  # noqa: A002
                   background: str = "#ffffff") -> ColorRuleSpec:
    """Color packets that match ``filter``. Plugin rules come before your own rules."""
    compile_filter(filter)  # a mistake shows when the plugin loads, not at every packet
    return EXTENSIONS.add("color_rules", ColorRuleSpec(name, filter, foreground, background))


def add_alert(name: str, *, filter: str | None = None, func: Callable | None = None,  # noqa: A002
              message: str | Callable | None = None, severity: str = "warning",
              key: Callable | None = None, cooldown: float = 60.0,
              description: str = "", settings: dict | None = None) -> AlertRule:
    """Raise an alert when a packet matches ``filter``, or when ``func(dissection, state)``
    returns a message. See ``sniffer.extensions.AlertRule``."""
    if filter is not None:
        compile_filter(filter)
    rule = AlertRule(name, filter, func, message, severity, key, cooldown, description,
                     settings=dict(settings or {}))
    return EXTENSIONS.add("alerts", rule)


def add_panel(title: str, factory: Callable, *, area: str = "bottom") -> PanelSpec:
    """A dockable panel: ``factory(context)`` returns a Qt widget. ``context`` has
    ``store`` (the open capture or None), ``selected()`` (the selected packet's dissection),
    ``apply_filter(text)`` and ``go_to(number)``. A widget with a ``refresh()`` method
    gets it called about once a second."""
    return EXTENSIONS.add("panels", PanelSpec(title, factory, area))


def add_exporter(name: str, extension: str, func: Callable, *, description: str = "",
                 binary: bool = False) -> ExporterSpec:
    """Save packets in your own format: ``func(dissections, out, context)``."""
    if not extension.startswith("."):
        extension = "." + extension
    return EXTENSIONS.add("exporters", ExporterSpec(name, extension, func, description, binary))


def add_observer(name: str, factory: Callable) -> ObserverSpec:
    """Something that sees every packet once, in order: ``factory()`` returns an object
    with ``packet(index, dissection)``; it's then ``store.observers[name]``."""
    return EXTENSIONS.add("observers", ObserverSpec(name, factory))
