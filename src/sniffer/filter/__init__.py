"""Display filters: Wireshark's filter language, applied to dissected packets.

    flt = compile_filter('dns && ip.src == 192.168.1.10')
    flt.matches(dissection)  # -> bool

A bad filter raises FilterError; ``err.caret()`` underlines the problem.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from sniffer.core.engine import Dissection, load_builtin_dissectors
from sniffer.core.fields import FIELDS, Base, FieldRegistry, FieldType, format_relative_time
from sniffer.filter.compiler import Compiler
from sniffer.filter.errors import FilterError
from sniffer.filter.parser import parse

__all__ = ["DisplayFilter", "FilterError", "compile_filter", "field_filter"]


@dataclass(frozen=True)
class DisplayFilter:
    text: str
    test: Callable[[dict], bool]
    fields: frozenset[str]  # every field the filter refers to

    def matches(self, dissection: Dissection) -> bool:
        return self.test(dissection.field_index())

    __call__ = matches


def field_filter(node) -> str | None:
    """A display filter that matches a tree node's field and value (for "Apply as Filter"),
    e.g. ``ip.src == 192.168.1.2`` or ``dns.qry.name == "example.com"``. None for labels."""
    f = node.field
    if f is None:
        return None
    value = node.value
    if f.is_protocol or f.type is FieldType.NONE or value is None:
        return f.abbrev
    t = f.type
    if t is FieldType.STRING:
        escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
        return f'{f.abbrev} == "{escaped}"'
    if t is FieldType.BOOL:
        return f"{f.abbrev} == {int(bool(value))}"
    if t in (FieldType.UINT, FieldType.INT):
        hex_base = f.base in (Base.HEX, Base.HEX_DEC) and value >= 0
        return f"{f.abbrev} == {hex(value) if hex_base else value}"
    if t is FieldType.BYTES:
        return f"{f.abbrev} == {bytes(value).hex(':')}" if value else f.abbrev
    if t is FieldType.RELATIVE_TIME:
        return f"{f.abbrev} == {format_relative_time(int(value))}"
    if t is FieldType.ABSOLUTE_TIME:
        return f.abbrev
    return f"{f.abbrev} == {value}"


def compile_filter(text: str, fields: FieldRegistry | None = None) -> DisplayFilter:
    """Parse and type-check a display filter. The empty filter matches every packet."""
    load_builtin_dissectors()  # their fields must be registered first
    compiler = Compiler(text, fields or FIELDS)
    test = compiler.compile(parse(text))
    return DisplayFilter(text.strip(), test, frozenset(compiler.used))
