"""The protocol tree: what the detail pane shows, and what filters will search.

Every node remembers *where* its bytes are (buffer + offset + length), so the GUI
can highlight them in the hex view, and *what* they mean (field + value).

Dissectors build trees with :meth:`Node.add`, which reads the value out of the
buffer according to the field's type, so the value and the highlighted bytes
can never disagree::

    ip = tree.add_protocol(PROTO, buf, 0, 20, label="Internet Protocol Version 4, ...")
    ip.add(VERSION, 0, 1)   # bitmask 0xF0 -> value 4, shown as "0100 .... = Version: 4"
    ip.add(TTL, 8, 1)
"""

from __future__ import annotations

from collections.abc import Iterator
from enum import IntEnum

from sniffer.core.buffer import Buffer
from sniffer.core.fields import Field, FieldType, bit_pattern


class Severity(IntEnum):
    """Expert info levels, as in Wireshark."""

    CHAT = 1
    NOTE = 2
    WARNING = 3
    ERROR = 4


_READ = object()  # "read the value from the buffer"


class Node:
    __slots__ = (
        "field", "buffer", "offset", "length", "value", "label", "bits",
        "children", "hidden", "generated", "severity",
    )

    def __init__(
        self,
        field: Field | None = None,
        buffer: Buffer | None = None,
        offset: int = 0,
        length: int = 0,
        value: object = None,
        label: str | None = None,
        bits: int | None = None,
        hidden: bool = False,
        generated: bool = False,
        severity: Severity | None = None,
    ):
        self.field = field
        self.buffer = buffer
        self.offset = offset  # relative to ``buffer``
        self.length = length
        self.value = value
        self.label = label  # replaces the default "Name: value" text
        self.bits = bits  # raw masked bits, for bitfield display
        self.children: list[Node] = []
        self.hidden = hidden  # searchable by filters but not shown (e.g. ip.addr)
        self.generated = generated  # computed by us, not read from the packet: shown in [ ]
        self.severity = severity  # set for expert info nodes

    # --- building -----------------------------------------------------------------

    def add(
        self,
        field: Field,
        offset: int,
        length: int,
        *,
        value: object = _READ,
        label: str | None = None,
        little_endian: bool = False,
        buffer: Buffer | None = None,
        hidden: bool = False,
    ) -> Node:
        """Add a field found at ``offset``/``length``; its value is read unless given."""
        buf = buffer or self.buffer
        if buf is None:
            raise ValueError("this node has no buffer; pass buffer=")
        bits = None
        mask = field.bitmask
        if mask:
            bits = buf.uint(offset, length, little_endian=little_endian) & mask
            if value is _READ:
                value = bits >> field.shift
                if field.type is FieldType.BOOL:
                    value = bool(value)
        elif value is _READ:
            value = read_value(field, buf, offset, length, little_endian=little_endian)
        node = Node(field, buf, offset, length, value, label, bits, hidden)
        self.children.append(node)
        return node

    def add_protocol(
        self,
        field: Field,
        buffer: Buffer,
        offset: int = 0,
        length: int | None = None,
        *,
        label: str | None = None,
    ) -> Node:
        """Add a protocol layer. ``length`` defaults to the rest of ``buffer``."""
        if length is None:
            length = buffer.remaining(offset)
        node = Node(field, buffer, offset, length, None, label)
        self.children.append(node)
        return node

    def add_text(
        self, text: str, offset: int = 0, length: int = 0, *, buffer: Buffer | None = None
    ) -> Node:
        """Add a plain label (e.g. a "Queries" heading) covering some bytes."""
        node = Node(None, buffer or self.buffer, offset, length, None, text)
        self.children.append(node)
        return node

    def add_generated(self, field: Field, value: object, *, label: str | None = None) -> Node:
        """Add a value we computed rather than read (shown in brackets)."""
        node = Node(field, self.buffer, 0, 0, value, label, None, False, True)
        self.children.append(node)
        return node

    def add_expert(self, severity: Severity, text: str, offset: int = 0, length: int = 0) -> Node:
        node = Node(None, self.buffer, offset, length, None, text, severity=severity)
        self.children.append(node)
        return node

    # --- reading ------------------------------------------------------------------

    @property
    def text(self) -> str:
        """The line shown in the detail tree."""
        if self.severity is not None:
            return f"[{self.label}]"
        f = self.field
        if f is None:
            return self.label or ""
        if self.label is not None:
            text = self.label
        elif f.is_protocol:
            text = f.name
        else:
            text = f"{f.name}: {f.format_value(self.value, self.length)}"
        if self.bits is not None:
            text = f"{bit_pattern(self.bits, f.bitmask, self.length * 8)} = {text}"
        return f"[{text}]" if self.generated else text

    @property
    def abbrev(self) -> str | None:
        return self.field.abbrev if self.field else None

    @property
    def absolute_offset(self) -> int:
        return self.buffer.absolute(self.offset) if self.buffer else 0

    def walk(self) -> Iterator[Node]:
        """Every node below this one, depth first, in display order."""
        for child in self.children:
            yield child
            yield from child.walk()

    def find(self, abbrev: str) -> Node | None:
        return next((n for n in self.walk() if n.field and n.field.abbrev == abbrev), None)

    def find_all(self, abbrev: str) -> list[Node]:
        return [n for n in self.walk() if n.field and n.field.abbrev == abbrev]

    def __repr__(self) -> str:
        return f"Node({self.text!r}, offset={self.absolute_offset}, length={self.length})"


def read_value(
    field: Field, buf: Buffer, offset: int, length: int, *, little_endian: bool = False
) -> object:
    t = field.type
    if t is FieldType.UINT:
        return buf.uint(offset, length, little_endian=little_endian)
    if t is FieldType.INT:
        raw = buf.uint(offset, length, little_endian=little_endian)
        sign = 1 << (length * 8 - 1)
        return raw - (sign << 1) if raw & sign else raw
    if t is FieldType.BOOL:
        return buf.uint(offset, length, little_endian=little_endian) != 0
    if t is FieldType.IPV4:
        return buf.ipv4(offset)
    if t is FieldType.IPV6:
        return buf.ipv6(offset)
    if t is FieldType.MAC:
        return buf.mac(offset)
    if t is FieldType.BYTES:
        return buf.get_bytes(offset, length)
    if t is FieldType.STRING:
        raw = buf.get_bytes(offset, length)
        return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    if t in (FieldType.PROTOCOL, FieldType.NONE):
        return None
    raise TypeError(f"{field.abbrev}: {t.value} values can't be read from bytes; pass value=")
