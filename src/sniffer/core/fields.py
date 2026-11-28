"""The field registry: every protocol and field a dissector can put in a tree.

Fields are named the way Wireshark names them (``ip.src``, ``tcp.flags.syn``,
``dns.qry.name``) so display filters, columns and coloring rules
can use the names people already know.

Define fields at module level in a dissector::

    PROTO = protocol("ip", "Internet Protocol Version 4", "IPv4")
    TTL = field("ip.ttl", "Time to Live")
    DF = field("ip.flags.df", "Don't fragment", FieldType.BOOL, bitmask=0x4000)
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import datetime
from enum import Enum


class FieldType(Enum):
    PROTOCOL = "protocol"  # a protocol layer; no value
    NONE = "none"  # a label with no value
    UINT = "uint"
    INT = "int"
    BOOL = "bool"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    MAC = "mac"
    BYTES = "bytes"
    STRING = "string"
    ABSOLUTE_TIME = "absolute_time"  # value: nanoseconds since the Unix epoch
    RELATIVE_TIME = "relative_time"  # value: nanoseconds


class Base(Enum):
    NONE = "none"
    DEC = "dec"
    HEX = "hex"
    DEC_HEX = "dec_hex"
    HEX_DEC = "hex_dec"


INTEGER_TYPES = frozenset({FieldType.UINT, FieldType.INT, FieldType.BOOL})
# Some Wireshark names are camelCase after the first letter, like x509af.serialNumber.
_ABBREV = re.compile(r"^[a-z0-9][A-Za-z0-9_.\-]*$")


@dataclass(frozen=True, eq=False)
class Field:
    abbrev: str  # filter name, e.g. "ip.src"
    name: str  # display name, e.g. "Source Address"
    type: FieldType = FieldType.UINT
    base: Base = Base.DEC
    bitmask: int = 0  # for fields that are some bits of a larger integer
    strings: Mapping[int, str] | None = None  # value -> meaning
    unit: str = ""  # appended to numbers, e.g. " bytes"
    short_name: str = ""  # protocols only: the Protocol column text, e.g. "IPv4"
    description: str = ""
    shift: int = dc_field(init=False, default=0)

    def __post_init__(self) -> None:
        if not _ABBREV.match(self.abbrev):
            raise ValueError(f"bad field name {self.abbrev!r}: start with a lowercase letter "
                             "or digit, then use letters, digits, '.', '_' or '-'")
        if self.bitmask and self.type not in INTEGER_TYPES:
            raise ValueError(f"{self.abbrev}: only integer fields can have a bitmask")
        if self.bitmask:
            object.__setattr__(self, "shift", (self.bitmask & -self.bitmask).bit_length() - 1)

    @property
    def is_protocol(self) -> bool:
        return self.type is FieldType.PROTOCOL

    def format_value(self, value: object, length: int = 0) -> str:
        """The value as Wireshark would show it after ``Name: ``."""
        if value is None:
            return ""
        t = self.type
        if t is FieldType.BOOL:
            if self.strings is not None:
                return self.strings.get(int(bool(value)), str(bool(value)))
            return ("Set" if value else "Not set") if self.bitmask else str(bool(value))
        if t in (FieldType.UINT, FieldType.INT):
            number = self._number(int(value), length)
            if self.strings is not None:
                meaning = self.strings.get(int(value))
                return f"{meaning} ({number})" if meaning else f"Unknown ({number})"
            return number + self.unit
        if t is FieldType.BYTES:
            raw = bytes(value)
            text = raw[:32].hex()
            return text + "…" if len(raw) > 32 else text
        if t is FieldType.ABSOLUTE_TIME:
            return format_absolute_time(int(value))
        if t is FieldType.RELATIVE_TIME:
            return format_relative_time(int(value)) + " seconds"
        return f"{value}{self.unit}"

    def _number(self, value: int, length: int) -> str:
        bits = self.bitmask.bit_length() - self.shift if self.bitmask else length * 8
        digits = max((bits + 3) // 4, 1)
        hex_text = f"0x{value:0{digits}x}"
        if self.base is Base.HEX:
            return hex_text
        if self.base is Base.DEC_HEX:
            return f"{value} ({hex_text})"
        if self.base is Base.HEX_DEC:
            return f"{hex_text} ({value})"
        return str(value)

    def _definition(self) -> tuple:
        return (
            self.abbrev, self.name, self.type, self.base, self.bitmask,
            dict(self.strings) if self.strings is not None else None,
            self.unit, self.short_name,
        )

    def __repr__(self) -> str:
        return f"Field({self.abbrev!r})"


class FieldRegistry:
    def __init__(self) -> None:
        self._fields: dict[str, Field] = {}

    def register(self, new: Field) -> Field:
        existing = self._fields.get(new.abbrev)
        if existing is not None:
            if existing._definition() == new._definition():
                return existing  # e.g. a module imported twice
            raise ValueError(f"field {new.abbrev!r} is already defined differently")
        self._fields[new.abbrev] = new
        return new

    def unregister(self, abbrev: str) -> None:
        """Forget a field (when a plugin that defined it is unloaded)."""
        self._fields.pop(abbrev, None)

    def get(self, abbrev: str) -> Field | None:
        return self._fields.get(abbrev)

    def protocols(self) -> list[Field]:
        return [f for f in self._fields.values() if f.is_protocol]

    def __contains__(self, abbrev: object) -> bool:
        return abbrev in self._fields

    def __iter__(self) -> Iterator[Field]:
        return iter(self._fields.values())

    def __len__(self) -> int:
        return len(self._fields)


FIELDS = FieldRegistry()


def field(abbrev: str, name: str, type: FieldType = FieldType.UINT, **options) -> Field:  # noqa: A002
    """Define (and register) a field."""
    return FIELDS.register(Field(abbrev, name, type, **options))


def protocol(abbrev: str, name: str, short_name: str) -> Field:
    """Define (and register) a protocol, e.g. ``protocol("ip", "...Version 4", "IPv4")``."""
    return FIELDS.register(
        Field(abbrev, name, FieldType.PROTOCOL, base=Base.NONE, short_name=short_name)
    )


def format_absolute_time(ns: int) -> str:
    seconds, nanos = divmod(ns, 1_000_000_000)
    local = datetime.fromtimestamp(seconds).astimezone()
    return f"{local:%Y-%m-%d %H:%M:%S}.{nanos:09d} {local:%z}"


def format_relative_time(ns: int) -> str:
    sign = "-" if ns < 0 else ""
    seconds, nanos = divmod(abs(ns), 1_000_000_000)
    return f"{sign}{seconds}.{nanos:09d}"


def bit_pattern(bits: int, mask: int, width: int) -> str:
    """Wireshark's bit display: ``.... ..1.`` shows the masked bits of a ``width``-bit value."""
    out = []
    for i in range(width - 1, -1, -1):
        bit = 1 << i
        out.append(("1" if bits & bit else "0") if mask & bit else ".")
        if i and i % 4 == 0:
            out.append(" ")
    return "".join(out)
