"""Turn a parsed display filter into a fast test function, checking types on the way.

The test takes a packet's *field index* (``{"ip.src": [node, ...], ...}``, built once
per packet) and returns True or False.

Semantics follow Wireshark 4:

* A field can appear several times in one packet (``ip.addr`` twice, more with
  tunnels or ICMP errors). ``==``, ``<``, ``contains``, ``in``... are true if
  *any* occurrence matches.
* ``a != b`` means ``not (a == b)``: no occurrence equals b.
  ``!==`` (or ``~=``, ``any_ne``) means some occurrence differs; ``===`` (``all_eq``)
  means every occurrence equals.
* A comparison on a field the packet doesn't have is false (so ``!=`` is true).
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)

from sniffer.core.fields import Field, FieldRegistry, FieldType
from sniffer.core.values import MacAddress
from sniffer.filter.errors import FilterError
from sniffer.filter.parser import (
    And,
    Call,
    Compare,
    Everything,
    Not,
    Or,
    Range,
    String,
    Test,
    Word,
    Xor,
)

T = FieldType
Index = dict  # abbrev -> list of tree nodes
Check = Callable[[Index], bool]

INTEGERS = frozenset({T.UINT, T.INT, T.BOOL})
BYTE_LIKE = frozenset({T.BYTES, T.MAC, T.PROTOCOL})
ORDERED = INTEGERS | {T.IPV4, T.IPV6, T.STRING, T.BYTES, T.MAC, T.ABSOLUTE_TIME, T.RELATIVE_TIME}
TYPE_NAMES = {
    T.UINT: "a number", T.INT: "a number", T.BOOL: "a true/false flag",
    T.IPV4: "an IPv4 address", T.IPV6: "an IPv6 address", T.MAC: "a MAC address",
    T.BYTES: "bytes", T.STRING: "text", T.ABSOLUTE_TIME: "a date and time",
    T.RELATIVE_TIME: "a time in seconds", T.PROTOCOL: "a protocol", T.NONE: "a label",
}
MIRRORED = {"==": "==", "!=": "!=", "===": "===", "!==": "!==", "<": ">", ">": "<",
            "<=": ">=", ">=": "<="}
RELATIONAL = {
    "<": lambda a, b: a < b, ">": lambda a, b: a > b,
    "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b,
}
FUNCTIONS = ("len", "count", "lower", "upper")
FIELD_LIKE = re.compile(r"^[A-Za-z_][\w-]*(\.[\w-]+)*$")


@dataclass
class Operand:
    """One side of a comparison that comes from the packet: a field or a function of one."""

    type: FieldType
    get: Callable[[Index], list]
    label: str  # e.g. "ip.src" or "len(dns.qry.name)", for messages
    field: Field | None
    pos: int
    length: int


@dataclass
class Literal:
    text: str
    raw: bytes | None  # bytes for quoted strings, None for bare words
    pos: int
    length: int

    @property
    def quoted(self) -> bool:
        return self.raw is not None


class Compiler:
    def __init__(self, text: str, fields: FieldRegistry):
        self.text = text
        self.fields = fields
        self.used: set[str] = set()

    # --- logic -------------------------------------------------------------------------

    def compile(self, node) -> Check:
        if isinstance(node, Everything):
            return lambda idx: True
        if isinstance(node, Not):
            inner = self.compile(node.expr)
            return lambda idx: not inner(idx)
        if isinstance(node, (And, Or, Xor)):
            left, right = self.compile(node.left), self.compile(node.right)
            if isinstance(node, And):
                return lambda idx: left(idx) and right(idx)
            if isinstance(node, Or):
                return lambda idx: left(idx) or right(idx)
            return lambda idx: left(idx) != right(idx)
        if isinstance(node, Test):
            return self._test(node.operand)
        if isinstance(node, Compare):
            return self._compare(node)
        raise TypeError(f"unexpected syntax node {node!r}")

    def _test(self, operand) -> Check:
        if isinstance(operand, Word):
            field = self.fields.get(operand.text)
            if field is None and (not FIELD_LIKE.match(operand.text)
                                  or _parse_int(operand.text) is not None):
                raise self._error(operand, f'"{operand.text}" on its own isn\'t a test; '
                                           "compare a field with it, e.g. ip.addr == 10.0.0.1")
            if field is None:
                raise self._unknown_field(operand)
            abbrev = field.abbrev
            self.used.add(abbrev)
            return lambda idx: abbrev in idx
        if isinstance(operand, Call):
            raise self._error(operand, f"{operand.name}() needs a comparison, "
                                       f"e.g. {operand.name}(...) > 0")
        raise self._error(operand, "a value on its own isn't a test; compare it with a field, "
                                   'e.g. dns.qry.name == "example.com"')

    # --- operands ------------------------------------------------------------------------

    def _resolve(self, node) -> Operand | Literal:
        if isinstance(node, Word):
            field = self.fields.get(node.text)
            if field is not None:
                return self._field(field, node)
            return Literal(node.text, None, node.pos, node.length)
        if isinstance(node, String):
            return Literal(node.value, node.raw, node.pos, node.length)
        if isinstance(node, Call):
            return self._call(node)
        raise self._error(node, "a set {...} can only follow 'in'")

    def _field(self, field: Field, node) -> Operand:
        abbrev = field.abbrev
        self.used.add(abbrev)
        if field.type is T.PROTOCOL:
            def get(idx):
                return [_protocol_bytes(n) for n in idx.get(abbrev, ())]
        else:
            def get(idx):
                return [n.value for n in idx.get(abbrev, ()) if n.value is not None]
        return Operand(field.type, get, abbrev, field, node.pos, node.length)

    def _call(self, call: Call) -> Operand:
        name = call.name.lower()
        if name not in FUNCTIONS:
            raise self._error(call, f'unknown function "{call.name}()" '
                                    f"(there are: {', '.join(f + '()' for f in FUNCTIONS)})")
        if len(call.args) != 1 or not isinstance(call.args[0], Word):
            raise self._error(call, f"{name}() takes one field, e.g. {name}(dns.qry.name)")
        arg = call.args[0]
        field = self.fields.get(arg.text)
        if field is None:
            raise self._unknown_field(arg)
        inner = self._field(field, arg)
        abbrev, label = field.abbrev, f"{name}({field.abbrev})"
        if name == "count":
            return Operand(T.UINT, lambda idx: [len(idx.get(abbrev, ()))], label, None,
                           call.pos, call.length)
        if name == "len":
            return Operand(T.UINT, lambda idx: [_length(n) for n in idx.get(abbrev, ())], label,
                           None, call.pos, call.length)
        if field.type is not T.STRING:
            raise self._error(arg, f"{name}() works on text fields, but {abbrev} is "
                                   f"{TYPE_NAMES[field.type]}")
        change = str.lower if name == "lower" else str.upper
        return Operand(T.STRING, lambda idx: [change(v) for v in inner.get(idx)], label, None,
                       call.pos, call.length)

    # --- comparisons ------------------------------------------------------------------------

    def _compare(self, node: Compare) -> Check:
        op = node.op
        left = self._resolve(node.left)
        if op == "in":
            if not isinstance(left, Operand):
                raise self._not_a_field(left, "the left side of 'in' must be a field")
            return self._in(left, node.right)
        right = self._resolve(node.right)

        if isinstance(left, Literal) and isinstance(right, Literal):
            raise self._neither_side_is_a_field(left, right)
        if isinstance(left, Literal):  # 80 == tcp.port  ->  tcp.port == 80
            if op not in MIRRORED:
                raise self._error(left, f'put the field first, e.g. {right.label} {op} ...')
            left, right, op = right, left, MIRRORED[op]

        if isinstance(right, Operand) and not _compatible(left, right):
            # `ip.proto == tcp`: "tcp" is also a protocol name; take the word as a value.
            if isinstance(node.right, Word) and right.label == node.right.text:
                right = Literal(node.right.text, None, node.right.pos, node.right.length)
                try:
                    self._value(right, left, op)
                except FilterError:
                    raise self._mismatch(left, self._resolve(node.right)) from None
            else:
                raise self._mismatch(left, right)
        if isinstance(right, Operand):
            return self._field_vs_field(op, left, right, node)
        return self._field_vs_value(op, left, right)

    def _field_vs_value(self, op: str, operand: Operand, literal: Literal) -> Check:
        get = operand.get
        if op == "contains":
            needle = self._contains_value(operand, literal)
            if operand.type is T.STRING:
                return lambda idx: any(needle in v for v in get(idx))
            return lambda idx: any(needle in bytes(v) for v in get(idx))
        if op == "matches":
            pattern = self._regex(operand, literal)
            as_text = _text_of if operand.type in BYTE_LIKE else str
            return lambda idx: any(pattern.search(as_text(v)) for v in get(idx))
        if op == "&":
            if operand.type not in INTEGERS:
                raise self._error(literal, f"'&' tests bits of a number, but {operand.label} is "
                                           f"{TYPE_NAMES[operand.type]}")
            mask = self._value(literal, operand, op)
            return lambda idx: any(int(v) & mask for v in get(idx))

        value = self._value(literal, operand, op)
        if op in RELATIONAL:
            if isinstance(value, (IPv4Network, IPv6Network)):
                raise self._error(literal, f"use == with a network like {literal.text}, not {op}")
            if operand.type not in ORDERED:
                raise self._error(literal, f"{operand.label} is {TYPE_NAMES[operand.type]}; "
                                           f"it can't be compared with {op}")
            compare, target = RELATIONAL[op], _order_key(value)
            return lambda idx: any(compare(_order_key(v), target) for v in get(idx))
        equal = _equality(operand.type, value)
        return _quantify(op, get, equal)

    def _field_vs_field(self, op: str, left: Operand, right: Operand, node: Compare) -> Check:
        get_a, get_b = left.get, right.get
        if op == "contains":
            if left.type is T.STRING and right.type is T.STRING:
                return lambda idx: any(b in a for a in get_a(idx) for b in get_b(idx))
            return lambda idx: any(bytes(b) in bytes(a) for a in get_a(idx) for b in get_b(idx))
        if op in ("matches", "&"):
            raise self._error(node, f"'{op}' needs a value on the right, not a field")
        if op in RELATIONAL:
            compare = RELATIONAL[op]
            return lambda idx: any(compare(_order_key(a), _order_key(b))
                                   for a in get_a(idx) for b in get_b(idx))
        same = (lambda a, b: bytes(a) == bytes(b)) if left.type in BYTE_LIKE else (
            lambda a, b: a == b)

        def pairs_equal(idx):
            return [same(a, b) for a in get_a(idx) for b in get_b(idx)]

        if op == "==":
            return lambda idx: any(pairs_equal(idx))
        if op == "!=":
            return lambda idx: not any(pairs_equal(idx))
        if op == "===":
            return lambda idx: (results := pairs_equal(idx)) != [] and all(results)
        return lambda idx: not all(pairs_equal(idx))  # !==

    def _in(self, operand: Operand, node) -> Check:
        tests = []
        for item in node.items:
            if isinstance(item, Range):
                if operand.type not in INTEGERS | {T.IPV4, T.IPV6, T.ABSOLUTE_TIME,
                                                   T.RELATIVE_TIME}:
                    raise self._error(item, f"ranges work with numbers, times and addresses; "
                                            f"{operand.label} is {TYPE_NAMES[operand.type]}")
                low = self._value(self._literal(item.low), operand, "in")
                high = self._value(self._literal(item.high), operand, "in")
                if isinstance(low, (IPv4Network, IPv6Network)) or isinstance(
                        high, (IPv4Network, IPv6Network)):
                    raise self._error(item, "a range goes between two addresses, not networks")
                low_key, high_key = _order_key(low), _order_key(high)
                tests.append(lambda v, lo=low_key, hi=high_key: lo <= _order_key(v) <= hi)
            else:
                tests.append(_equality(operand.type,
                                       self._value(self._literal(item), operand, "in")))
        get = operand.get
        return lambda idx: any(test(v) for v in get(idx) for test in tests)

    # --- literal values -----------------------------------------------------------------------

    def _literal(self, node) -> Literal:
        if isinstance(node, String):
            return Literal(node.value, node.raw, node.pos, node.length)
        if isinstance(node, Word):
            return Literal(node.text, None, node.pos, node.length)
        raise self._error(node, "sets can only hold values")

    def _value(self, literal: Literal, operand: Operand, op: str):
        """Convert ``literal`` to the kind of value ``operand`` holds."""
        t, text = operand.type, literal.text
        if t in (T.UINT, T.INT):
            number = _parse_int(text)
            if number is None and operand.field is not None and operand.field.strings:
                number = _from_names(operand.field.strings, text)
            if number is None:
                raise self._bad_value(literal, operand, _name_hint(operand.field))
            return number
        if t is T.BOOL:
            lowered = text.lower()
            if lowered in ("1", "true", "yes", "set"):
                return True
            if lowered in ("0", "false", "no", "not set"):
                return False
            named = _from_names(operand.field.strings, text) if (
                operand.field is not None and operand.field.strings) else None
            if named is None:
                raise self._bad_value(literal, operand, " (use 1/0 or True/False)")
            return bool(named)
        if t in (T.IPV4, T.IPV6):
            return self._address(literal, operand)
        if t is T.MAC:
            digits = re.sub(r"[:.\-]", "", text)
            if len(digits) != 12 or not _all_hex(digits):
                raise self._bad_value(literal, operand, " (like 00:1a:2b:3c:4d:5e)")
            return MacAddress(bytes.fromhex(digits))
        if t in (T.BYTES, T.PROTOCOL):
            if literal.quoted:
                return literal.raw
            parsed = _parse_bytes(text)
            if parsed is None:
                raise self._bad_value(literal, operand,
                                      ' (bytes look like 0a:1b:2c; put text in quotes: "GET")')
            return parsed
        if t is T.STRING:
            return text
        if t is T.RELATIVE_TIME:
            try:
                return int(Decimal(text) * 1_000_000_000)
            except InvalidOperation:
                raise self._bad_value(literal, operand, " (seconds, like 1.5)") from None
        if t is T.ABSOLUTE_TIME:
            try:
                moment = datetime.fromisoformat(text)
            except ValueError:
                raise self._bad_value(literal, operand,
                                      ' (like "2026-11-25 14:30:00", in local time)') from None
            if moment.tzinfo is None:
                moment = moment.astimezone()
            return int(Decimal(str(moment.timestamp())) * 1_000_000_000)
        raise self._error(literal, f"{operand.label} is {TYPE_NAMES[t]} and can't be compared "
                                   f"with values; test it on its own, e.g. just {operand.label}")

    def _address(self, literal: Literal, operand: Operand):
        text, version = literal.text, 4 if operand.type is T.IPV4 else 6
        try:
            value = ip_network(text, strict=False) if "/" in text else ip_address(text)
        except ValueError:
            raise self._bad_value(literal, operand, "") from None
        if value.version != version:
            raise self._error(literal, f"{text} is an IPv{value.version} address, but "
                                       f"{operand.label} holds IPv{version} addresses")
        return value

    def _contains_value(self, operand: Operand, literal: Literal):
        if operand.type is T.STRING:
            return literal.text
        if operand.type in BYTE_LIKE:
            return self._value(literal, Operand(T.BYTES, operand.get, operand.label,
                                                operand.field, operand.pos, operand.length),
                               "contains")
        raise self._error(literal, f"'contains' works on text and bytes, but {operand.label} is "
                                   f"{TYPE_NAMES[operand.type]}")

    def _regex(self, operand: Operand, literal: Literal) -> re.Pattern:
        if operand.type not in (T.STRING, *BYTE_LIKE):
            raise self._error(literal, f"'matches' works on text and bytes, but {operand.label} "
                                       f"is {TYPE_NAMES[operand.type]}")
        try:
            return re.compile(literal.text)
        except re.error as exc:
            raise self._error(literal, f"invalid regular expression: {exc.msg}") from None

    # --- errors -------------------------------------------------------------------------

    def _error(self, node, message: str) -> FilterError:
        return FilterError(message, self.text, node.pos, node.length)

    def _unknown_field(self, word) -> FilterError:
        close = difflib.get_close_matches(word.text, [f.abbrev for f in self.fields], n=1,
                                          cutoff=0.75)
        hint = f' (did you mean "{close[0]}"?)' if close else ""
        return self._error(word, f'unknown field "{word.text}"{hint}')

    def _neither_side_is_a_field(self, left: Literal, right: Literal) -> FilterError:
        for side in (left, right):
            if not side.quoted and FIELD_LIKE.match(side.text) and _parse_int(side.text) is None:
                return self._unknown_field(side)
        return self._error(left, "compare a field with a value; neither side here is a field")

    def _not_a_field(self, literal: Literal, message: str) -> FilterError:
        if not literal.quoted and FIELD_LIKE.match(literal.text):
            return self._unknown_field(literal)
        return self._error(literal, message)

    def _mismatch(self, left: Operand, right: Operand) -> FilterError:
        return self._error(right, f"can't compare {left.label} ({TYPE_NAMES[left.type]}) with "
                                  f"{right.label} ({TYPE_NAMES[right.type]})")

    def _bad_value(self, literal: Literal, operand: Operand, hint: str) -> FilterError:
        return self._error(literal, f'"{literal.text}" isn\'t a valid value for {operand.label}, '
                                    f"which holds {TYPE_NAMES[operand.type]}{hint}")


# --- helpers ---------------------------------------------------------------------------------


def _quantify(op: str, get, equal) -> Check:
    if op == "==":
        return lambda idx: any(equal(v) for v in get(idx))
    if op == "!=":
        return lambda idx: not any(equal(v) for v in get(idx))
    if op == "===":
        return lambda idx: (values := get(idx)) != [] and all(equal(v) for v in values)
    return lambda idx: any(not equal(v) for v in get(idx))  # !==


def _equality(field_type: FieldType, value) -> Callable[[object], bool]:
    if isinstance(value, (IPv4Network, IPv6Network)):
        return lambda v: getattr(v, "version", None) == value.version and v in value
    if field_type in BYTE_LIKE:
        return lambda v: bytes(v) == value
    if field_type is T.BOOL:
        return lambda v: bool(v) == value
    return lambda v: v == value


def _order_key(value):
    if isinstance(value, (IPv4Address, IPv6Address)):
        return (value.version, int(value))
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return value


def _compatible(a: Operand, b: Operand) -> bool:
    if a.type == b.type:
        return True
    return (a.type in INTEGERS and b.type in INTEGERS) or (
        a.type in BYTE_LIKE and b.type in BYTE_LIKE)


def _parse_int(text: str) -> int | None:
    sign, digits = (-1, text[1:]) if text.startswith("-") else (1, text)
    try:
        if len(digits) > 1 and digits[0] == "0" and digits.isdigit():
            return sign * int(digits, 8)  # leading zero means octal, as in Wireshark
        return sign * int(digits, 0)
    except ValueError:
        return None


def _from_names(strings, text: str) -> int | None:
    wanted = text.lower()
    for value, name in strings.items():
        if name.lower() == wanted:
            return value
    return None


def _name_hint(field: Field | None) -> str:
    if field is None or not field.strings:
        return ""
    names = list(dict.fromkeys(field.strings.values()))[:6]
    more = ", ..." if len(field.strings) > 6 else ""
    return f" (use a number or a name: {', '.join(names)}{more})"


def _parse_bytes(text: str) -> bytes | None:
    if re.fullmatch(r"[0-9A-Fa-f]{1,2}([:.\-][0-9A-Fa-f]{1,2})*", text):
        return bytes(int(part, 16) for part in re.split(r"[:.\-]", text))
    if len(text) % 2 == 0 and _all_hex(text):
        return bytes.fromhex(text)
    return None


def _all_hex(text: str) -> bool:
    return bool(text) and all(c in "0123456789abcdefABCDEF" for c in text)


def _protocol_bytes(node) -> bytes:
    """A protocol's bytes: from its start to the end of its data, like Wireshark."""
    buf = node.buffer
    if buf is None or node.offset >= buf.captured_length:
        return b""
    return buf.get_bytes(node.offset, buf.captured_length - node.offset)


def _length(node) -> int:
    value = node.value
    if isinstance(value, (str, bytes)):
        return len(value)
    return node.length


def _text_of(value) -> str:
    return bytes(value).decode("latin-1")
