"""Packet-list columns beyond the standard seven: a field's values ("Apply as Column"),
or anything a plugin computes.

Columns you add from the window are saved in ``%APPDATA%\\sniffer\\columns.json``.
"""

from __future__ import annotations

import json
from pathlib import Path

from sniffer.core.fields import FIELDS, FieldType
from sniffer.extensions import EXTENSIONS, ColumnSpec
from sniffer.paths import profile_dir

COLUMNS_FILE = "columns.json"


def value_text(f, value, length: int = 0) -> str:
    """A field's value as a column shows it: names instead of numbers, no units."""
    if value is None:
        return ""
    if f.strings is not None and f.type in (FieldType.UINT, FieldType.INT):
        return f.strings.get(int(value), str(value))
    if f.type is FieldType.BYTES:
        return bytes(value).hex(":")
    if f.type in (FieldType.UINT, FieldType.INT, FieldType.STRING):
        return str(value)
    return f.format_value(value, length)


def field_values(dissection, abbrev: str) -> list[str]:
    nodes = dissection.field_index().get(abbrev, ())
    return [value_text(n.field, n.value, n.length) for n in nodes if n.value is not None]


def field_column(abbrev: str, title: str | None = None) -> ColumnSpec:
    """A column showing every value of a field in the packet, comma-separated."""
    f = FIELDS.get(abbrev)
    right = f is not None and f.type in (FieldType.UINT, FieldType.INT) and f.strings is None

    def text(dissection) -> str:
        return ",".join(dict.fromkeys(field_values(dissection, abbrev)))

    return ColumnSpec(title or (f.name if f else abbrev), text, field=abbrev,
                      align="right" if right else "left",
                      description=f"Values of {abbrev}")


# --- columns you added in the window ---------------------------------------------------------


def columns_path() -> Path:
    return profile_dir() / COLUMNS_FILE


def _read(path: Path | None) -> dict:
    """{"columns": [{title, field}], "shown": [titles], "hidden": [titles]}; the first
    version of the file was just the list of columns."""
    try:
        data = json.loads((path or columns_path()).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if isinstance(data, list):
        return {"columns": data}
    return data if isinstance(data, dict) else {}


def _write(data: dict, path: Path | None) -> None:
    path = path or columns_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def load_user_columns(path: Path | None = None) -> list[ColumnSpec]:
    """Field columns saved from the window ("Apply as Column"). A broken file gives none."""
    entries = _read(path).get("columns", [])
    columns = []
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and isinstance(entry.get("field"), str):
            columns.append(field_column(entry["field"], entry.get("title") or None))
    return columns


def save_user_columns(columns: list[ColumnSpec], path: Path | None = None) -> None:
    data = _read(path)
    data["columns"] = [{"title": c.title, "field": c.field} for c in columns if c.field]
    _write(data, path)


def column_choices(path: Path | None = None) -> tuple[list[str], list[str]]:
    """The titles you chose to show and to hide (others follow their default)."""
    data = _read(path)
    shown, hidden = data.get("shown", []), data.get("hidden", [])
    return ([t for t in shown if isinstance(t, str)] if isinstance(shown, list) else [],
            [t for t in hidden if isinstance(t, str)] if isinstance(hidden, list) else [])


def save_column_choices(shown: list[str], hidden: list[str], path: Path | None = None) -> None:
    data = _read(path)
    data["shown"], data["hidden"] = list(shown), list(hidden)
    _write(data, path)


def available_columns(user: list[ColumnSpec] | None = None) -> list[ColumnSpec]:
    """Every column that can be shown: built-in features' and plugins', then yours."""
    return [*EXTENSIONS.columns, *(user or [])]
