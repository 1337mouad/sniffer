"""Exporting packets: JSON (every field), CSV (the packet list) and HAR (HTTP).

``export_packets(store, exporter, path)`` runs any exporter, built-in or from a plugin
(``sniffer.api.add_exporter``). An exporter gets the dissections in order, the open file,
and a context with the store, the packet indexes and the extra columns shown.
"""

from __future__ import annotations

import base64
import csv
import json
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlsplit

from sniffer import __version__
from sniffer.api import add_exporter
from sniffer.core.fields import FieldType
from sniffer.extensions import EXTENSIONS, ExporterSpec

BASE_COLUMNS = ("No.", "Time", "Source", "Destination", "Protocol", "Length", "Info")
TEXT_TYPES = ("text/", "application/json", "application/xml", "application/javascript",
              "application/x-www-form-urlencoded", "image/svg+xml")


@dataclass
class ExportContext:
    store: object
    indices: list[int]
    columns: list = field(default_factory=list)  # extra columns (ColumnSpec) to include


def find_exporter(name: str) -> ExporterSpec | None:
    wanted = name.lower().lstrip(".")
    for exporter in EXTENSIONS.exporters:
        if exporter.name.lower() == wanted or exporter.extension.lstrip(".") == wanted:
            return exporter
    return None


def export_packets(store, exporter: ExporterSpec, path, indices: Iterable[int] | None = None,
                   *, columns: list | None = None,
                   progress: Callable[[int, int], bool] | None = None) -> int:
    """Export packets (all, or ``indices``) with ``exporter``; returns how many.
    ``progress(done, total)`` can return False to stop early."""
    chosen = list(range(len(store)) if indices is None else indices)
    context = ExportContext(store, chosen, list(columns or []))
    count = 0

    def dissections() -> Iterator:
        nonlocal count
        for i in chosen:
            if progress is not None and count % 200 == 0 and progress(count, len(chosen)) is False:
                return
            count += 1
            yield store.dissect(i)

    if exporter.binary:
        with open(path, "wb") as out:
            exporter.func(dissections(), out, context)
    else:
        with open(path, "w", encoding="utf-8", newline="") as out:
            exporter.func(dissections(), out, context)
    return count


# --- JSON --------------------------------------------------------------------------------------


def json_value(f, value):
    if value is None:
        return None
    if f.type is FieldType.BYTES:
        return bytes(value).hex(":")
    if f.type is FieldType.ABSOLUTE_TIME:
        return iso_time(value)
    if f.type is FieldType.RELATIVE_TIME:
        return value / 1e9
    if isinstance(value, bool | int | float | str):
        return value
    return str(value)


def iso_time(ns: int) -> str:
    seconds, nanos = divmod(ns, 1_000_000_000)
    stamp = datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{stamp}.{nanos:09d}Z"


def packet_json(d, extra_columns=()) -> dict:
    """One packet as plain data: layers of fields (repeated fields become lists)."""
    layers: dict[str, dict] = {}
    experts = []

    def put(layer: dict, key: str, value) -> None:
        if key in layer:
            if not isinstance(layer[key], list) or key not in layer.get("_lists", ()):
                layer[key] = [layer[key]]
                layer.setdefault("_lists", set()).add(key)
            layer[key].append(value)
        else:
            layer[key] = value

    def walk(node, layer: dict) -> None:
        for child in node.children:
            if child.severity is not None:
                experts.append({"severity": child.severity.name.lower(), "message": child.label})
                continue
            f = child.field
            if f is not None and f.is_protocol:
                walk(child, layers.setdefault(f.abbrev, {}))
                continue
            if f is not None and f.type not in (FieldType.NONE, FieldType.PROTOCOL):
                put(layer, f.abbrev, json_value(f, child.value))
            walk(child, layer)

    for top in d.tree.children:
        f = top.field
        name = f.abbrev if f is not None and f.is_protocol else (
            f.abbrev.split(".")[0] if f is not None else "_text")
        layer = layers.setdefault(name, {})
        if f is not None and not f.is_protocol and f.type not in (FieldType.NONE,):
            put(layer, f.abbrev, json_value(f, top.value))
        if top.severity is not None:
            experts.append({"severity": top.severity.name.lower(), "message": top.label})
        walk(top, layer)
    for layer in layers.values():
        layer.pop("_lists", None)
    c = d.columns
    result = {
        "number": d.frame.number,
        "time": iso_time(d.frame.timestamp_ns),
        "time_relative": (d.relative_ns or 0) / 1e9,
        "length": d.frame.original_length,
        "protocols": d.protocols,
        "columns": {"source": c.source, "destination": c.destination,
                    "protocol": c.protocol, "info": c.info,
                    **{col.title: col.text(d) for col in extra_columns}},
        "layers": {k: v for k, v in layers.items() if v},
    }
    if d.frame.comments:
        result["comments"] = list(d.frame.comments)
    if experts:
        result["experts"] = experts
    return result


def export_json(dissections, out, context) -> None:
    out.write("[\n")
    first = True
    for d in dissections:
        if not first:
            out.write(",\n")
        first = False
        out.write(json.dumps(packet_json(d, _plain(context.columns)), indent=2,
                             ensure_ascii=False))
    out.write("\n]\n")


def _plain(columns) -> list:
    """Columns that only need the dissection (the store-aware ones get it through rows)."""
    return [c for c in columns if not c.takes_store]


# --- CSV ---------------------------------------------------------------------------------------


def export_csv(dissections, out, context) -> None:
    writer = csv.writer(out)
    writer.writerow([*BASE_COLUMNS[:-1], *(c.title for c in context.columns), BASE_COLUMNS[-1]])
    for d in dissections:
        c = d.columns
        extra = [col.text(d, context.store) for col in context.columns]
        writer.writerow([d.frame.number, f"{(d.relative_ns or 0) / 1e9:.6f}", c.source,
                         c.destination, c.protocol, d.frame.original_length, *extra, c.info])


# --- HAR (HTTP Archive 1.2) -----------------------------------------------------------------------


def _subtree_values(node, abbrev: str) -> list:
    return [n.value for n in node.walk() if n.field is not None and n.field.abbrev == abbrev]


def _first(node, abbrev: str, default=None):
    values = _subtree_values(node, abbrev)
    return values[0] if values else default


def _headers(node, line_field: str) -> list[dict]:
    headers = []
    for line in _subtree_values(node, line_field):
        name, sep, value = str(line).partition(":")
        if sep:
            headers.append({"name": name.strip(), "value": value.strip()})
    return headers


def _content(body: bytes | None, mime: str) -> dict:
    content = {"size": len(body or b""), "mimeType": mime or "x-unknown"}
    if body:
        if mime.startswith(TEXT_TYPES) or mime.endswith(("+json", "+xml")):
            content["text"] = bytes(body).decode("utf-8", "replace")
        else:
            content["text"] = base64.b64encode(bytes(body)).decode("ascii")
            content["encoding"] = "base64"
    return content


def har_entries(dissections) -> list[dict]:
    pending: dict[int, list[dict]] = {}  # request frame -> its requests, in order
    entries = []
    for d in dissections:
        for node in d.tree.children:
            if node.field is None or node.field.abbrev != "http":
                continue
            if _first(node, "http.request"):
                entry = _har_request(d, node)
                entries.append(entry)
                pending.setdefault(d.frame.number, []).append(entry)
            elif _first(node, "http.response"):
                requests = pending.get(_first(node, "http.request_in"), [])
                waiting = next((e for e in requests if e["response"]["status"] == 0), None)
                if waiting is not None:
                    _har_response(waiting, d, node)
    return entries


def _har_request(d, node) -> dict:
    url = _first(node, "http.request.full_uri") or _first(node, "http.request.uri", "")
    body = _first(node, "http.file_data")
    mime = (_first(node, "http.content_type") or "").split(";")[0].strip()
    request = {
        "method": _first(node, "http.request.method", ""),
        "url": url,
        "httpVersion": _first(node, "http.request.version", ""),
        "cookies": [dict(zip(("name", "value"), (p.split("=", 1) + [""])[:2], strict=False))
                    for p in _subtree_values(node, "http.cookie_pair")],
        "headers": _headers(node, "http.request.line"),
        "queryString": [{"name": k, "value": v}
                        for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)],
        "headersSize": -1,
        "bodySize": len(body or b""),
    }
    if body:
        posted = _content(body, mime)
        request["postData"] = {"mimeType": posted["mimeType"], "text": posted.get("text", "")}
    server = d.value("ip.dst") or d.value("ipv6.dst")
    return {
        "startedDateTime": datetime.fromtimestamp(d.frame.timestamp_ns / 1e9, UTC).isoformat(),
        "time": 0,
        "request": request,
        "response": {"status": 0, "statusText": "", "httpVersion": "", "cookies": [],
                     "headers": [], "content": {"size": 0, "mimeType": "x-unknown"},
                     "redirectURL": "", "headersSize": -1, "bodySize": -1},
        "cache": {},
        "timings": {"send": 0, "wait": 0, "receive": 0},
        "serverIPAddress": str(server) if server is not None else "",
        "connection": str(d.value("tcp.stream", "")),
        "_frame": d.frame.number,
    }


def _har_response(entry: dict, d, node) -> None:
    body = _first(node, "http.file_data")
    mime = (_first(node, "http.content_type") or "").split(";")[0].strip()
    waited = (_first(node, "http.time") or 0) / 1e6
    entry["time"] = waited
    entry["timings"]["wait"] = waited
    entry["response"] = {
        "status": _first(node, "http.response.code", 0),
        "statusText": _first(node, "http.response.phrase", ""),
        "httpVersion": _first(node, "http.response.version", ""),
        "cookies": [],
        "headers": _headers(node, "http.response.line"),
        "content": _content(body, mime),
        "redirectURL": _first(node, "http.location", ""),
        "headersSize": -1,
        "bodySize": len(body or b""),
    }


def export_har(dissections, out, context) -> None:
    log = {"log": {"version": "1.2",
                   "creator": {"name": "sniffer", "version": __version__},
                   "pages": [],
                   "entries": har_entries(dissections)}}
    json.dump(log, out, indent=2, ensure_ascii=False)
    out.write("\n")


add_exporter("JSON", ".json", export_json,
             description="Every field of every packet, by protocol layer")
add_exporter("CSV", ".csv", export_csv, description="The packet list's columns")
add_exporter("HAR", ".har", export_har,
             description="HTTP requests and responses, for browser dev tools and HAR viewers")
