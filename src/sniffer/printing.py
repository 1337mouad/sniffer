"""Text output for the command line: packet-list rows, protocol trees, hex dumps."""

from __future__ import annotations

from sniffer.analysis.stats import KIND_NAMES, Layer, Statistics
from sniffer.core import linktypes
from sniffer.core.engine import Dissection
from sniffer.core.fields import format_absolute_time, format_relative_time
from sniffer.core.store import PacketStore
from sniffer.core.tree import Node
from sniffer.resolve import vendors

HEADER = (
    f"{'No.':>6}  {'Time':>10}  {'Source':<17}  {'Destination':<17}  "
    f"{'Protocol':<8}  {'Length':>6}  Info"
)


EXTRA_WIDTH = 16  # extra columns (-C) are this wide


def header(extra: list[str] = ()) -> str:
    """The column titles, with extra columns before Info."""
    if not extra:
        return HEADER
    titles = "".join(f"{t[:EXTRA_WIDTH]:<{EXTRA_WIDTH}}  " for t in extra)
    return HEADER[: HEADER.rindex("Info")] + titles + "Info"


def packet_line(d: Dissection, names: dict[str, str] | None = None,
                extra: list[str] = ()) -> str:
    """One packet-list row; time is relative to the first packet. With ``names`` (learned
    host names), addresses are shown resolved, and MACs with their vendor. ``extra`` are the
    texts of extra columns, shown before Info."""
    c = d.columns
    source, destination = c.source, c.destination
    if names is not None:
        source, destination = resolve_address(source, names), resolve_address(destination, names)
    elapsed = (d.relative_ns or 0) / 1e9
    columns = "".join(f"{t[:EXTRA_WIDTH]:<{EXTRA_WIDTH}}  " for t in extra)
    return (
        f"{d.frame.number:>6}  {elapsed:>10.6f}  {source:<17}  {destination:<17}  "
        f"{c.protocol:<8}  {d.frame.original_length:>6}  {columns}{c.info}"
    )


def field_texts(d: Dissection, abbrev: str) -> list[str]:
    """Every value of a field in a packet, as text (for -e)."""
    from sniffer.analysis.columns import field_values

    return field_values(d, abbrev)


def resolve_address(text: str, names: dict[str, str]) -> str:
    """A column address as a learned host name, or a MAC with its vendor (Intel_aa:bb:cc)."""
    if text in names:
        return names[text]
    if len(text) == 17 and text.count(":") == 5:
        return vendors().label(text)
    return text


def tree_text(root: Node, indent: str = "    ") -> str:
    """The protocol tree as indented lines (hidden fields left out)."""
    lines: list[str] = []

    def visit(node: Node, depth: int) -> None:
        for child in node.children:
            if child.hidden:
                continue
            lines.append(indent * depth + child.text)
            visit(child, depth + 1)

    visit(root, 0)
    return "\n".join(lines)


def capture_info(store: PacketStore, *, indexed_in: float | None = None) -> str:
    """A capinfos-style summary of a capture."""
    count = len(store)
    rows: list[tuple[str, str]] = [
        ("File", store.path),
        ("Format", store.format),
        ("File size", f"{store.file_size:,} bytes"),
        ("Packets", f"{count:,}"),
    ]
    for i, info in enumerate(store.interfaces):
        label = info.description or info.name
        parts = [f"{label} [{linktypes.name(info.link_type)}]" if label
                 else f"[{linktypes.name(info.link_type)}]"]
        if info.snaplen:
            parts.append(f"snaplen {info.snaplen}")
        if info.filter:
            parts.append(f'filter "{info.filter}"')
        rows.append(("Interfaces" if i == 0 else "", f"#{i} " + ", ".join(parts)))
    for section in store.sections:
        made = " on ".join(s for s in (section.application, section.os) if s)
        if made:
            rows.append(("Written by", made))
    first, last = store.first_timestamp_ns, store.last_timestamp_ns
    if first is not None and last is not None:
        duration = (last - first) / 1e9
        wire = store.bytes_on_wire
        rows += [
            ("First packet", format_absolute_time(first)),
            ("Last packet", format_absolute_time(last)),
            ("Duration", f"{duration:.6f} seconds"),
            ("Bytes on wire", f"{wire:,} (average {wire // count:,} bytes per packet)"),
        ]
        if duration > 0:
            rate = f"{count / duration:,.1f} packets/s, {bit_rate(wire * 8 / duration)}"
            rows.append(("Average rate", rate))
    rows.append(("Index memory", f"{store.index_memory():,} bytes"))
    if indexed_in is not None:
        rows.append(("Indexed in", f"{indexed_in:.3f} s"))
    return "\n".join(f"{label + ':' if label else '':<15}{value}" for label, value in rows)


def hierarchy_text(stats: Statistics) -> str:
    """Protocol hierarchy, like tshark -z io,phs."""
    lines = ["Protocol Hierarchy", f"{'Protocol':<34}{'Packets':>10}{'%':>8}{'Bytes':>14}"]

    def visit(layer: Layer, depth: int) -> None:
        share = layer.packets / stats.packets * 100 if stats.packets else 0
        lines.append(f"{'  ' * depth + layer.name:<34}{layer.packets:>10,}{share:>7.1f}%"
                     f"{layer.bytes:>14,}")
        for child in sorted(layer.children.values(), key=lambda c: -c.packets):
            visit(child, depth + 1)

    visit(stats.hierarchy, 0)
    return "\n".join(lines)


def conversations_text(stats: Statistics, kind: str, limit: int = 50) -> str:
    conversations = stats.conversation_list(kind)
    width = max([len(c.a) for c in conversations] + [len(c.b) for c in conversations] + [8])
    lines = [f"{KIND_NAMES[kind]} Conversations ({len(conversations):,})",
             f"{'A':<{width}}  {'B':<{width}}  {'Packets':>8} {'Bytes':>12}  {'A→B':>12}  "
             f"{'B→A':>12}  {'Start':>11} {'Duration':>11}"]
    for c in conversations[:limit]:
        start = format_relative_time(c.start_ns - (stats.first_ns or 0))[:-3]
        lines.append(
            f"{c.a:<{width}}  {c.b:<{width}}  {c.packets:>8,} {c.bytes:>12,}  {c.bytes_ab:>12,}  "
            f"{c.bytes_ba:>12,}  {start:>11} {format_relative_time(c.duration_ns)[:-3]:>11}")
    if len(conversations) > limit:
        lines.append(f"... and {len(conversations) - limit:,} more")
    return "\n".join(lines)


def endpoints_text(stats: Statistics, kind: str, limit: int = 50) -> str:
    endpoints = stats.endpoint_list(kind)
    width = max([len(e.address) for e in endpoints] + [8])
    lines = [f"{KIND_NAMES[kind]} Endpoints ({len(endpoints):,})",
             f"{'Address':<{width}}  {'Packets':>8} {'Bytes':>12}  {'Tx Packets':>10} "
             f"{'Tx Bytes':>12}  {'Rx Packets':>10} {'Rx Bytes':>12}"]
    for e in endpoints[:limit]:
        lines.append(f"{e.address:<{width}}  {e.packets:>8,} {e.bytes:>12,}  {e.tx_packets:>10,} "
                     f"{e.tx_bytes:>12,}  {e.rx_packets:>10,} {e.rx_bytes:>12,}")
    if len(endpoints) > limit:
        lines.append(f"... and {len(endpoints) - limit:,} more")
    return "\n".join(lines)


def io_text(stats: Statistics) -> str:
    seconds = stats.interval_ns / 1e9
    lines = [f"I/O per {seconds:g} s", f"{'Interval':>21}  {'Packets':>8} {'Bytes':>12}  Rate"]
    for i, (packets, size) in enumerate(stats.io):
        start, end = i * seconds, (i + 1) * seconds
        lines.append(f"{start:>9.3f} - {end:>9.3f}  {packets:>8,} {size:>12,}  "
                     f"{bit_rate(size * 8 / seconds)}")
    return "\n".join(lines)


def experts_text(stats: Statistics, *, full: bool = False) -> str:
    from collections import Counter

    lines = [f"Expert Info ({len(stats.experts):,})"]
    if not full:
        groups = Counter((e.severity, e.protocol, e.message) for e in stats.experts)
        for (severity, protocol, message), count in sorted(
                groups.items(), key=lambda item: (-item[0][0], -item[1])):
            lines.append(f"{severity.name.capitalize():<8} {count:>6,}  {protocol:<8} {message}")
        return "\n".join(lines)
    for e in stats.experts:
        lines.append(f"{e.frame:>7}  {e.severity.name.capitalize():<8} {e.protocol:<8} {e.message}")
    return "\n".join(lines)


def bit_rate(bits_per_second: float) -> str:
    for unit, size in (("Gbit/s", 1e9), ("Mbit/s", 1e6), ("kbit/s", 1e3)):
        if bits_per_second >= size:
            return f"{bits_per_second / size:,.1f} {unit}"
    return f"{bits_per_second:,.0f} bit/s"


def sources_hexdump(dissection) -> str:
    """The frame's bytes, then any bytes put together while dissecting it (reassembled TCP,
    an uncompressed HTTP body...), each under its name like tshark -x does."""
    if not dissection.sources:
        return hexdump(dissection.frame.data)
    parts = [f"Frame ({len(dissection.frame.data)} bytes):", hexdump(dissection.frame.data)]
    for source in dissection.sources:
        parts += [f"{source.name}:", hexdump(source.data)]
    return "\n".join(parts)


def hexdump(data: bytes, width: int = 16) -> str:
    """Offset, hex bytes and printable ASCII, 16 bytes per line (like Wireshark's bytes pane)."""
    half = width // 2
    lines = []
    for offset in range(0, len(data), width):
        chunk = data[offset : offset + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk[:half])
        if len(chunk) > half:
            hex_part += "  " + " ".join(f"{b:02x}" for b in chunk[half:])
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part:<{width * 3}}  {text}")
    return "\n".join(lines)
