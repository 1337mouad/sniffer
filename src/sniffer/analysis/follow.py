"""Follow a TCP or UDP stream: what the two sides said to each other, in order.

For TCP, retransmitted bytes are dropped and out-of-order segments are put back
where they belong, so the text is what the applications actually exchanged.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sniffer.core.engine import Dissection
from sniffer.core.store import PacketStore


@dataclass
class Chunk:
    direction: int  # 0: from side A (the one that sent first), 1: from side B
    data: bytes
    frame: int  # first frame that carried these bytes


@dataclass
class Stream:
    kind: str  # "tcp" or "udp"
    index: int
    endpoints: tuple[str, str]  # (A, B) as "address:port"
    chunks: list[Chunk] = field(default_factory=list)
    frames: list[int] = field(default_factory=list)

    @property
    def filter(self) -> str:
        return f"{self.kind}.stream == {self.index}"

    def data(self, direction: int | None = None) -> bytes:
        return b"".join(c.data for c in self.chunks if direction in (None, c.direction))

    def byte_counts(self) -> tuple[int, int]:
        return len(self.data(0)), len(self.data(1))

    def text(self, direction: int | None = None, *, hex_dump: bool = False) -> str:
        """The conversation as text (each chunk on its own) or as a hex dump."""
        parts = []
        for chunk in self.chunks:
            if direction not in (None, chunk.direction):
                continue
            parts.append(hex_lines(chunk.data, indent="    " * chunk.direction) if hex_dump
                         else printable(chunk.data))
        return "\n".join(parts) if hex_dump else "".join(parts)


def stream_of(dissection: Dissection) -> tuple[str, int] | None:
    """("tcp", 3) or ("udp", 0) for a packet that belongs to a stream, else None."""
    for kind in ("tcp", "udp"):
        index = dissection.value(f"{kind}.stream")
        if index is not None:
            return kind, index
    return None


def follow(store: PacketStore, kind: str, index: int) -> Stream:
    if kind not in ("tcp", "udp"):
        raise ValueError(f"can only follow tcp or udp streams, not {kind!r}")
    store.analyze()  # stream numbers come from the in-order pass
    table = store.state.get(kind)
    if kind == "tcp":
        frames = sorted(n for n, a in (table.frames.items() if table else ()) if a.stream == index)
    else:
        frames = sorted(n for n, s in (table.frames.items() if table else ()) if s == index)
    if not frames:
        raise LookupError(f"there is no {kind.upper()} stream {index} in this capture")

    stream = Stream(kind, index, ("", ""), frames=frames)
    sides = (_Reassembly(), _Reassembly())
    first = None
    for number in frames:
        d = store.dissect(number - 1)
        src = _endpoint(d, kind, "src")
        if first is None:
            first = src
            stream.endpoints = (src, _endpoint(d, kind, "dst"))
        direction = 0 if src == first else 1
        payload = d.value(f"{kind}.payload")
        if not payload:
            continue
        if kind == "udp":
            _append(stream.chunks, direction, payload, number)
            continue
        for data, frame in sides[direction].add(d.value("tcp.seq"), payload, number):
            _append(stream.chunks, direction, data, frame)
    for direction, side in enumerate(sides):  # anything still waiting behind a gap
        for data, frame in side.flush():
            _append(stream.chunks, direction, data, frame)
    return stream


class _Reassembly:
    """One direction of a TCP stream: bytes come out in sequence order, once each.
    Segments that arrive ahead of a gap wait until the gap is filled."""

    def __init__(self) -> None:
        self.next: int | None = None  # next relative sequence number expected
        self.waiting: dict[int, tuple[bytes, int]] = {}  # start -> (data, frame)

    def add(self, start: int, data: bytes, frame: int) -> list[tuple[bytes, int]]:
        if self.next is None:
            self.next = start
        if start > self.next:
            self.waiting.setdefault(start, (data, frame))
            return []
        out = self._take(start, data, frame)
        while True:  # the gap may now be filled
            ready = [s for s in self.waiting if s <= self.next]
            if not ready:
                return out
            for s in sorted(ready):
                waiting_data, waiting_frame = self.waiting.pop(s)
                out += self._take(s, waiting_data, waiting_frame)

    def _take(self, start: int, data: bytes, frame: int) -> list[tuple[bytes, int]]:
        end = start + len(data)
        if end <= self.next:
            return []  # a retransmission of bytes we already have
        fresh = data[self.next - start :]
        self.next = end
        return [(fresh, frame)]

    def flush(self) -> list[tuple[bytes, int]]:
        """Segments still behind a gap (the missing bytes were never captured)."""
        out = []
        for start in sorted(self.waiting):
            data, frame = self.waiting.pop(start)
            if start > self.next:
                self.next = start
            out += self._take(start, data, frame)
        return out


def _endpoint(d: Dissection, kind: str, side: str) -> str:
    address = d.value(f"ip.{side}") or d.value(f"ipv6.{side}")
    port = d.value(f"{kind}.{side}port")
    return f"[{address}]:{port}" if getattr(address, "version", 4) == 6 else f"{address}:{port}"


def _append(chunks: list[Chunk], direction: int, data: bytes, frame: int) -> None:
    if chunks and chunks[-1].direction == direction:
        chunks[-1].data += data  # one side talking for several packets reads as one block
    else:
        chunks.append(Chunk(direction, data, frame))


def printable(data: bytes) -> str:
    """Bytes as text: ASCII and line breaks kept, everything else shown as '.'."""
    return "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data)


def hex_lines(data: bytes, indent: str = "") -> str:
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{indent}{offset:08x}  {hex_part:<47}  {text}")
    return "\n".join(lines)
