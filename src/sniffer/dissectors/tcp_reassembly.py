"""TCP reassembly: turn a byte stream back into the messages of the protocol on top.

A protocol over TCP (DNS, HTTP, TLS...) registers ``pdu_length(data)``: "a message
starting with these bytes is N bytes long", None for "show me more bytes", or <= 0 for
"this isn't the start of a message". With it, each segment's payload is split into parts:

* ``pdu``: a whole message inside this segment (there can be several);
* ``start`` / ``middle``: bytes of a message that is completed in a later segment
  (shown as "[TCP segment of a reassembled PDU]", pointing to where it completes);
* ``done``: the last bytes of a message: the whole message is dissected here, from a
  buffer joining all its pieces;
* ``oversized``: inside a message too big to reassemble (its start is still decoded);
* ``retransmission``: bytes that were already seen;
* ``waiting``: arrived before an earlier segment (out of order). It is worked out once the
  missing data arrives, and this frame's parts are replaced then.

Bytes are processed strictly in sequence order. A segment that arrives early is held
until the gap before it is filled; then the messages it completes are shown in the frame
that filled the gap (like Wireshark), and the early frame points there. If the receiver
acknowledges data past the gap, the data was lost from the capture only (not reordered),
so the gap is skipped.

Like the rest of the TCP analysis, this runs in capture order the first time and is cached
per frame. A reassembled message isn't kept in memory. Only where its pieces are is stored
(frame number, offset, length), so dissecting it again later rebuilds it from the capture
file, and memory stays flat even for big downloads.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

MAX_PDU = 1 << 20  # 1 MiB: bigger messages aren't put back together
MAX_EARLY_SEGMENTS = 128  # out-of-order segments held per direction before giving up the gap
MAX_EARLY_BYTES = 4 << 20
UNTIL_CLOSE = float("inf")

PduLength = Callable[[bytes | bytearray], "int | None"]


@dataclass(frozen=True, slots=True)
class Piece:
    frame: int
    offset: int  # where these bytes start in that frame's data
    length: int


@dataclass(slots=True)
class Part:
    kind: str  # pdu, start, middle, done, oversized, retransmission, waiting
    start: int  # offset in this segment's payload
    length: int
    pieces: tuple[Piece, ...] = ()  # "done": every piece of the message, in order
    total: int = 0  # full message length, when known
    completed_in: int = 0  # "start"/"middle": the frame that completes the message
    truncated: bool = False  # "done"/"pdu": the message was bigger than what's here
    data: bytes | None = None  # "done", first pass only: the joined bytes (dropped after use)


@dataclass(slots=True)
class _Early:
    frame: int
    offset: int
    seq: int
    payload: bytes


@dataclass(slots=True)
class _Direction:
    next: int | None = None  # relative seq of the next byte expected, in order
    # the message being collected
    pieces: list[Piece] = field(default_factory=list)
    collected: bytearray = field(default_factory=bytearray)
    waiting: list[Part] = field(default_factory=list)  # parts to tell where it completes
    total: int | None = None  # its length, once known
    skip_until: float | None = None  # seq where an oversized message ends (inf: at FIN)
    early: dict[int, _Early] = field(default_factory=dict)  # seq -> held segment
    early_bytes: int = 0

    def drop_message(self) -> None:
        self.pieces, self.collected, self.waiting, self.total = [], bytearray(), [], None


class TcpReassembler:
    def __init__(self, changed: set[int] | None = None) -> None:
        # frames whose parts were worked out after their first dissection (out-of-order
        # segments): a cached packet-list row for them is out of date
        self.changed = changed if changed is not None else set()
        self.directions: dict[tuple, _Direction] = {}
        self.frames: dict[int, list[Part]] = {}  # frame -> how its payload was split
        self.protocols: dict[int, str] = {}  # tcp.stream -> the reassembling dissector
        self.last_frame = 0  # highest frame seen in the first pass
        self._moved: list[Part] = []  # messages a drain completed, for the current frame
        self._completes_in = 0  # while draining into the current frame: that frame

    # --- first pass, in capture order --------------------------------------------------------

    def segment(self, frame: int, direction: tuple, seq: int, payload: bytes,
                payload_offset: int, pdu_length: PduLength) -> list[Part]:
        """Split one segment's payload (``seq`` relative). Returns this frame's parts."""
        d = self.directions.setdefault(direction, _Direction())
        size = len(payload)
        if d.next is None:
            # Relative sequence numbers start at 1 after a SYN (0 when the capture began
            # mid-connection), so a first segment further on arrived early: earlier data
            # may still come (out of order), or the receiver's ACK will show it's lost.
            d.next = min(seq, 1)
        end = seq + size
        self._moved = []
        if end <= d.next:
            parts = [Part("retransmission", 0, size)]
        elif seq > d.next:
            parts = self._hold(d, frame, seq, payload, payload_offset, pdu_length)
        else:
            parts = []
            if seq < d.next:  # starts with bytes already seen
                seen = d.next - seq
                parts.append(Part("retransmission", 0, seen))
            else:
                seen = 0
            parts += self._feed(d, frame, payload_offset, seq, payload, seen, pdu_length,
                                first_pass=True)
            self._drain(d, pdu_length, frame)
        parts = self.frames[frame] = parts + self._moved
        return parts

    def ack(self, direction: tuple, ack: int, pdu_length: PduLength | None) -> None:
        """The other side acknowledged up to ``ack`` (relative to this direction's sequence
        numbers). If that's past a gap, the missing data was only lost from the capture."""
        d = self.directions.get(direction)
        if d is None or not d.early or d.next is None or ack <= d.next or pdu_length is None:
            return
        self._moved = []
        self._skip_gap(d, pdu_length, 0)

    def close(self, frame: int, direction: tuple, pdu_length: PduLength) -> list[Part]:
        """A FIN: a message whose length is "until the connection closes" ends here."""
        d = self.directions.get(direction)
        parts = self.frames.get(frame, [])
        if d is None:
            return parts
        self._moved = []
        if d.early:
            self._skip_gap(d, pdu_length, frame)
            parts = self.frames.get(frame, []) + self._moved
        d.skip_until = None
        if d.pieces and d.total is None:
            parts = [*parts, self._done(d, frame, 0, 0, first_pass=True,
                                        tail_in_this_frame=False)]
        elif d.pieces:  # the stream ended before the message was complete
            d.drop_message()
        if parts:
            self.frames[frame] = parts
        return parts

    def skip(self, direction: tuple, seq: int, size: int) -> None:
        """Bytes that can't be reassembled (cut short by the capture's snaplen)."""
        d = self.directions.setdefault(direction, _Direction())
        d.drop_message()
        d.early.clear()
        d.early_bytes = 0
        d.next = max(d.next or 0, seq + size)

    # --- inside -----------------------------------------------------------------------------

    def _hold(self, d: _Direction, frame, seq, payload, payload_offset, pdu_length):
        if seq in d.early:  # the same early segment again
            return [Part("retransmission", 0, len(payload))]
        d.early[seq] = _Early(frame, payload_offset, seq, bytes(payload))
        d.early_bytes += len(payload)
        parts = [Part("waiting", 0, len(payload))]
        self.frames[frame] = parts
        if len(d.early) > MAX_EARLY_SEGMENTS or d.early_bytes > MAX_EARLY_BYTES:
            self._skip_gap(d, pdu_length, frame)
            return self.frames[frame]
        return parts

    def _skip_gap(self, d: _Direction, pdu_length: PduLength, current: int) -> None:
        """Give up waiting for missing bytes: continue from the first held segment."""
        for waiting in d.waiting:
            waiting.completed_in = 0
        d.drop_message()
        d.skip_until = None
        d.next = min(d.early)
        self._drain(d, pdu_length, current)

    def _drain(self, d: _Direction, pdu_length: PduLength, current: int) -> None:
        """Work out held segments that are now in order. ``current`` is the frame being
        dissected for the first time (0 for none): messages the held segments complete are
        shown there, like Wireshark does, since their own frames were shown already. With
        no current frame, they stay in the held frames and are rebuilt when revisited."""
        while d.early:
            next_seq = d.next
            ready = [s for s in d.early if s <= next_seq]
            if not ready:
                return
            for seq in sorted(ready):
                held = d.early.pop(seq)
                d.early_bytes -= len(held.payload)
                end = seq + len(held.payload)
                move = bool(current) and held.frame != current
                self._completes_in = current if move else 0
                if end <= d.next:
                    parts = [Part("retransmission", 0, len(held.payload))]
                else:
                    seen = d.next - seq
                    parts = [Part("retransmission", 0, seen)] if seen else []
                    parts += self._feed(d, held.frame, held.offset, seq, held.payload, seen,
                                        pdu_length, first_pass=bool(current))
                self._completes_in = 0
                if move:
                    parts = self._move(parts, held, current)
                elif held.frame != current:
                    for part in parts:  # their bytes will be read from the capture again
                        part.data = None
                self.frames[held.frame] = parts
                if held.frame != current:
                    self.changed.add(held.frame)

    def _move(self, parts: list[Part], held: _Early, current: int) -> list[Part]:
        """Messages completed in a held segment go to the current frame; the held frame
        keeps "segment of a PDU reassembled in <current>"."""
        kept = []
        for part in parts:
            if part.kind == "done":
                self._moved.append(part)
            elif part.kind == "pdu":
                piece = Piece(held.frame, held.offset + part.start, part.length)
                data = held.payload[part.start : part.start + part.length]
                self._moved.append(Part("done", part.start, part.length, (piece,),
                                        part.total or part.length, truncated=part.truncated,
                                        data=data))
            else:
                kept.append(part)
                continue
            kept.append(Part("middle", part.start, part.length, total=part.total or part.length,
                             completed_in=current))
        return kept

    def _feed(self, d: _Direction, frame, payload_offset, seq, payload, position, pdu_length,
              *, first_pass: bool) -> list[Part]:
        """Process payload[position:], which continues the stream exactly at ``d.next``."""
        size = len(payload)
        d.next = seq + size
        parts: list[Part] = []

        if d.skip_until is not None:  # inside a message too big to reassemble
            if seq + position < d.skip_until:
                upto = int(min(size, d.skip_until - seq))
                parts.append(Part("oversized", position, upto - position))
                position = upto
            if seq + position >= d.skip_until:
                d.skip_until = None
            if position >= size:
                return parts

        if d.pieces:  # continuing a message started in an earlier segment
            here = size - position
            d.pieces.append(Piece(frame, payload_offset + position, here))
            d.collected += memoryview(payload)[position:]
            need = d.total if d.total is not None else pdu_length(d.collected)
            if need is not None and need > 0:
                d.total = need
            if need is not None and need > MAX_PDU:
                # too big after all: skip to its end (its first segments stay undecoded)
                d.skip_until = seq + size - len(d.collected) + need
                for waiting in d.waiting:
                    waiting.completed_in = 0
                d.drop_message()
                parts.append(Part("oversized", position, here))
                return parts
            if need is None and len(d.collected) > MAX_PDU:  # "until close", and too big
                parts.append(self._done(d, frame, position, here, first_pass=first_pass,
                                        truncated=True))
                d.skip_until = UNTIL_CLOSE
                return parts
            if need is None or need > len(d.collected):
                part = Part("middle", position, here, total=need or 0)
                d.waiting.append(part)
                return parts + [part]
            if need <= 0:  # pdu_length changed its mind: show the bytes as they are
                d.drop_message()
                parts.append(Part("pdu", position, here))
                return parts
            used_here = need - (len(d.collected) - here)
            parts.append(self._done(d, frame, position, used_here, first_pass=first_pass,
                                    total=need))
            position += used_here

        while position < size:
            rest = payload[position:] if position else payload
            need = pdu_length(rest)
            if need is not None and need <= 0:  # not the start of a message: as it is
                parts.append(Part("pdu", position, size - position))
                break
            if need is not None and need <= len(rest):
                parts.append(Part("pdu", position, need))
                position += need
                continue
            if need is not None and need > MAX_PDU:  # decode its beginning, skip the rest
                parts.append(Part("pdu", position, size - position, total=need, truncated=True))
                d.skip_until = seq + position + need
                break
            part = Part("start", position, size - position, total=need or 0)
            d.pieces = [Piece(frame, payload_offset + position, size - position)]
            d.collected = bytearray(rest)
            d.total = need
            d.waiting = [part]
            parts.append(part)
            break
        return parts

    def _done(self, d: _Direction, frame, position, length, *, first_pass: bool,
              total: int | None = None, truncated: bool = False,
              tail_in_this_frame: bool = True) -> Part:
        """The message being collected is complete: ``length`` of its bytes are in this
        frame (at ``position`` of its payload)."""
        if tail_in_this_frame:
            last = d.pieces[-1]
            pieces = (*d.pieces[:-1], Piece(last.frame, last.offset, length))
        else:
            pieces = tuple(d.pieces)
        size = sum(p.length for p in pieces)
        for waiting in d.waiting:
            waiting.completed_in = self._completes_in or frame
        data = bytes(d.collected[:size]) if first_pass else None
        part = Part("done", position, length, pieces, total or size, truncated=truncated,
                    data=data)
        d.drop_message()
        return part


def rebuild(pieces: tuple[Piece, ...], read_frame: Callable[[int], bytes] | None) -> bytes | None:
    """Join a message's pieces again from the capture (None if frames can't be read)."""
    if read_frame is None:
        return None
    out = bytearray()
    for piece in pieces:
        data = read_frame(piece.frame)
        out += data[piece.offset : piece.offset + piece.length]
    return bytes(out)
