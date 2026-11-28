"""TCP conversation tracking and analysis (Wireshark's "SEQ/ACK analysis").

For each connection it numbers the stream, makes sequence numbers relative to
each side's first one, and flags what's unusual: retransmissions, duplicate ACKs,
zero windows, lost segments... It also measures how long data waited for its ACK.

This is *stateful*: frames must be seen in capture order the first time. Each
frame's result is then kept, so dissecting it again later (when you click it in
the GUI) gives the same answer without disturbing the state.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from sniffer.core.tree import Severity

MASK = 0xFFFFFFFF
MAX_RANGES = 1024  # seen byte ranges kept per direction
MAX_UNACKED = 4096  # data segments waiting for an ACK, per direction

SYN, ACK, FIN, RST = 0x002, 0x010, 0x001, 0x004

# name -> (Info column label, expert severity, expert text), in display order
FLAGS = {
    "lost_segment": ("TCP Previous segment not captured", Severity.WARNING,
                     "Previous segment(s) not captured (common at capture start)"),
    "retransmission": ("TCP Retransmission", Severity.NOTE,
                       "This frame is a (suspected) retransmission"),
    "fast_retransmission": ("TCP Fast Retransmission", Severity.NOTE,
                            "This frame is a (suspected) fast retransmission"),
    "spurious_retransmission": ("TCP Spurious Retransmission", Severity.NOTE,
                                "This frame is a (suspected) spurious retransmission"),
    "out_of_order": ("TCP Out-Of-Order", Severity.WARNING,
                     "This frame is a (suspected) out-of-order segment"),
    "duplicate_ack": ("TCP Dup ACK", Severity.NOTE, "Duplicate ACK"),
    "zero_window_probe": ("TCP ZeroWindowProbe", Severity.NOTE, "TCP Zero Window Probe"),
    "zero_window": ("TCP ZeroWindow", Severity.WARNING, "TCP Zero Window segment"),
    "window_full": ("TCP Window Full", Severity.NOTE,
                    "TCP window specified by the receiver is now completely full"),
    "window_update": ("TCP Window Update", Severity.CHAT, "TCP window update"),
    "keep_alive": ("TCP Keep-Alive", Severity.NOTE, "TCP keep-alive segment"),
    "ack_lost_segment": ("TCP ACKed unseen segment", Severity.WARNING,
                         "ACKed segment that wasn't captured (common at capture start)"),
}
SCALE_UNKNOWN, NO_SCALING = -1, -2


@dataclass(slots=True)
class FrameAnalysis:
    stream: int
    seq: int  # relative
    ack: int | None  # relative, when the ACK flag is set
    next_seq: int | None  # relative, when the segment uses sequence space
    window: int  # calculated (scaled) window
    scale: int  # window scaling factor (multiplier), or SCALE_UNKNOWN / NO_SCALING
    flags: tuple[str, ...] = ()
    dup_ack_num: int = 0
    dup_ack_frame: int = 0
    acked_frame: int = 0
    ack_rtt_ns: int | None = None
    bytes_in_flight: int | None = None


@dataclass(slots=True)
class _Side:
    base: int | None = None  # this side's first sequence number
    next_seq: int | None = None  # highest relative sequence number + length seen
    ranges: list = field(default_factory=list)  # merged (start, end) byte ranges seen
    unacked: deque = field(default_factory=deque)  # (end, frame, time) awaiting ACK
    acked: int | None = None  # highest relative ACK the other side sent for our data
    window: int | None = None  # last raw window we advertised
    window_scaled: int | None = None
    shift: int = SCALE_UNKNOWN  # from our SYN's window scale option
    last_ack: int | None = None  # last relative ACK we sent
    last_ack_frame: int = 0
    dup_acks: int = 0
    fin: bool = False
    rst: bool = False


@dataclass(slots=True)
class _Conversation:
    stream: int
    first: tuple  # (address, port) of the side that sent the first packet
    sides: tuple
    syn_isn: int | None = None

    @property
    def closed(self) -> bool:
        a, b = self.sides
        return a.rst or b.rst or (a.fin and b.fin)


class TcpAnalyzer:
    def __init__(self) -> None:
        self.conversations: dict[tuple, _Conversation] = {}
        self.streams = 0
        self.frames: dict[int, FrameAnalysis] = {}

    def analyze(self, frame_number: int, time_ns: int, src, sport: int, dst, dport: int,
                seq: int, ack: int, flags: int, window: int, payload: int,
                window_shift: int | None) -> FrameAnalysis:
        """Analyze one segment (once per frame; later calls return the stored result).

        ``window_shift`` is the shift count of a SYN's window scale option (None without one).
        """
        cached = self.frames.get(frame_number)
        if cached is None:
            cached = self._analyze(frame_number, time_ns, (str(src), sport), (str(dst), dport),
                                   seq, ack, flags, window, payload, window_shift)
            self.frames[frame_number] = cached
        return cached

    def _analyze(self, number, time_ns, source, destination, seq, ack, flags, window, payload,
                 window_shift) -> FrameAnalysis:
        syn, has_ack, fin, rst = (bool(flags & bit) for bit in (SYN, ACK, FIN, RST))
        key = (source, destination) if source <= destination else (destination, source)
        conv = self.conversations.get(key)
        if conv is None or (syn and not has_ack and conv.closed and seq != conv.syn_isn):
            conv = _Conversation(self.streams, source, (_Side(), _Side()))
            self.streams += 1
            self.conversations[key] = conv
        if syn and not has_ack:
            conv.syn_isn = seq
        me, peer = conv.sides if source == conv.first else conv.sides[::-1]

        if me.base is None:  # without the SYN, the first byte we see counts as 1
            me.base = seq if syn else (seq - 1) & MASK
        rel_seq = _relative(seq, me.base)
        rel_ack = None
        if has_ack:
            if peer.base is None:
                peer.base = (ack - 1) & MASK
            rel_ack = _relative(ack, peer.base)

        if syn:
            me.shift = window_shift if window_shift is not None else NO_SCALING
        if syn:
            shift = 0  # windows in SYNs are never scaled
        elif me.shift >= 0 and peer.shift >= 0:
            shift = me.shift
        elif NO_SCALING in (me.shift, peer.shift):
            shift = 0
        else:
            shift = SCALE_UNKNOWN
        window_scaled = window << shift if shift >= 0 else window
        scale = (1 << shift) if shift >= 0 else SCALE_UNKNOWN
        if not syn and shift == 0 and NO_SCALING in (me.shift, peer.shift):
            scale = NO_SCALING

        found: set[str] = set()
        used = payload + syn + fin  # sequence space this segment uses
        end = rel_seq + used
        before = me.next_seq
        if used:
            if before is not None and rel_seq > before and not syn:
                found.add("lost_segment")
            elif before is not None and rel_seq < before:
                if used == 1 and not (syn or fin) and rel_seq == before - 1:
                    found.add("keep_alive")
                elif me.acked is not None and end <= me.acked:
                    found.add("spurious_retransmission")
                elif peer.dup_acks >= 2 and peer.last_ack == rel_seq:
                    found.add("fast_retransmission")
                elif not _covered(me.ranges, rel_seq, end):
                    found.add("out_of_order")
                else:
                    found.add("retransmission")
            if payload == 1 and peer.window == 0 and before is not None and rel_seq == before:
                found.discard("lost_segment")
                found.add("zero_window_probe")
            _add_range(me.ranges, rel_seq, end)
            if before is None or end > before:
                me.next_seq = end
            if (payload and me.acked is not None and peer.window_scaled is not None
                    and end == me.acked + peer.window_scaled):
                found.add("window_full")
            if payload and not found & {"retransmission", "fast_retransmission",
                                        "spurious_retransmission", "keep_alive"}:
                me.unacked.append((end, number, time_ns))
                if len(me.unacked) > MAX_UNACKED:
                    me.unacked.popleft()
        elif not (syn or fin or rst) and before is not None and rel_seq == before - 1:
            found.add("keep_alive")
        if window == 0 and not (syn or fin or rst):
            found.add("zero_window")

        dup_num = dup_frame = acked_frame = 0
        rtt = None
        if has_ack:
            pure = payload == 0 and not (syn or fin or rst) and "keep_alive" not in found
            if pure and window and me.last_ack == rel_ack and me.window == window:
                me.dup_acks += 1
                found.add("duplicate_ack")
                dup_num, dup_frame = me.dup_acks, me.last_ack_frame
            else:
                if pure and me.last_ack == rel_ack and me.window not in (None, window):
                    found.add("window_update")
                me.dup_acks = 0
                me.last_ack_frame = number
            if peer.next_seq is not None and rel_ack > peer.next_seq:
                found.add("ack_lost_segment")
            while peer.unacked and peer.unacked[0][0] <= rel_ack:
                _, acked_frame, sent = peer.unacked.popleft()
                rtt = time_ns - sent
            peer.acked = rel_ack if peer.acked is None else max(peer.acked, rel_ack)
            me.last_ack = rel_ack
        me.window, me.window_scaled = window, window_scaled
        me.fin |= fin
        me.rst |= rst

        in_flight = None
        if payload and me.acked is not None and me.next_seq is not None:
            in_flight = me.next_seq - me.acked
        return FrameAnalysis(
            stream=conv.stream, seq=rel_seq, ack=rel_ack, next_seq=end if used else None,
            window=window_scaled, scale=scale, flags=tuple(f for f in FLAGS if f in found),
            dup_ack_num=dup_num, dup_ack_frame=dup_frame, acked_frame=acked_frame,
            ack_rtt_ns=rtt, bytes_in_flight=in_flight,
        )


def _relative(value: int, base: int) -> int:
    """``value - base`` in 32-bit sequence space, as a signed number: when the baseline was
    guessed from an ACK, a segment from slightly earlier comes out as -62, not 4294967234."""
    delta = (value - base) & MASK
    return delta - (1 << 32) if delta >= 1 << 31 else delta


def _covered(ranges: list, start: int, end: int) -> bool:
    return any(a <= start and end <= b for a, b in ranges)


def _add_range(ranges: list, start: int, end: int) -> None:
    """Add [start, end) and merge it with any range it touches."""
    if end <= start:
        return
    merged = [(start, end)]
    for a, b in ranges:
        lo, hi = merged[0]
        if b < lo or a > hi:
            merged.append((a, b))
        else:
            merged[0] = (min(a, lo), max(b, hi))
    merged.sort()
    ranges[:] = merged[-MAX_RANGES:]


@dataclass
class UdpStreams:
    """Numbers UDP conversations (udp.stream) in order of first appearance."""

    conversations: dict = field(default_factory=dict)
    frames: dict = field(default_factory=dict)

    def stream(self, frame_number: int, src, sport: int, dst, dport: int) -> int:
        if frame_number not in self.frames:
            a, b = (str(src), sport), (str(dst), dport)
            key = (a, b) if a <= b else (b, a)
            if key not in self.conversations:
                self.conversations[key] = len(self.conversations)
            self.frames[frame_number] = self.conversations[key]
        return self.frames[frame_number]
