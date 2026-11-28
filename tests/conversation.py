"""Build the frames of a TCP connection for tests: handshake, data split into segments of
a chosen size, FIN, with both sides' sequence numbers kept right."""

from __future__ import annotations

from sniffer.core.frame import Frame

from packets import TS, ethernet, ipv4, tcp

FIN, SYN, PSH, ACK = 0x01, 0x02, 0x08, 0x10
MS = 1_000_000


class Conversation:
    def __init__(self, client=("10.0.0.1", 50000), server=("10.0.0.2", 80), *,
                 handshake: bool = True):
        self.client, self.server = client, server
        self.frames: list[Frame] = []
        self.next_seq = {True: 1000, False: 5000}  # from client? -> next sequence number
        if handshake:
            self._segment(True, SYN, b"", ack=0)
            self.next_seq[True] += 1
            self._segment(False, SYN | ACK, b"")
            self.next_seq[False] += 1
            self._segment(True, ACK, b"")

    def send(self, payload: bytes, *, from_client: bool = True, size: int | None = None,
             flags: int = PSH | ACK) -> list[int]:
        """Send ``payload`` in segments of ``size`` bytes; returns their frame numbers."""
        size = size or len(payload) or 1
        numbers = []
        for start in range(0, len(payload), size):
            chunk = payload[start : start + size]
            numbers.append(self._segment(from_client, flags, chunk))
            self.next_seq[from_client] += len(chunk)
        return numbers

    def fin(self, *, from_client: bool = False) -> int:
        number = self._segment(from_client, FIN | ACK, b"")
        self.next_seq[from_client] += 1
        return number

    def raw(self, payload: bytes, *, from_client: bool, seq: int, flags: int = PSH | ACK) -> int:
        """A segment at an explicit (absolute) sequence number, e.g. out of order."""
        return self._segment(from_client, flags, payload, seq=seq)

    def _segment(self, from_client: bool, flags: int, payload: bytes, *, seq=None, ack=None):
        (src, sport), (dst, dport) = ((self.client, self.server) if from_client
                                      else (self.server, self.client))
        seq = self.next_seq[from_client] if seq is None else seq
        ack = self.next_seq[not from_client] if ack is None else ack
        segment = tcp(sport, dport, flags, payload, seq=seq, ack=ack)
        data = ethernet(ipv4(segment, 6, src=src, dst=dst), 0x0800)
        number = len(self.frames) + 1
        self.frames.append(Frame(number, TS + number * MS, data, len(data), 1))
        return number
