"""Capture statistics: protocol hierarchy, conversations, endpoints, I/O over time, expert info.

    stats = Statistics.of_store(store)          # one pass over every packet
    stats.conversations["ipv4"], stats.hierarchy, stats.io, stats.experts
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from sniffer.core.engine import Dissection
from sniffer.core.store import PacketStore
from sniffer.core.tree import Severity

KINDS = ("eth", "ipv4", "ipv6", "tcp", "udp")
KIND_NAMES = {"eth": "Ethernet", "ipv4": "IPv4", "ipv6": "IPv6", "tcp": "TCP", "udp": "UDP"}


@dataclass
class Conversation:
    a: str  # the side that sent first
    b: str
    start_ns: int
    end_ns: int
    packets_ab: int = 0
    bytes_ab: int = 0
    packets_ba: int = 0
    bytes_ba: int = 0
    stream: int | None = None

    @property
    def packets(self) -> int:
        return self.packets_ab + self.packets_ba

    @property
    def bytes(self) -> int:
        return self.bytes_ab + self.bytes_ba

    @property
    def duration_ns(self) -> int:
        return self.end_ns - self.start_ns


@dataclass
class Endpoint:
    address: str
    tx_packets: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    rx_bytes: int = 0

    @property
    def packets(self) -> int:
        return self.tx_packets + self.rx_packets

    @property
    def bytes(self) -> int:
        return self.tx_bytes + self.rx_bytes


@dataclass
class Layer:
    """One node of the protocol hierarchy: packets and bytes that contain this path."""

    name: str
    packets: int = 0
    bytes: int = 0
    children: dict[str, Layer] = field(default_factory=dict)


@dataclass
class ExpertItem:
    frame: int
    severity: Severity
    protocol: str
    message: str


class Statistics:
    def __init__(self, interval_ns: int = 1_000_000_000):
        self.interval_ns = interval_ns
        self.packets = 0
        self.bytes = 0
        self.first_ns: int | None = None
        self.last_ns: int | None = None
        self.hierarchy = Layer("frame")
        self.conversations: dict[str, dict[tuple, Conversation]] = {k: {} for k in KINDS}
        self.endpoints: dict[str, dict[str, Endpoint]] = {k: {} for k in KINDS}
        self.io: list[list[int]] = []  # per interval: [packets, bytes]
        self.experts: list[ExpertItem] = []

    @classmethod
    def of_store(cls, store: PacketStore, *, interval_ns: int = 1_000_000_000,
                 progress: Callable[[int, int], bool] | None = None) -> Statistics | None:
        """Statistics for every packet. ``progress(done, total)`` may return False to cancel
        (then the result is None)."""
        stats = cls(interval_ns)
        total = len(store)
        for i in range(total):
            stats.add(store.dissect(i))
            if progress is not None and i % 250 == 0 and progress(i, total) is False:
                return None
        if progress is not None:
            progress(total, total)
        return stats

    def add(self, d: Dissection) -> None:
        size, time_ns = d.frame.original_length, d.frame.timestamp_ns
        self.packets += 1
        self.bytes += size
        self.first_ns = time_ns if self.first_ns is None else min(self.first_ns, time_ns)
        self.last_ns = time_ns if self.last_ns is None else max(self.last_ns, time_ns)

        layer = self.hierarchy
        layer.packets += 1
        layer.bytes += size
        for name in d.layers[1:]:
            layer = layer.children.setdefault(name, Layer(name))
            layer.packets += 1
            layer.bytes += size

        relative = d.relative_ns or 0
        bucket = relative // self.interval_ns
        while len(self.io) <= bucket:
            self.io.append([0, 0])
        self.io[bucket][0] += 1
        self.io[bucket][1] += size

        for kind, (src, dst, stream) in _addresses(d).items():
            self._count(kind, src, dst, size, time_ns, stream)

        for top in d.tree.children:
            protocol = top.field.short_name if top.field is not None else ""
            for node in (top, *top.walk()):
                if node.severity is not None:
                    self.experts.append(ExpertItem(d.frame.number, node.severity,
                                                   protocol or "Frame", node.label or ""))

    def _count(self, kind: str, src: str, dst: str, size: int, time_ns: int, stream) -> None:
        key = (src, dst) if src <= dst else (dst, src)
        conv = self.conversations[kind].get(key)
        if conv is None:
            conv = self.conversations[kind][key] = Conversation(src, dst, time_ns, time_ns,
                                                                stream=stream)
        if src == conv.a:
            conv.packets_ab += 1
            conv.bytes_ab += size
        else:
            conv.packets_ba += 1
            conv.bytes_ba += size
        conv.start_ns = min(conv.start_ns, time_ns)
        conv.end_ns = max(conv.end_ns, time_ns)
        endpoints = self.endpoints[kind]
        sender = endpoints.setdefault(src, Endpoint(src))
        sender.tx_packets += 1
        sender.tx_bytes += size
        receiver = endpoints.setdefault(dst, Endpoint(dst))
        receiver.rx_packets += 1
        receiver.rx_bytes += size

    # --- results -------------------------------------------------------------------------

    def conversation_list(self, kind: str) -> list[Conversation]:
        """Busiest first."""
        return sorted(self.conversations[kind].values(), key=lambda c: (-c.bytes, c.a, c.b))

    def endpoint_list(self, kind: str) -> list[Endpoint]:
        return sorted(self.endpoints[kind].values(), key=lambda e: (-e.bytes, e.address))

    @property
    def duration_ns(self) -> int:
        return (self.last_ns - self.first_ns) if self.packets else 0


IO_INTERVALS_NS = [10**7, 10**8, 10**9, 10 * 10**9, 60 * 10**9, 600 * 10**9]


def io_interval_ns(store: PacketStore, buckets: int = 100) -> int:
    """A round I/O graph interval giving about ``buckets`` points: 10 ms for a one-second
    capture, 1 s for a minute and a half, 1 min for a couple of hours."""
    first, last = store.first_timestamp_ns, store.last_timestamp_ns
    duration = (last - first) if first is not None and last is not None else 0
    for interval in IO_INTERVALS_NS:
        if duration / interval <= buckets:
            return interval
    return IO_INTERVALS_NS[-1]


def _addresses(d: Dissection) -> dict[str, tuple[str, str, int | None]]:
    """(source, destination, stream) for each conversation kind this packet belongs to.
    Only the outermost addresses count (not those quoted inside an ICMP error)."""
    found = {}
    if d.find("eth") is not None:
        found["eth"] = (str(d.value("eth.src")), str(d.value("eth.dst")), None)
    for kind, prefix in (("ipv4", "ip"), ("ipv6", "ipv6")):
        if d.find(f"{prefix}.src") is not None:
            found[kind] = (str(d.value(f"{prefix}.src")), str(d.value(f"{prefix}.dst")), None)
            for transport in ("tcp", "udp"):
                stream = d.value(f"{transport}.stream")
                if stream is not None:
                    src, dst = d.value(f"{prefix}.src"), d.value(f"{prefix}.dst")
                    sport, dport = d.value(f"{transport}.srcport"), d.value(f"{transport}.dstport")
                    found[transport] = (_with_port(src, sport), _with_port(dst, dport), stream)
            break
    return found


def _with_port(address, port) -> str:
    return f"[{address}]:{port}" if getattr(address, "version", 4) == 6 else f"{address}:{port}"
