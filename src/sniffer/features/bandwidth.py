"""Bandwidth: how much traffic, per second, and who uses it (hosts, programs, protocols).

Time is the capture's own clock, so a file shows how it was when captured. ``rate()``
looks at the last few seconds before the newest packet; ``series()`` gives bytes per
second for a chart.
"""

from __future__ import annotations

from collections import Counter, deque

from sniffer.api import add_observer
from sniffer.features.common import addresses, conversation

KEEP_SECONDS = 600  # per-second history kept for charts
RATE_WINDOW = 5  # seconds averaged for "now"
CATEGORIES = ("hosts", "processes", "protocols")


class Bandwidth:
    def __init__(self, store=None):
        self.store = store
        self.totals = {category: Counter() for category in CATEGORIES}
        self.total_bytes = 0
        self.total_packets = 0
        self.seconds: deque[tuple[int, int]] = deque()  # (second, bytes), oldest first
        self._recent: deque[tuple[int, dict]] = deque()  # (second, {category: Counter})
        self.last_second: int | None = None

    def packet(self, index: int, d) -> None:
        size = d.frame.original_length
        second = d.frame.timestamp_ns // 1_000_000_000
        self.total_bytes += size
        self.total_packets += 1
        if not self.seconds or self.seconds[-1][0] != second:
            if self.seconds and second < self.seconds[-1][0]:
                second = self.seconds[-1][0]  # clock stepped back: count it in the latest
            else:
                self.seconds.append((second, 0))
                self._recent.append((second, {c: Counter() for c in CATEGORIES}))
                while self.seconds and self.seconds[0][0] <= second - KEEP_SECONDS:
                    self.seconds.popleft()
                while self._recent and self._recent[0][0] <= second - RATE_WINDOW:
                    self._recent.popleft()
        last, total = self.seconds[-1]
        self.seconds[-1] = (last, total + size)
        self.last_second = last
        recent = self._recent[-1][1]
        keys = {"protocols": [d.columns.protocol or (d.layers[-1] if d.layers else "?")]}
        source, destination = addresses(d)
        keys["hosts"] = [str(a) for a in (source, destination) if a is not None]
        process = self._process(d)
        if process:
            keys["processes"] = [process]
        for category, names in keys.items():
            for name in names:
                self.totals[category][name] += size
                recent[category][name] += size

    def _process(self, d) -> str | None:
        monitor = self.store.observers.get("processes") if self.store is not None else None
        if monitor is None:
            return None
        key = conversation(d)
        process = monitor.process_of(key) if key else None
        return process.name if process else None

    def rate(self, category: str | None = None) -> Counter | float:
        """Bytes per second over the last few seconds: a number for everything, or a
        Counter per host / process / protocol."""
        seconds = max(len(self._recent), 1)
        if category is None:
            newest = self.last_second
            if newest is None:
                return 0.0
            return sum(b for s, b in self.seconds if s > newest - RATE_WINDOW) / seconds
        result = Counter()
        for _, counters in self._recent:
            result.update(counters[category])
        return Counter({k: v / seconds for k, v in result.items()})

    def series(self, last: int = 60) -> list[tuple[int, int]]:
        """(second, bytes) for the last ``last`` seconds, with quiet seconds as 0."""
        if self.last_second is None:
            return []
        values = dict(self.seconds)
        start = self.last_second - last + 1
        return [(s, values.get(s, 0)) for s in range(start, self.last_second + 1)]

    def top(self, category: str, count: int = 10) -> list[tuple[str, int, float]]:
        """(name, total bytes, current bytes/s), biggest total first."""
        rates = self.rate(category)
        return [(name, total, rates.get(name, 0.0))
                for name, total in self.totals[category].most_common(count)]


add_observer("bandwidth", Bandwidth)
