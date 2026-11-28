"""A captured frame: raw bytes plus capture metadata."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta


@dataclass(frozen=True, slots=True)
class Frame:
    number: int  # 1-based position in the capture
    timestamp_ns: int  # nanoseconds since the Unix epoch, UTC
    data: bytes  # the captured bytes (may be shorter than the packet, see snaplen)
    original_length: int  # length of the packet on the wire
    link_type: int  # LINKTYPE_* value (see sniffer.core.linktypes)
    interface_id: int = 0  # which interface of the capture (pcapng can hold several)
    comments: tuple[str, ...] = ()  # pcapng packet comments
    marked: bool = False  # marked in the window (not saved, like in Wireshark)

    @property
    def captured_length(self) -> int:
        return len(self.data)

    @property
    def truncated(self) -> bool:
        return self.captured_length < self.original_length

    @property
    def timestamp(self) -> float:
        """Seconds since the epoch (loses sub-microsecond precision)."""
        return self.timestamp_ns / 1e9

    @property
    def datetime(self) -> datetime:
        """UTC time, exact to the microsecond."""
        seconds, nanos = divmod(self.timestamp_ns, 1_000_000_000)
        return datetime.fromtimestamp(seconds, tz=UTC) + timedelta(microseconds=nanos // 1_000)
