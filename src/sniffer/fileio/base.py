"""What every capture file reader shares.

Readers work on the whole file through a memory map, so they can either walk the
packets in order (``for frame in reader``) or just *index* them (``records()``):
note where each packet's bytes are without copying them. The packet store indexes
big files this way and reads packet bytes only when they're needed.
"""

from __future__ import annotations

import mmap
import os
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO

from sniffer.core.frame import Frame

Source = str | os.PathLike | BinaryIO | bytes


class CaptureFileError(Exception):
    """A capture file is unreadable, corrupt or in an unsupported format."""


@dataclass(frozen=True, slots=True)
class Record:
    """Where one packet is inside a capture file, and its metadata (not its bytes)."""

    data_offset: int
    captured_length: int
    original_length: int
    timestamp_ns: int
    interface_id: int
    link_type: int
    comments: tuple[str, ...] = ()


@dataclass(frozen=True)
class InterfaceInfo:
    """One capture interface described by a file (pcap files always have exactly one)."""

    link_type: int
    snaplen: int = 0
    name: str = ""
    description: str = ""
    filter: str = ""
    os: str = ""
    hardware: str = ""
    timestamp_units: int = 1_000_000  # timestamp ticks per second (pcapng if_tsresol)
    timestamp_offset: int = 0  # seconds to add (pcapng if_tsoffset)


class CaptureReader:
    """Base class: opens the source as a read-only view and turns records into frames."""

    format = ""

    def __init__(self, source: Source):
        self._file: BinaryIO | None = None
        self._view: mmap.mmap | bytes = b""
        self._interfaces: list[InterfaceInfo] = []
        if isinstance(source, (str, os.PathLike)):
            self._file = open(source, "rb")  # noqa: SIM115 - closed in close()
            if os.fstat(self._file.fileno()).st_size == 0:
                self._file.close()
                raise CaptureFileError("the file is empty")
            self._view = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
        elif isinstance(source, (bytes, bytearray, memoryview)):
            self._view = bytes(source)
        else:
            self._view = source.read()
        try:
            self._parse_header()
        except BaseException:
            self.close()
            raise

    def _parse_header(self) -> None:
        raise NotImplementedError

    @property
    def interfaces(self) -> list[InterfaceInfo]:
        """Interfaces seen so far (pcapng defines them as it goes; index first for all)."""
        return self._interfaces

    @property
    def size(self) -> int:
        return len(self._view)

    def records(self) -> Iterator[Record]:
        """Every packet's location and metadata, in file order. Raises CaptureFileError
        when the file turns out to be cut short or corrupt (after the good records)."""
        raise NotImplementedError

    def read(self, record: Record) -> bytes:
        return self.read_at(record.data_offset, record.captured_length)

    def read_at(self, offset: int, length: int) -> bytes:
        return bytes(self._view[offset : offset + length])

    def __iter__(self) -> Iterator[Frame]:
        for number, record in enumerate(self.records(), 1):
            yield Frame(
                number=number,
                timestamp_ns=record.timestamp_ns,
                data=self.read(record),
                original_length=record.original_length,
                link_type=record.link_type,
                interface_id=record.interface_id,
                comments=record.comments,
            )

    def close(self) -> None:
        if isinstance(self._view, mmap.mmap):
            self._view.close()
        self._view = b""
        if self._file is not None:
            self._file.close()
            self._file = None

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def open_for_writing(target: str | os.PathLike | BinaryIO) -> tuple[BinaryIO, bool]:
    """(file, whether we own it and must close it)."""
    if isinstance(target, (str, os.PathLike)):
        return open(target, "wb"), True  # noqa: SIM115 - closed by the writer's close()
    return target, False
