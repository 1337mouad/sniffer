"""Classic libpcap capture files (``.pcap``): read and write.

Layout (https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/):

    global header, 24 bytes: magic, version 2.4, thiszone, sigfigs, snaplen, link type
    then per packet, 16 bytes: ts_sec, ts_usec (or ts_nsec), captured length, original length
    followed by the captured bytes

The magic number tells the byte order (we read both) and the timestamp resolution.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator

from sniffer.core.frame import Frame
from sniffer.fileio.base import (
    CaptureFileError,
    CaptureReader,
    InterfaceInfo,
    Record,
    open_for_writing,
)

MAGIC_MICROSECONDS = 0xA1B2C3D4
MAGIC_NANOSECONDS = 0xA1B23C4D
PCAPNG_MAGIC = 0x0A0D0D0A  # pcapng Section Header Block type (same in both byte orders)
VERSION = (2, 4)
DEFAULT_SNAPLEN = 262_144
LINKTYPE_MASK = 0x03FFFFFF  # the upper bits may carry FCS information
MAX_RECORD_LENGTH = 16 * 1024 * 1024  # anything bigger means a corrupt file
HEADER_SIZE = 24
RECORD_HEADER_SIZE = 16

_GLOBAL_HEADER = "IHHiIII"
_RECORD_HEADER = "IIII"


class PcapReader(CaptureReader):
    """The frames of a .pcap file. Use as a context manager."""

    format = "pcap"

    def _parse_header(self) -> None:
        header = self._view[:HEADER_SIZE]
        if len(header) < 4:
            raise CaptureFileError("not a capture file (too short)")
        if int.from_bytes(header[:4], "little") == PCAPNG_MAGIC:
            raise CaptureFileError("this is a pcapng file; open it with open_capture()")
        for order in ("<", ">"):
            (magic,) = struct.unpack(order + "I", header[:4])
            if magic in (MAGIC_MICROSECONDS, MAGIC_NANOSECONDS):
                break
        else:
            raise CaptureFileError("not a pcap file (unknown magic number)")
        if len(header) < HEADER_SIZE:
            raise CaptureFileError("file ends inside the pcap header")
        _, major, minor, _, _, snaplen, link = struct.unpack(order + _GLOBAL_HEADER, header)
        self.byte_order = "little" if order == "<" else "big"
        self.nanosecond = magic == MAGIC_NANOSECONDS
        self.version = (major, minor)
        self.snaplen = snaplen
        self.link_type = link & LINKTYPE_MASK
        self._record = struct.Struct(order + _RECORD_HEADER)
        units = 1_000_000_000 if self.nanosecond else 1_000_000
        self._interfaces = [InterfaceInfo(self.link_type, snaplen, timestamp_units=units)]

    def records(self) -> Iterator[Record]:
        view, size, unpack = self._view, len(self._view), self._record.unpack_from
        scale = 1 if self.nanosecond else 1_000
        link_type = self.link_type
        offset, number = HEADER_SIZE, 0
        while offset < size:
            if offset + RECORD_HEADER_SIZE > size:
                raise CaptureFileError(f"file is cut short in the header of packet {number + 1}")
            seconds, fraction, captured, original = unpack(view, offset)
            if captured > MAX_RECORD_LENGTH:
                raise CaptureFileError(
                    f"packet {number + 1} claims to be {captured} bytes; "
                    "the file is probably corrupt"
                )
            data = offset + RECORD_HEADER_SIZE
            if data + captured > size:
                raise CaptureFileError(f"file is cut short in the middle of packet {number + 1}")
            number += 1
            yield Record(data, captured, original, seconds * 1_000_000_000 + fraction * scale,
                         0, link_type)
            offset = data + captured


class PcapWriter:
    """Write frames of a single link type to a .pcap file (little-endian)."""

    def __init__(self, target, link_type: int, *, snaplen: int = DEFAULT_SNAPLEN,
                 nanosecond: bool = False):
        self.link_type = link_type
        self.nanosecond = nanosecond
        self.count = 0
        self._record = struct.Struct("<" + _RECORD_HEADER)
        self._file, self._owns_file = open_for_writing(target)
        magic = MAGIC_NANOSECONDS if nanosecond else MAGIC_MICROSECONDS
        header = struct.pack("<" + _GLOBAL_HEADER, magic, *VERSION, 0, 0, snaplen, link_type)
        self._file.write(header)
        self.position = HEADER_SIZE  # bytes written so far

    def write(self, frame: Frame) -> int:
        """Append ``frame``; returns the file offset where its bytes start."""
        if frame.link_type != self.link_type:
            raise ValueError(
                f"frame {frame.number} has link type {frame.link_type}, but this file is "
                f"{self.link_type}; a .pcap file holds one link type (use .pcapng)"
            )
        seconds, nanos = divmod(frame.timestamp_ns, 1_000_000_000)
        fraction = nanos if self.nanosecond else nanos // 1_000
        record = self._record.pack(seconds, fraction, len(frame.data), frame.original_length)
        self._file.write(record)
        self._file.write(frame.data)
        data_offset = self.position + RECORD_HEADER_SIZE
        self.position = data_offset + len(frame.data)
        self.count += 1
        return data_offset

    def flush(self) -> None:
        self._file.flush()

    def close(self) -> None:
        if self._owns_file:
            self._file.close()
        else:
            self._file.flush()

    def __enter__(self) -> PcapWriter:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
