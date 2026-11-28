"""pcapng capture files: read and write.

Spec: https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/

A pcapng file is a list of blocks. Each block is ``type, total length, body,
total length`` with everything padded to 4 bytes:

* **Section Header Block (SHB)**: starts each section; its byte-order magic tells
  how to read the rest; options name the capturing app, OS and hardware.
* **Interface Description Block (IDB)**: one per interface; link type, snaplen and
  options such as name, filter and timestamp resolution.
* **Enhanced Packet Block (EPB)**: one per packet; interface id, 64-bit timestamp,
  lengths, bytes, and options such as comments.
* Simple Packet Blocks and the obsolete Packet Block are read too. Other blocks
  (name resolution, statistics, decryption secrets, custom) are skipped for now.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass

from sniffer import __version__
from sniffer.core.frame import Frame
from sniffer.fileio.base import (
    CaptureFileError,
    CaptureReader,
    InterfaceInfo,
    Record,
    open_for_writing,
)

SHB, IDB, PB, SPB, NRB, ISB, EPB, DSB = 0x0A0D0D0A, 1, 2, 3, 4, 5, 6, 0x0A
SHB_BYTES = b"\x0a\x0d\x0d\x0a"
BYTE_ORDER_MAGIC = 0x1A2B3C4D
MAX_BLOCK_LENGTH = 128 * 1024 * 1024  # anything bigger means a corrupt file

OPT_END, OPT_COMMENT = 0, 1
SHB_HARDWARE, SHB_OS, SHB_USERAPPL = 2, 3, 4
IF_NAME, IF_DESCRIPTION, IF_TSRESOL, IF_FILTER, IF_OS, IF_TSOFFSET, IF_HARDWARE = (
    2, 3, 9, 11, 12, 14, 15)


@dataclass(frozen=True)
class SectionInfo:
    byte_order: str  # "little" or "big"
    version: tuple[int, int]
    hardware: str = ""
    os: str = ""
    application: str = ""
    comments: tuple[str, ...] = ()


class PcapngReader(CaptureReader):
    """The frames of a .pcapng file. Use as a context manager."""

    format = "pcapng"

    def _parse_header(self) -> None:
        if len(self._view) < 12 or self._view[:4] != SHB_BYTES:
            raise CaptureFileError("not a pcapng file (it must start with a section header)")
        self.sections: list[SectionInfo] = []
        _byte_order(self._view, 0)  # fail early on a bad byte-order magic

    def records(self) -> Iterator[Record]:
        view, size = self._view, len(self._view)
        self._interfaces.clear()
        self.sections.clear()
        offset, order, number = 0, "<", 0
        local: list[int] = []  # this section's interface ids -> index in self._interfaces
        while offset < size:
            if offset + 12 > size:
                raise CaptureFileError(f"file is cut short after packet {number}")
            if view[offset : offset + 4] == SHB_BYTES:
                order = _byte_order(view, offset)
                local = []
            block_type, total = struct.unpack_from(order + "II", view, offset)
            if total < 12 or total % 4 or total > MAX_BLOCK_LENGTH:
                raise CaptureFileError(f"bad block length {total} at offset {offset}")
            end = offset + total
            if end > size:
                raise CaptureFileError(
                    f"file is cut short in the middle of a block (after packet {number})")
            (trailer,) = struct.unpack_from(order + "I", view, end - 4)
            if trailer != total:
                raise CaptureFileError(f"block at offset {offset} is damaged "
                                       f"(its lengths {total} and {trailer} differ)")
            body, body_end = offset + 8, end - 4

            if block_type == SHB:
                self.sections.append(_section(view, order, body, body_end))
            elif block_type == IDB:
                local.append(len(self._interfaces))
                self._interfaces.append(_interface(view, order, body, body_end))
            elif block_type in (EPB, PB, SPB):
                number += 1
                yield self._packet(block_type, view, order, body, body_end, local, number)
            offset = end

    def _packet(self, block_type, view, order, body, body_end, local, number) -> Record:
        if block_type == SPB:  # no interface id or timestamp: always interface 0
            (original,) = struct.unpack_from(order + "I", view, body)
            data, local_id, ticks = body + 4, 0, 0
            info = self._interface_for(local, local_id, number)
            captured = min(original, body_end - data)
            if info.snaplen:
                captured = min(captured, info.snaplen)
            options_start = body_end
        else:
            if block_type == EPB:
                local_id, high, low, captured, original = struct.unpack_from(
                    order + "IIIII", view, body)
            else:  # obsolete Packet Block
                local_id, _drops, high, low, captured, original = struct.unpack_from(
                    order + "HHIIII", view, body)
            data = body + 20
            if data + captured > body_end:
                raise CaptureFileError(
                    f"packet {number}: its captured length ({captured}) runs past its block")
            info = self._interface_for(local, local_id, number)
            ticks = (high << 32) | low
            options_start = data + _padded(captured)
        comments = ()
        if options_start < body_end:
            comments = tuple(_text(value) for code, value in
                             _read_options(view, order, options_start, body_end)
                             if code == OPT_COMMENT)
        timestamp = ticks * 1_000_000_000 // info.timestamp_units
        timestamp += info.timestamp_offset * 1_000_000_000
        return Record(data, captured, original, timestamp, local[local_id], info.link_type,
                      comments)

    def _interface_for(self, local: list[int], local_id: int, number: int) -> InterfaceInfo:
        if local_id >= len(local):
            raise CaptureFileError(
                f"packet {number} refers to interface {local_id}, which isn't defined")
        return self._interfaces[local[local_id]]


class PcapngTail:
    """Follow a .pcapng file that another process is still writing (a live capture).

    ``poll()`` returns the packets of the blocks finished since the last call; a block
    that's only partly written is left for the next poll. Offsets are file offsets, so
    packet bytes can be read from the file later.
    """

    CHUNK = 16 << 20  # bytes read per poll at most (a busy capture catches up over polls)

    def __init__(self, path):
        self._file = open(path, "rb")  # noqa: SIM115 - closed in close()
        self.offset = 0  # where the next unread block starts
        self.count = 0
        self.order = "<"
        self._interfaces: list[InterfaceInfo] = []
        self.sections: list[SectionInfo] = []
        self._local: list[int] = []

    @property
    def interfaces(self) -> list[InterfaceInfo]:
        return self._interfaces

    def poll(self) -> list[Record]:
        """Everything finished since the last poll (read in chunks of CHUNK bytes)."""
        records: list[Record] = []
        size = self.CHUNK
        while True:
            self._file.seek(self.offset)
            view = self._file.read(size)
            consumed = self._parse(view, records)
            if len(view) < size:
                return records  # reached the end of what's written
            if consumed == 0:  # one block bigger than the chunk: read more at once
                if size >= MAX_BLOCK_LENGTH:
                    return records
                size *= 4

    def _parse(self, view: bytes, records: list[Record]) -> int:
        position = 0
        while position + 12 <= len(view):
            if self.offset == 0 and position == 0 and view[:4] != SHB_BYTES:
                raise CaptureFileError("not a pcapng file (it must start with a section header)")
            order = self.order
            if view[position : position + 4] == SHB_BYTES:
                order = _byte_order(view, position)
            block_type, total = struct.unpack_from(order + "II", view, position)
            if total < 12 or total % 4 or total > MAX_BLOCK_LENGTH:
                raise CaptureFileError(f"bad block length {total} at offset "
                                       f"{self.offset + position}")
            end = position + total
            if end > len(view):
                break  # still being written
            (trailer,) = struct.unpack_from(order + "I", view, end - 4)
            if trailer != total:
                raise CaptureFileError(f"block at offset {self.offset + position} is damaged")
            body, body_end = position + 8, end - 4
            if block_type == SHB:
                self.order, self._local = order, []
                self.sections.append(_section(view, order, body, body_end))
            elif block_type == IDB:
                self._local.append(len(self._interfaces))
                self._interfaces.append(_interface(view, order, body, body_end))
            elif block_type in (EPB, PB, SPB):
                self.count += 1
                record = PcapngReader._packet(self, block_type, view, order, body, body_end,
                                              self._local, self.count)
                records.append(Record(record.data_offset + self.offset, record.captured_length,
                                      record.original_length, record.timestamp_ns,
                                      record.interface_id, record.link_type, record.comments))
            position = end
        self.offset += position
        return position

    _interface_for = PcapngReader._interface_for

    def close(self) -> None:
        self._file.close()


class PcapngWriter:
    """Write frames to a .pcapng file (little-endian, nanosecond timestamps by default)."""

    def __init__(self, target, *, application: str = f"sniffer {__version__}", os: str = "",
                 hardware: str = "", comment: str = "", nanosecond: bool = True):
        self.nanosecond = nanosecond
        self.count = 0
        self.interfaces: list[InterfaceInfo] = []
        self._by_link_type: dict[int, int] = {}
        self._file, self._owns_file = open_for_writing(target)
        self.position = 0
        options = [(SHB_HARDWARE, hardware), (SHB_OS, os), (SHB_USERAPPL, application),
                   (OPT_COMMENT, comment)]
        body = struct.pack("<IHHq", BYTE_ORDER_MAGIC, 1, 0, -1) + _write_options(options)
        self._block(SHB, body)

    def add_interface(self, info: InterfaceInfo) -> int:
        """Describe an interface; returns the id that ``write(..., interface=)`` takes."""
        options = [(IF_NAME, info.name), (IF_DESCRIPTION, info.description),
                   (IF_OS, info.os), (IF_HARDWARE, info.hardware)]
        if info.filter:
            options.append((IF_FILTER, b"\x00" + info.filter.encode()))  # 0 = libpcap syntax
        if self.nanosecond:
            options.append((IF_TSRESOL, b"\x09"))  # 10^-9 seconds
        self._block(IDB, struct.pack("<HHI", info.link_type, 0, info.snaplen)
                    + _write_options(options))
        units = 1_000_000_000 if self.nanosecond else 1_000_000
        self.interfaces.append(InterfaceInfo(
            info.link_type, info.snaplen, info.name, info.description, info.filter, info.os,
            info.hardware, timestamp_units=units))
        return len(self.interfaces) - 1

    def write(self, frame: Frame, interface: int | None = None) -> int:
        """Append ``frame``; returns the file offset where its bytes start.

        Without ``interface``, the frame's own interface id is used when it matches
        an interface of the same link type; otherwise one is added for its link type.
        """
        if interface is None:
            interface = self.interface_for(frame)
        ticks = frame.timestamp_ns if self.nanosecond else frame.timestamp_ns // 1_000
        captured = len(frame.data)
        body = struct.pack("<IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF, captured,
                           frame.original_length)
        body += frame.data + bytes(_padded(captured) - captured)
        body += _write_options([(OPT_COMMENT, c) for c in frame.comments])
        data_offset = self.position + 8 + 20
        self._block(EPB, body)
        self.count += 1
        return data_offset

    def interface_for(self, frame: Frame) -> int:
        """The interface id ``write(frame)`` will use (adding one if needed)."""
        i = frame.interface_id
        if i < len(self.interfaces) and self.interfaces[i].link_type == frame.link_type:
            return i
        if frame.link_type not in self._by_link_type:
            self._by_link_type[frame.link_type] = self.add_interface(InterfaceInfo(frame.link_type))
        return self._by_link_type[frame.link_type]

    def _block(self, block_type: int, body: bytes) -> None:
        total = 12 + len(body)
        self._file.write(struct.pack("<II", block_type, total) + body + struct.pack("<I", total))
        self.position += total

    def flush(self) -> None:
        self._file.flush()

    def close(self) -> None:
        if self._owns_file:
            self._file.close()
        else:
            self._file.flush()

    def __enter__(self) -> PcapngWriter:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# --- helpers ------------------------------------------------------------------------------


def _byte_order(view, offset: int) -> str:
    magic = view[offset + 8 : offset + 12]
    if magic == b"\x4d\x3c\x2b\x1a":
        return "<"
    if magic == b"\x1a\x2b\x3c\x4d":
        return ">"
    raise CaptureFileError("pcapng section header has an unknown byte-order magic")


def _section(view, order, body, body_end) -> SectionInfo:
    major, minor = struct.unpack_from(order + "HH", view, body + 4)
    if major != 1:
        raise CaptureFileError(f"unsupported pcapng version {major}.{minor}")
    options = _read_options(view, order, body + 16, body_end)
    first = {code: _text(value) for code, value in reversed(options)}
    return SectionInfo(
        "little" if order == "<" else "big", (major, minor),
        hardware=first.get(SHB_HARDWARE, ""), os=first.get(SHB_OS, ""),
        application=first.get(SHB_USERAPPL, ""),
        comments=tuple(_text(v) for c, v in options if c == OPT_COMMENT),
    )


def _interface(view, order, body, body_end) -> InterfaceInfo:
    link_type, _, snaplen = struct.unpack_from(order + "HHI", view, body)
    fields = {"name": "", "description": "", "filter": "", "os": "", "hardware": ""}
    units, offset = 1_000_000, 0
    for code, value in _read_options(view, order, body + 8, body_end):
        if code == IF_TSRESOL and value:
            exponent = value[0] & 0x7F
            if exponent > 30:
                raise CaptureFileError(f"unsupported timestamp resolution 0x{value[0]:02x}")
            units = 2**exponent if value[0] & 0x80 else 10**exponent
        elif code == IF_TSOFFSET and len(value) == 8:
            (offset,) = struct.unpack(order + "q", value)
        elif code == IF_FILTER and value:
            fields["filter"] = _text(value[1:])
        else:
            key = {IF_NAME: "name", IF_DESCRIPTION: "description", IF_OS: "os",
                   IF_HARDWARE: "hardware"}.get(code)
            if key:
                fields[key] = _text(value)
    return InterfaceInfo(link_type, snaplen, timestamp_units=units, timestamp_offset=offset,
                         **fields)


def _read_options(view, order, start, end) -> list[tuple[int, bytes]]:
    options, position = [], start
    while position + 4 <= end:
        code, length = struct.unpack_from(order + "HH", view, position)
        if code == OPT_END:
            break
        value_end = position + 4 + length
        if value_end > end:
            raise CaptureFileError("a pcapng option runs past the end of its block")
        options.append((code, bytes(view[position + 4 : value_end])))
        position += 4 + _padded(length)
    return options


def _write_options(options: list[tuple[int, str | bytes]]) -> bytes:
    out = b""
    for code, value in options:
        raw = value.encode() if isinstance(value, str) else value
        if raw:
            out += struct.pack("<HH", code, len(raw)) + raw + bytes(_padded(len(raw)) - len(raw))
    return out + struct.pack("<HH", OPT_END, 0) if out else b""


def _padded(length: int) -> int:
    return (length + 3) & ~3


def _text(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
