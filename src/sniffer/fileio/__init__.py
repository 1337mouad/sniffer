"""Reading and writing capture files (pcap and pcapng).

    with open_capture("x.pcapng") as reader:   # picks the right reader from the file's magic
        for frame in reader: ...

    writer = open_writer("out.pcapng", InterfaceInfo(link_type, snaplen, name="Ethernet"))
"""

from __future__ import annotations

import os
from pathlib import Path

from sniffer.fileio.base import CaptureFileError, CaptureReader, InterfaceInfo, Record
from sniffer.fileio.pcap import MAGIC_MICROSECONDS, MAGIC_NANOSECONDS, PcapReader, PcapWriter
from sniffer.fileio.pcapng import SHB_BYTES, PcapngReader, PcapngTail, PcapngWriter

__all__ = [
    "CaptureFileError", "CaptureReader", "InterfaceInfo", "Record", "PcapReader", "PcapWriter",
    "PcapngReader", "PcapngTail", "PcapngWriter", "detect_format", "format_for_path",
    "open_capture",
    "open_writer",
]

PCAP_EXTENSIONS = {".pcap", ".cap", ".dmp"}
_PCAP_MAGICS = {
    m.to_bytes(4, order) for m in (MAGIC_MICROSECONDS, MAGIC_NANOSECONDS)
    for order in ("little", "big")
}


def detect_format(head: bytes) -> str | None:
    """"pcap", "pcapng" or None, from a file's first 4 bytes."""
    if head[:4] == SHB_BYTES:
        return "pcapng"
    if head[:4] in _PCAP_MAGICS:
        return "pcap"
    return None


def open_capture(source) -> CaptureReader:
    """Open a pcap or pcapng file (path, bytes or binary file object)."""
    if isinstance(source, (str, os.PathLike)):
        with open(source, "rb") as f:
            head = f.read(4)
    else:
        if not isinstance(source, (bytes, bytearray, memoryview)):
            source = source.read()
        head = bytes(source[:4])
    fmt = detect_format(head)
    if fmt == "pcapng":
        return PcapngReader(source)
    if fmt == "pcap":
        return PcapReader(source)
    if not head:
        raise CaptureFileError("the file is empty")
    raise CaptureFileError("not a pcap or pcapng file (unknown format)")


def format_for_path(path: str | os.PathLike) -> str:
    """The format a file name asks for: .pcap/.cap/.dmp mean pcap; anything else pcapng."""
    return "pcap" if Path(path).suffix.lower() in PCAP_EXTENSIONS else "pcapng"


def open_writer(path, interface: InterfaceInfo, *, format: str | None = None):  # noqa: A002
    """A writer for ``path`` holding one described interface. pcapng keeps the interface's
    name, description and filter; pcap only keeps its link type and snaplen."""
    fmt = format or format_for_path(path)
    if fmt == "pcap":
        return PcapWriter(path, interface.link_type, snaplen=interface.snaplen or 262_144)
    writer = PcapngWriter(path, os=interface.os)
    writer.add_interface(interface)
    return writer
