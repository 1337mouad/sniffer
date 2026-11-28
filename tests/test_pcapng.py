"""pcapng: our writer against our reader, plus hand-built blocks straight from the spec."""

import io
import struct

import pytest

from sniffer.core import linktypes
from sniffer.core.frame import Frame
from sniffer.fileio import (
    CaptureFileError,
    InterfaceInfo,
    PcapngReader,
    PcapngWriter,
    PcapReader,
    PcapWriter,
    detect_format,
    format_for_path,
    open_capture,
    open_writer,
)

from packets import TS, ethernet, frame, icmp_echo, ipv4, null, udp

ETH = ethernet(ipv4(udp(1, 2, b"hello"), 17), 0x0800)
LOOP = null(ipv4(icmp_echo(8, 1, 1), 1, src="127.0.0.1", dst="127.0.0.1"))


def loop_frame(**kwargs):
    return frame(LOOP, link_type=linktypes.NULL, **kwargs)


def written(frames, **options) -> bytes:
    buffer = io.BytesIO()
    with PcapngWriter(buffer, **options) as writer:
        for f in frames:
            writer.write(f)
    return buffer.getvalue()


# --- our writer, our reader ----------------------------------------------------------------


def test_roundtrip_two_interfaces_comments_and_nanoseconds():
    buffer = io.BytesIO()
    with PcapngWriter(buffer, os="TestOS", comment="hello file") as writer:
        eth = writer.add_interface(InterfaceInfo(
            linktypes.ETHERNET, 65535, name=r"\Device\NPF_{X}", description="Ethernet",
            filter="udp"))
        loop = writer.add_interface(InterfaceInfo(linktypes.NULL, 262144, description="Loopback"))
        writer.write(frame(ETH, timestamp_ns=TS), eth)
        writer.write(Frame(2, TS + 1, LOOP, len(LOOP), linktypes.NULL,
                           comments=("first ping", "note ✓")), loop)
        writer.write(frame(ETH[:20], timestamp_ns=TS + 5, original_length=len(ETH)), eth)

    with PcapngReader(buffer.getvalue()) as reader:
        frames = list(reader)
        (section,) = reader.sections
        interfaces = reader.interfaces

    assert [f.timestamp_ns for f in frames] == [TS, TS + 1, TS + 5]  # exact to the nanosecond
    assert [f.link_type for f in frames] == [linktypes.ETHERNET, linktypes.NULL, linktypes.ETHERNET]
    assert [f.interface_id for f in frames] == [0, 1, 0]
    assert frames[1].comments == ("first ping", "note ✓")
    assert frames[2].truncated and frames[2].original_length == len(ETH)
    assert (interfaces[0].name, interfaces[0].description, interfaces[0].filter) == (
        r"\Device\NPF_{X}", "Ethernet", "udp")
    assert interfaces[0].snaplen == 65535
    assert interfaces[0].timestamp_units == 10**9
    assert (section.os, section.comments) == ("TestOS", ("hello file",))
    assert section.application.startswith("sniffer ")


def test_microsecond_writer():
    data = written([frame(ETH, timestamp_ns=TS)], nanosecond=False)
    reader = PcapngReader(data)
    (only,) = list(reader)
    assert only.timestamp_ns == TS // 1000 * 1000
    assert reader.interfaces[0].timestamp_units == 10**6  # the default when no if_tsresol


def test_writer_adds_an_interface_per_link_type_on_demand():
    reader = PcapngReader(written([frame(ETH), loop_frame(), frame(ETH)]))
    assert [f.interface_id for f in reader] == [0, 1, 0]
    assert [i.link_type for i in reader.interfaces] == [linktypes.ETHERNET, linktypes.NULL]


def test_writer_returns_where_each_packet_starts():
    buffer = io.BytesIO()
    writer = PcapngWriter(buffer)
    offsets = [writer.write(frame(ETH)), writer.write(loop_frame())]
    writer.close()
    data = buffer.getvalue()
    assert data[offsets[0]:offsets[0] + len(ETH)] == ETH
    assert data[offsets[1]:offsets[1] + len(LOOP)] == LOOP


# --- hand-built blocks (from the spec) ---------------------------------------------------------


def block(order, block_type, body):
    total = 12 + len(body)
    return struct.pack(order + "II", block_type, total) + body + struct.pack(order + "I", total)


def pad(data):
    return data + bytes(-len(data) % 4)


def shb(order):
    return block(order, 0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1))


def idb(order, link_type, snaplen=0, options=b""):
    return block(order, 1, struct.pack(order + "HHI", link_type, 0, snaplen) + options)


def option(order, code, value):
    return struct.pack(order + "HH", code, len(value)) + pad(value)


def end(order):
    return struct.pack(order + "HH", 0, 0)


def epb(order, interface, ticks, data, options=b""):
    header = struct.pack(order + "IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF, len(data),
                         len(data))
    return block(order, 6, header + pad(data) + options)


def test_big_endian_with_binary_resolution_and_offset():
    options = option(">", 9, b"\x8a") + option(">", 14, struct.pack(">q", 1000)) + end(">")
    data = shb(">") + idb(">", 1, 0, options) + epb(">", 0, 1536, ETH)  # 1536 / 2^10 = 1.5 s
    reader = PcapngReader(data)
    (only,) = list(reader)
    assert only.timestamp_ns == 1_001_500_000_000
    assert only.data == ETH
    assert reader.sections[0].byte_order == "big"


def test_epb_comment_option():
    data = shb("<") + idb("<", 1) + epb("<", 0, 0, ETH, option("<", 1, b"look here") + end("<"))
    assert next(iter(PcapngReader(data))).comments == ("look here",)


def test_simple_packet_block_is_cut_to_the_snaplen():
    spb = block("<", 3, struct.pack("<I", len(ETH)) + pad(ETH))
    (only,) = list(PcapngReader(shb("<") + idb("<", 1, 20) + spb))
    assert (only.data, only.original_length) == (ETH[:20], len(ETH))


def test_obsolete_packet_block():
    body = struct.pack("<HHIIII", 0, 0, 0, 2_000_000, len(ETH), len(ETH)) + pad(ETH)
    (only,) = list(PcapngReader(shb("<") + idb("<", 1) + block("<", 2, body)))
    assert only.data == ETH and only.timestamp_ns == 2_000_000_000


def test_unknown_blocks_are_skipped():
    skipped = (block("<", 4, bytes(8)) + block("<", 5, bytes(12))
               + block("<", 0x00000BAD, b"PEN!"))
    data = shb("<") + idb("<", 1) + skipped + epb("<", 0, 0, ETH) + skipped
    assert len(list(PcapngReader(data))) == 1


def test_each_section_starts_its_own_interface_ids():
    data = (shb("<") + idb("<", 1) + epb("<", 0, 1, ETH)
            + shb(">") + idb(">", 0) + epb(">", 0, 2, LOOP))
    reader = PcapngReader(data)
    frames = list(reader)
    assert [f.interface_id for f in frames] == [0, 1]
    assert [f.link_type for f in frames] == [linktypes.ETHERNET, linktypes.NULL]
    assert [s.byte_order for s in reader.sections] == ["little", "big"]


def test_packet_for_an_undefined_interface():
    with pytest.raises(CaptureFileError, match="interface 3, which isn't defined"):
        list(PcapngReader(shb("<") + idb("<", 1) + epb("<", 3, 0, ETH)))


def test_damaged_files():
    good = shb("<") + idb("<", 1) + epb("<", 0, 0, ETH)
    mismatched = good[:-4] + struct.pack("<I", 999)
    with pytest.raises(CaptureFileError, match="damaged"):
        list(PcapngReader(mismatched))
    reader = PcapngReader(good + epb("<", 0, 0, ETH)[:-3])
    packets = iter(reader)
    assert next(packets).data == ETH  # the complete packet still comes through
    with pytest.raises(CaptureFileError, match="cut short in the middle of a block"):
        next(packets)
    odd_length = good + struct.pack("<III", 6, 13, 13) + bytes(4)
    with pytest.raises(CaptureFileError, match="bad block length 13"):
        list(PcapngReader(odd_length))


def test_not_pcapng():
    with pytest.raises(CaptureFileError, match="must start with a section header"):
        PcapngReader(b"abcd" * 8)
    bad_magic = block("<", 0x0A0D0D0A, struct.pack("<IHHq", 0x12345678, 1, 0, -1))
    with pytest.raises(CaptureFileError, match="byte-order magic"):
        PcapngReader(bad_magic)
    version_2 = block("<", 0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 2, 0, -1))
    with pytest.raises(CaptureFileError, match="unsupported pcapng version 2.0"):
        list(PcapngReader(version_2))


# --- format detection and choosing a writer ------------------------------------------------


def test_open_capture_detects_the_format(tmp_path):
    ng, classic, junk, empty = (tmp_path / n for n in ("a.pcapng", "b.pcap", "c.txt", "d.pcap"))
    ng.write_bytes(written([frame(ETH)]))
    with PcapWriter(classic, linktypes.ETHERNET) as writer:
        writer.write(frame(ETH))
    junk.write_text("not a capture")
    empty.write_bytes(b"")
    with open_capture(ng) as reader:
        assert isinstance(reader, PcapngReader) and len(list(reader)) == 1
    with open_capture(classic) as reader:
        assert isinstance(reader, PcapReader) and len(list(reader)) == 1
    with pytest.raises(CaptureFileError, match="not a pcap or pcapng file"):
        open_capture(junk)
    with pytest.raises(CaptureFileError, match="empty"):
        open_capture(empty)


def test_detect_format_and_format_for_path():
    assert detect_format(b"\x0a\x0d\x0d\x0a") == "pcapng"
    assert detect_format(b"\xd4\xc3\xb2\xa1") == "pcap"
    assert detect_format(b"\xa1\xb2\x3c\x4d") == "pcap"  # big-endian, nanoseconds
    assert detect_format(b"PK\x03\x04") is None
    assert [format_for_path(p) for p in ("x.pcap", "X.CAP", "x.pcapng", "x", "x.bin")] == [
        "pcap", "pcap", "pcapng", "pcapng", "pcapng"]


def test_open_writer_picks_the_format_from_the_name(tmp_path):
    info = InterfaceInfo(linktypes.ETHERNET, 1500, name="eth0", description="Ethernet",
                         filter="tcp")
    for name, kind in (("x.pcap", PcapWriter), ("x.pcapng", PcapngWriter), ("x.bin", PcapngWriter)):
        with open_writer(tmp_path / name, info) as writer:
            assert isinstance(writer, kind)
            writer.write(frame(ETH))
    with open_capture(tmp_path / "x.pcapng") as reader:
        list(reader)
        described = reader.interfaces[0]
        assert (described.description, described.filter) == ("Ethernet", "tcp")
    with open_capture(tmp_path / "x.pcap") as reader:
        assert reader.interfaces[0].snaplen == 1500
