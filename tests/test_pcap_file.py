import io
import struct

import pytest

from sniffer.core import linktypes
from sniffer.fileio import CaptureFileError
from sniffer.fileio.pcap import MAGIC_MICROSECONDS, PcapReader, PcapWriter

from packets import TS, ethernet, frame, ipv4, udp


def sample_frames():
    data = ethernet(ipv4(udp(5353, 5353, b"hello"), 17), 0x0800)
    return [
        frame(data, number=1, timestamp_ns=TS),
        frame(data[:20], number=2, timestamp_ns=TS + 1_500_000_000, original_length=len(data)),
    ]


def test_roundtrip_microseconds_truncates_nanoseconds(tmp_path):
    path = tmp_path / "out.pcap"
    with PcapWriter(path, linktypes.ETHERNET) as writer:
        for f in sample_frames():
            writer.write(f)
    assert writer.count == 2

    with PcapReader(path) as reader:
        assert (reader.link_type, reader.nanosecond, reader.version) == (1, False, (2, 4))
        frames = list(reader)

    original = sample_frames()
    assert [f.data for f in frames] == [f.data for f in original]
    assert [f.original_length for f in frames] == [f.original_length for f in original]
    assert frames[0].timestamp_ns == TS // 1000 * 1000  # microsecond resolution
    assert frames[1].truncated and frames[1].captured_length == 20
    assert [f.number for f in frames] == [1, 2]


def test_roundtrip_nanoseconds_is_exact(tmp_path):
    path = tmp_path / "out.pcap"
    with PcapWriter(path, linktypes.ETHERNET, nanosecond=True) as writer:
        writer.write(sample_frames()[0])
    with PcapReader(path) as reader:
        assert reader.nanosecond
        assert next(iter(reader)).timestamp_ns == TS


def test_reads_big_endian_files():
    data = b"\x01\x02\x03\x04"
    blob = struct.pack(">IHHiIII", MAGIC_MICROSECONDS, 2, 4, 0, 0, 65535, 101)
    blob += struct.pack(">IIII", 1_700_000_000, 250_000, 4, 4) + data
    with PcapReader(io.BytesIO(blob)) as reader:
        assert reader.byte_order == "big"
        (only,) = list(reader)
    assert only.data == data
    assert only.link_type == linktypes.RAW
    assert only.timestamp_ns == 1_700_000_000_250_000_000


def test_link_type_ignores_fcs_bits():
    blob = struct.pack("<IHHiIII", MAGIC_MICROSECONDS, 2, 4, 0, 0, 65535, 0x14000001)
    assert PcapReader(io.BytesIO(blob)).link_type == linktypes.ETHERNET


def test_pcapng_is_recognised():
    with pytest.raises(CaptureFileError, match="pcapng"):
        PcapReader(io.BytesIO(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24))


def test_garbage_is_rejected():
    with pytest.raises(CaptureFileError, match="not a pcap file"):
        PcapReader(io.BytesIO(b"PK\x03\x04 definitely a zip file"))
    with pytest.raises(CaptureFileError, match="too short"):
        PcapReader(io.BytesIO(b"\xd4"))


def test_truncated_file_yields_complete_packets_then_fails():
    buffer = io.BytesIO()
    with PcapWriter(buffer, linktypes.ETHERNET) as writer:
        for f in sample_frames():
            writer.write(f)
    cut = buffer.getvalue()[:-5]

    reader = PcapReader(io.BytesIO(cut))
    packets = iter(reader)
    assert next(packets).number == 1
    with pytest.raises(CaptureFileError, match="cut short in the middle of packet 2"):
        next(packets)


def test_absurd_record_length_is_reported_as_corrupt():
    blob = struct.pack("<IHHiIII", MAGIC_MICROSECONDS, 2, 4, 0, 0, 65535, 1)
    blob += struct.pack("<IIII", 0, 0, 0x7FFFFFFF, 0x7FFFFFFF)
    with pytest.raises(CaptureFileError, match="probably corrupt"):
        list(PcapReader(io.BytesIO(blob)))


def test_writer_refuses_mixed_link_types():
    with PcapWriter(io.BytesIO(), linktypes.ETHERNET) as writer, pytest.raises(ValueError):
        writer.write(frame(b"\x45" + b"\x00" * 19, link_type=linktypes.RAW))
