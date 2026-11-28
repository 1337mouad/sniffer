"""The packet store: indexing files, live spill files, rows, exports."""

import os
import threading

import pytest

from sniffer.core import linktypes
from sniffer.core.frame import Frame
from sniffer.core.store import PacketStore
from sniffer.fileio import CaptureFileError, InterfaceInfo, PcapngWriter, PcapReader, PcapWriter

from packets import (
    TS,
    arp,
    dns_message,
    dns_question,
    ethernet,
    frame,
    icmp_echo,
    ipv4,
    null,
    tcp,
    udp,
)

MS = 1_000_000


def packet(i: int) -> bytes:
    kind = i % 3
    if kind == 0:
        return ethernet(ipv4(udp(50000 + i, 53, dns_message(i, 0x0100, [
            dns_question(f"host{i}.example.com", 1)])), 17), 0x0800)
    if kind == 1:
        return ethernet(ipv4(tcp(443, 50000 + i, 0x10, bytes(i % 50)), 6), 0x0800)
    return ethernet(arp(1, "02:00:00:00:00:01", "10.0.0.1", "00:00:00:00:00:00", "10.0.0.2"),
                    0x0806)


def make_capture(path, count: int, *, pcap: bool = False) -> list[bytes]:
    packets = [packet(i) for i in range(count)]
    writer = PcapWriter(path, linktypes.ETHERNET) if pcap else PcapngWriter(path)
    with writer:
        for i, data in enumerate(packets):
            writer.write(frame(data, number=i + 1, timestamp_ns=TS + i * MS))
    return packets


@pytest.mark.parametrize("pcap", [False, True], ids=["pcapng", "pcap"])
def test_open_indexes_the_file_and_reads_packets_on_demand(tmp_path, pcap):
    path = tmp_path / ("x.pcap" if pcap else "x.pcapng")
    packets = make_capture(path, 500, pcap=pcap)
    with PacketStore.open(path) as store:
        assert len(store) == 500
        assert store.format == ("pcap" if pcap else "pcapng")
        assert store.index_memory() == 500 * 28  # 28 bytes per packet, whatever their size
        f = store.frame(250)
        assert (f.number, f.data, f.link_type) == (251, packets[250], linktypes.ETHERNET)
        assert store.row(0).protocol == "DNS"
        assert store.row(0).info == "Standard query 0x0000 A host0.example.com"
        assert store.row(2).protocol == "ARP"
        d = store.dissect(10)
        assert d.relative_ns == 10 * MS
        assert d.value("frame.time_delta") == MS
        first = TS // 1000 * 1000 if pcap else TS  # .pcap keeps microseconds
        assert (store.first_timestamp_ns, store.last_timestamp_ns) == (first, first + 499 * MS)
        assert store.bytes_on_wire == sum(map(len, packets))
        assert store.warning is None


def test_rows_are_cached_but_bounded(tmp_path):
    make_capture(tmp_path / "x.pcapng", 100)
    with PacketStore.open(tmp_path / "x.pcapng", row_cache=10) as store:
        first = store.row(0)
        assert store.row(0) is first  # served from the cache
        for i in range(100):
            store.row(i)
        assert len(store._rows) == 10
        assert store.row(0) == first  # evicted, recomputed, same answer


def test_a_damaged_file_opens_with_a_warning(tmp_path):
    path = tmp_path / "cut.pcapng"
    make_capture(path, 20)
    path.write_bytes(path.read_bytes()[:-10])
    with PacketStore.open(path) as store:
        assert len(store) == 19
        assert "cut short" in store.warning and "19 packets" in store.warning


def test_index_errors(tmp_path):
    make_capture(tmp_path / "x.pcapng", 3)
    with PacketStore.open(tmp_path / "x.pcapng") as store:
        with pytest.raises(IndexError):
            store.frame(3)
        with pytest.raises(IndexError):
            store.frame(-1)


def test_opened_files_are_read_only(tmp_path):
    make_capture(tmp_path / "x.pcapng", 1)
    with PacketStore.open(tmp_path / "x.pcapng") as store, pytest.raises(CaptureFileError):
        store.append(frame(packet(0)))


# --- live ---------------------------------------------------------------------------------


def live_store(tmp_path):
    return PacketStore.live([InterfaceInfo(linktypes.ETHERNET, 262144, name="Ethernet")],
                            directory=tmp_path)


def test_live_store_spills_to_a_temp_file_and_cleans_up(tmp_path):
    store = live_store(tmp_path)
    spill = store.path
    assert os.path.exists(spill) and store.temporary
    packets = [packet(i) for i in range(50)]
    for i, data in enumerate(packets):
        assert store.append(frame(data, timestamp_ns=TS + i * MS)) == i
    assert store.frame(49).data == packets[49]  # read back from the file, not memory
    assert store.row(3).protocol == "DNS"
    assert store.file_size > sum(map(len, packets))

    assert store.export(tmp_path / "saved.pcapng") == 50
    store.close()
    assert not os.path.exists(spill)
    with PacketStore.open(tmp_path / "saved.pcapng") as saved:
        assert len(saved) == 50
        assert saved.interfaces[0].name == "Ethernet"
        assert saved.frame(7).data == packets[7]


def test_live_store_can_be_read_while_another_thread_appends(tmp_path):
    packets = [packet(i) for i in range(2000)]
    with live_store(tmp_path) as store:
        def capture():
            for i, data in enumerate(packets):
                store.append(frame(data, timestamp_ns=TS + i))

        writer = threading.Thread(target=capture)
        writer.start()
        checked = 0
        while writer.is_alive() or checked < len(store):
            available = len(store)
            for i in range(checked, available):
                assert store.frame(i).data == packets[i]
            checked = available
        writer.join()
        assert checked == 2000


def test_comments_survive_the_spill_file(tmp_path):
    with live_store(tmp_path) as store:
        store.append(Frame(1, TS, packet(0), len(packet(0)), linktypes.ETHERNET,
                           comments=("suspicious",)))
        assert store.frame(0).comments == ("suspicious",)
        d = store.dissect(0)
        assert d.tree.children[0].text == "Packet comments"
        assert d.value("frame.comment") == "suspicious"


def test_other_link_types_get_their_own_interface(tmp_path):
    with live_store(tmp_path) as store:
        store.append(frame(packet(0)))
        store.append(frame(null(ipv4(icmp_echo(8, 1, 1), 1)), link_type=linktypes.NULL))
        assert [i.link_type for i in store.interfaces] == [linktypes.ETHERNET, linktypes.NULL]
        assert store.frame(1).link_type == linktypes.NULL
        assert store.row(1).protocol == "ICMP"


# --- export ---------------------------------------------------------------------------------


def test_export_a_subset_as_pcap(tmp_path):
    packets = make_capture(tmp_path / "x.pcapng", 10)
    with PacketStore.open(tmp_path / "x.pcapng") as store:
        assert store.export(tmp_path / "some.pcap", [0, 2, 4]) == 3
    with PcapReader(tmp_path / "some.pcap") as reader:
        assert [f.data for f in reader] == [packets[0], packets[2], packets[4]]


def test_export_mixed_link_types_needs_pcapng(tmp_path):
    with live_store(tmp_path) as store:
        store.append(frame(packet(0)))
        store.append(frame(null(ipv4(icmp_echo(8, 1, 1), 1)), link_type=linktypes.NULL))
        with pytest.raises(CaptureFileError, match="save as .pcapng"):
            store.export(tmp_path / "mixed.pcap")
        assert store.export(tmp_path / "mixed.pcapng") == 2


def test_export_refuses_to_overwrite_the_open_file(tmp_path):
    make_capture(tmp_path / "x.pcapng", 2)
    with PacketStore.open(tmp_path / "x.pcapng") as store, pytest.raises(
            CaptureFileError, match="different file"):
        store.export(tmp_path / "x.pcapng")
