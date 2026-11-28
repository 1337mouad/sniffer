"""Capturing in a separate process: the pcapng tail reader, a store that follows a growing
file, the dumpcap command and the client that runs it."""

import io
import json
import socket
import sys
import time

import pytest

from sniffer import cli
from sniffer.capture import dumpcap
from sniffer.capture.process import CaptureProcess, CaptureProcessError, dumpcap_command
from sniffer.core.store import PacketStore
from sniffer.fileio import CaptureFileError, InterfaceInfo, PcapngTail, PcapngWriter

from loopback import loopback_interface, needs_npcap
from packets import TS, ethernet, frame, ipv4, udp


def packet(i: int):
    data = ethernet(ipv4(udp(5000, 6000 + i, bytes(i % 50)), 17), 0x0800)
    return frame(data, number=i + 1, timestamp_ns=TS + i * 1000)


def pcapng_bytes(count: int) -> bytes:
    out = io.BytesIO()
    writer = PcapngWriter(out)
    writer.add_interface(InterfaceInfo(1, 65535, name="eth0"))
    for i in range(count):
        writer.write(packet(i), 0)
    writer.flush()
    return out.getvalue()


# --- following a file that's still being written ------------------------------------------------


def test_tail_reads_only_finished_blocks(tmp_path):
    whole = pcapng_bytes(5)
    path = tmp_path / "growing.pcapng"
    path.write_bytes(b"")
    tail = PcapngTail(path)
    seen = []
    with open(path, "ab") as out:
        for start in range(0, len(whole), 37):  # written in odd-sized pieces
            out.write(whole[start : start + 37])
            out.flush()
            seen += tail.poll()
    tail.close()
    assert len(seen) == 5
    assert [r.captured_length for r in seen] == [len(packet(i).data) for i in range(5)]
    assert tail.offset == len(whole)
    assert tail.interfaces[0].name == "eth0"
    data = path.read_bytes()
    assert data[seen[2].data_offset : seen[2].data_offset + seen[2].captured_length] == \
        packet(2).data


def test_tail_rejects_other_files(tmp_path):
    path = tmp_path / "x.pcapng"
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + bytes(40))  # a pcap header
    tail = PcapngTail(path)
    with pytest.raises(CaptureFileError):
        tail.poll()
    tail.close()


def test_store_follows_a_growing_file(tmp_path):
    whole = pcapng_bytes(10)
    path = tmp_path / "live.pcapng"
    cut = len(pcapng_bytes(4)) + 10  # 4 packets and part of the 5th
    path.write_bytes(whole[:cut])
    store = PacketStore.follow(path, temporary=True)
    assert store.following and len(store) == 4
    assert store.dissect(3).value("udp.dstport") == 6003
    with open(path, "ab") as out:
        out.write(whole[cut:])
    assert store.refresh() == 6
    assert len(store) == 10 and store.row(9).number == 10
    with pytest.raises(CaptureFileError):
        store.append(packet(11))  # someone else writes this file
    store.close()
    assert not path.exists()


# --- the capture process -------------------------------------------------------------------------

FAKE_DUMPCAP = r'''
import json, sys, time
sys.path.insert(0, sys.argv[1])
args = sys.argv[2:]
path = args[args.index("-w") + 1]
if "bad" in args:
    print(json.dumps({"error": "no such device 'bad'"}), flush=True)
    sys.exit(1)
from packets_writer import write
print(json.dumps({"started": True, "interface": "Fake", "warning": None}), flush=True)
count = write(path)
print(json.dumps({"packets": count, "received": count, "dropped": 2}), flush=True)
sys.stdin.readline()  # waits for "stop"
print(json.dumps({"packets": count, "dropped": 2, "done": True}), flush=True)
'''

WRITER = r'''
import io
from sniffer.fileio import InterfaceInfo, PcapngWriter
from sniffer.core.frame import Frame

def write(path):
    with open(path, "wb") as out:
        writer = PcapngWriter(out)
        writer.add_interface(InterfaceInfo(1, 65535, name="fake"))
        for i in range(3):
            writer.write(Frame(i + 1, 1700000000000000000 + i, bytes(60), 60, 1), 0)
        writer.flush()
    return 3
'''


@pytest.fixture
def fake_command(tmp_path):
    (tmp_path / "fake_dumpcap.py").write_text(FAKE_DUMPCAP, encoding="utf-8")
    (tmp_path / "packets_writer.py").write_text(WRITER, encoding="utf-8")
    return [sys.executable, str(tmp_path / "fake_dumpcap.py"), str(tmp_path)]


def test_process_start_stats_stop(tmp_path, fake_command):
    path = tmp_path / "cap.pcapng"
    process = CaptureProcess("Fake", path, capture_filter="udp", command=fake_command)
    assert process.arguments()[-4:] == ["-w", str(path), "-f", "udp"]
    process.start()
    assert process.interface == "Fake" and process.running
    deadline = time.monotonic() + 5
    while process.packets < 3 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert process.stats.dropped == 2
    store = PacketStore.follow(path, temporary=False)
    assert len(store) == 3
    process.stop()
    assert process.finished and process.error is None
    store.close()


def test_process_errors_are_reported(tmp_path, fake_command):
    process = CaptureProcess("bad", tmp_path / "x.pcapng", command=fake_command)
    with pytest.raises(CaptureProcessError, match="no such device 'bad'"):
        process.start()


def test_dumpcap_command_from_source():
    command = dumpcap_command()
    assert command[-3:] == ["sniffer", "--no-plugins", "dumpcap"]
    assert command[0].lower().endswith("python.exe") or "python" in command[0].lower()


def test_dumpcap_stops_when_stdin_closes():
    stopped = []
    thread = dumpcap.watch_stdin(lambda: stopped.append(1), io.StringIO("noise\n"))
    thread.join(2)
    assert stopped == [1]
    stopped.clear()
    thread = dumpcap.watch_stdin(lambda: stopped.append(1), io.StringIO("stop\nlater\n"))
    thread.join(2)
    assert stopped == [1]


@needs_npcap[0]
@needs_npcap[1]
def test_dumpcap_unknown_device(tmp_path, capsys):
    code = cli.main(["dumpcap", "-i", "no-such-adapter", "-w", str(tmp_path / "x.pcapng")])
    message = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 1 and "no-such-adapter" in message["error"]


@needs_npcap[0]
@needs_npcap[1]
def test_real_dumpcap_on_loopback(tmp_path):
    loop = loopback_interface()
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 0))
    port = receiver.getsockname()[1]
    path = tmp_path / "real.pcapng"
    process = CaptureProcess(loop.name, path, capture_filter=f"udp port {port}")
    process.start()
    store = PacketStore.follow(path, temporary=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        for i in range(50):
            sender.sendto(b"phase9-%d" % i, ("127.0.0.1", port))
    deadline = time.monotonic() + 5
    while len(store) < 50 and time.monotonic() < deadline:  # flushed within ~50 ms
        time.sleep(0.05)
        store.refresh()
    seen_live = len(store)
    process.stop()
    store.refresh()
    receiver.close()
    assert seen_live == 50
    assert len(store) == 50 and process.packets == 50 and process.error is None
    assert store.dissect(0).value("udp.dstport") == port
    store.close()


def test_tail_reads_past_its_chunk_size(tmp_path, monkeypatch):
    monkeypatch.setattr(PcapngTail, "CHUNK", 256)  # smaller than one poll's data, and a block
    path = tmp_path / "big.pcapng"
    path.write_bytes(pcapng_bytes(40))
    tail = PcapngTail(path)
    assert len(tail.poll()) == 40
    tail.close()
