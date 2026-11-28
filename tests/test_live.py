"""End-to-end capture tests on Npcap's loopback adapter (skipped without Npcap)."""

import socket
import threading
import time

import pytest

from sniffer.analysis.follow import follow
from sniffer.capture.live import CaptureFilterError, CaptureOptions, LiveCapture
from sniffer.core import linktypes
from sniffer.core.engine import dissect
from sniffer.core.store import PacketStore
from sniffer.fileio import InterfaceInfo

from loopback import UdpTraffic, loopback_interface, needs_npcap

pytestmark = needs_npcap

# A filter that matches nothing on a quiet loopback but is still valid BPF.
QUIET_FILTER = "udp port 9 and host 127.0.0.254"


def test_captures_udp_sent_over_loopback():
    device = loopback_interface().name
    with UdpTraffic() as traffic:
        options = CaptureOptions(capture_filter=f"udp port {traffic.port}")
        with LiveCapture(device, options) as capture:
            frames = list(capture.frames(count=3, duration=10))
            stats = capture.stats()

    assert len(frames) == 3, "no loopback packets arrived within 10 s"
    assert [f.number for f in frames] == [1, 2, 3]
    assert capture.link_type == linktypes.NULL
    assert stats.received >= 3
    for f in frames:
        assert UdpTraffic.PAYLOAD in f.data
        d = dissect(f)
        c = d.columns
        assert (c.source, c.destination, c.protocol) == ("127.0.0.1", "127.0.0.1", "UDP")
        assert f"→ {traffic.port} Len={len(UdpTraffic.PAYLOAD)}" in c.info
        assert d.protocols == "frame:null:ip:udp:data"
        assert d.value("udp.dstport") == traffic.port
        assert not d.experts
        assert abs(f.timestamp - time.time()) < 60
    assert frames[0].timestamp_ns <= frames[1].timestamp_ns <= frames[2].timestamp_ns


def test_invalid_capture_filter_is_explained():
    with pytest.raises(CaptureFilterError, match="invalid capture filter 'tcp prot 80'"):
        LiveCapture(loopback_interface().name, CaptureOptions(capture_filter="tcp prot 80"))


def test_duration_ends_an_idle_capture():
    options = CaptureOptions(capture_filter=QUIET_FILTER)
    with LiveCapture(loopback_interface().name, options) as capture:
        started = time.monotonic()
        assert list(capture.frames(duration=0.5)) == []
        elapsed = time.monotonic() - started
    assert 0.5 <= elapsed < 3


def test_stop_from_another_thread_ends_the_capture():
    options = CaptureOptions(capture_filter=QUIET_FILTER)
    with LiveCapture(loopback_interface().name, options) as capture:
        threading.Timer(0.3, capture.stop).start()
        started = time.monotonic()
        assert list(capture.frames()) == []
        assert time.monotonic() - started < 3


def test_live_tcp_conversation_is_analyzed_and_followed(tmp_path):
    """A real TCP exchange over loopback: clean analysis, and Follow Stream gets both sides."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        conn, _ = server.accept()
        with conn:
            conn.sendall(b"pong:" + conn.recv(1024))

    loop = loopback_interface()
    capture = LiveCapture(loop.name, CaptureOptions(capture_filter=f"tcp port {port}"))
    store = PacketStore.live([InterfaceInfo(capture.link_type, capture.snaplen)],
                             directory=tmp_path)

    def collect():
        for f in capture.frames(duration=15):
            store.append(f)

    collector = threading.Thread(target=collect)
    collector.start()
    responder = threading.Thread(target=serve)
    responder.start()
    with socket.create_connection(("127.0.0.1", port)) as client:
        client.sendall(b"hello sniffer")
        reply = b""
        while len(reply) < 18:
            reply += client.recv(1024)
    responder.join()
    server.close()
    deadline = time.monotonic() + 5
    while len(store) < 8 and time.monotonic() < deadline:  # wait for the FIN/ACKs
        time.sleep(0.05)
    capture.stop()
    collector.join()
    capture.close()

    try:
        assert reply == b"pong:hello sniffer"
        stream = follow(store, "tcp", 0)
        assert stream.data(0) == b"hello sniffer"
        assert stream.data(1) == b"pong:hello sniffer"
        first = store.dissect(0)
        assert first.value("tcp.flags.syn") is True and first.value("tcp.seq") == 0
        for i in range(len(store)):
            d = store.dissect(i)
            assert d.value("tcp.stream") == 0
            assert d.find("tcp.analysis.flags") is None, d.columns.info  # nothing unusual
    finally:
        store.close()


def test_unknown_device_fails_cleanly():
    with pytest.raises(Exception, match=r"(?i)no such device|failed|error|not"):
        LiveCapture(r"\Device\NPF_{00000000-0000-0000-0000-000000000000}")
