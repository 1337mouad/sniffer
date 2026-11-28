"""Stopping a running `sniffer capture` from the keyboard must save the file and print stats."""

import os
import signal
import subprocess
import sys

import pytest

from sniffer.fileio.pcap import PcapReader

from loopback import loopback_interface, needs_npcap

pytestmark = [
    *needs_npcap,
    pytest.mark.skipif(sys.platform != "win32", reason="Ctrl+Break is Windows-only"),
]


def test_ctrl_break_stops_capture_cleanly(tmp_path):
    path = tmp_path / "stopped.pcap"
    loop = loopback_interface()
    proc = subprocess.Popen(
        [sys.executable, "-m", "sniffer", "capture", "-i", str(loop.index),
         "-f", "udp port 9 and host 127.0.0.254", "-w", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,  # so the signal only hits the child
    )
    try:
        first_line = proc.stderr.readline()
        assert "Capturing on" in first_line, first_line
        os.kill(proc.pid, signal.CTRL_BREAK_EVENT)
        _, rest = proc.communicate(timeout=15)
    finally:
        if proc.poll() is None:
            proc.kill()

    assert proc.returncode == 0, rest
    assert "0 packets captured, 0 dropped by Npcap, saved to" in rest
    with PcapReader(path) as reader:
        assert list(reader) == []
