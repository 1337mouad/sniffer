"""``sniffer dumpcap``: capture to a pcapng file and nothing else, in its own process.

Like Wireshark's dumpcap, it doesn't dissect: it reads packets from Npcap, writes them,
and flushes at least every 50 ms, so a window that follows the file sees packets almost at
once. Because it's a separate process, it has a CPU core to itself, and a busy window
(filtering a big capture, say) can't make it drop packets.

It talks over its standard streams:

* stdout: one JSON object per line: ``{"started": ...}`` once the device is open,
  ``{"packets": n, "dropped": d, ...}`` twice a second, ``{"done": true, ...}`` at the end,
  or ``{"error": "..."}``.
* stdin: a line ``stop`` (or the stream closing, e.g. the window went away) ends it.
"""

from __future__ import annotations

import json
import platform
import sys
import threading
import time
from collections.abc import Callable

from sniffer.capture import interfaces, npcap
from sniffer.capture.live import CaptureOptions, LiveCapture
from sniffer.fileio import InterfaceInfo, PcapngWriter

FLUSH_INTERVAL = 0.05
STATUS_INTERVAL = 0.5


def emit(message: dict, out=None) -> None:
    out = out or sys.stdout
    out.write(json.dumps(message) + "\n")
    out.flush()


def watch_stdin(stop: Callable[[], None], stream=None) -> threading.Thread:
    """Call ``stop`` when a ``stop`` line arrives or stdin closes."""
    stream = stream or sys.stdin

    def run() -> None:
        try:
            for line in stream:
                if line.strip().lower() == "stop":
                    break
        except (OSError, ValueError):
            pass
        stop()

    thread = threading.Thread(target=run, name="dumpcap-stdin", daemon=True)
    thread.start()
    return thread


def run(device: str, path: str, *, capture_filter: str = "", snaplen: int = 262_144,
        promiscuous: bool = True, out=None, stdin=None, lib=None) -> int:
    """Capture until told to stop. Returns the exit status (0 = fine)."""
    try:
        lib = lib or npcap.load()
        found = interfaces.list_interfaces(lib)
        iface = interfaces.find_interface(device, found)
        netmask = iface.ipv4_netmask
        capture = LiveCapture(
            iface.name, CaptureOptions(snaplen=snaplen, promiscuous=promiscuous,
                                       capture_filter=capture_filter),
            netmask=npcap.PCAP_NETMASK_UNKNOWN if netmask is None else netmask, lib=lib)
    except (npcap.PcapError, LookupError) as exc:
        emit({"error": str(exc)}, out)
        return 1
    with capture:
        try:
            output = open(path, "wb")  # noqa: SIM115 - closed below
        except OSError as exc:
            emit({"error": f"cannot write {path}: {exc}"}, out)
            return 1
        with output:
            writer = PcapngWriter(output, os=f"{platform.system()} {platform.release()}")
            writer.add_interface(InterfaceInfo(
                capture.link_type, capture.snaplen, name=iface.name,
                description=iface.display_name, filter=capture_filter))
            writer.flush()
            emit({"started": True, "interface": iface.display_name,
                  "link_type": capture.link_type, "warning": capture.warning}, out)
            watch_stdin(capture.stop, stdin)
            return _loop(capture, writer, out)


def _loop(capture: LiveCapture, writer: PcapngWriter, out) -> int:
    count = 0
    last_flush = last_status = time.monotonic()
    pending = False
    error = None
    try:
        for frame in capture.frames(idle=True):
            now = time.monotonic()
            if frame is not None:
                writer.write(frame, 0)
                count += 1
                pending = True
            if pending and (frame is None or now - last_flush >= FLUSH_INTERVAL):
                writer.flush()
                last_flush, pending = now, False
            if now - last_status >= STATUS_INTERVAL:
                emit(_status(capture, count), out)
                last_status = now
    except npcap.PcapError as exc:
        error = str(exc)
    writer.flush()
    final = _status(capture, count)
    final["done"] = True
    if error:
        final["error"] = error
    emit(final, out)
    return 1 if error else 0


def _status(capture: LiveCapture, count: int) -> dict:
    try:
        stats = capture.stats()
        return {"packets": count, "received": stats.received, "dropped": stats.dropped,
                "interface_dropped": stats.interface_dropped}
    except npcap.PcapError:
        return {"packets": count}
