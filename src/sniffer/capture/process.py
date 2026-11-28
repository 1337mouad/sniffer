"""Run ``sniffer dumpcap`` as a child process and keep track of it.

    process = CaptureProcess("Ethernet", "capture.pcapng", capture_filter="tcp")
    process.start()          # returns once the device is open (or raises CaptureProcessError)
    ... PacketStore.follow("capture.pcapng") reads what it writes ...
    process.stop()           # it flushes, reports its final counts and exits

Works with the source tree (``python -m sniffer``) and with the packaged ``sniffer.exe``.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

from sniffer.capture.live import CaptureStats

START_TIMEOUT = 15.0  # seconds to open the device (the first run imports everything)


class CaptureProcessError(Exception):
    pass


def dumpcap_command() -> list[str]:
    """How to start ``sniffer dumpcap`` from here."""
    if getattr(sys, "frozen", False):  # the packaged app: sniffer.exe sits next to us
        here = Path(sys.executable)
        console = here.with_name("sniffer.exe")
        return [str(console if console.exists() else here), "dumpcap"]
    python = Path(sys.executable)
    if python.name.lower() == "pythonw.exe" and python.with_name("python.exe").exists():
        python = python.with_name("python.exe")  # a console Python, for its stdout
    return [str(python), "-m", "sniffer", "--no-plugins", "dumpcap"]


class CaptureProcess:
    def __init__(self, device: str, path: str, *, capture_filter: str = "",
                 snaplen: int | None = None, promiscuous: bool = True,
                 command: list[str] | None = None):
        self.device = device
        self.path = str(path)
        self.capture_filter = capture_filter
        self.snaplen = snaplen
        self.promiscuous = promiscuous
        self.command = command or dumpcap_command()
        self.stats = CaptureStats(0, 0, 0)
        self.packets = 0
        self.error: str | None = None
        self.warning: str | None = None
        self.interface = ""
        self._process: subprocess.Popen | None = None
        self._started = threading.Event()
        self._done = threading.Event()
        self._reader: threading.Thread | None = None

    def arguments(self) -> list[str]:
        args = [*self.command, "-i", self.device, "-w", self.path]
        if self.capture_filter:
            args += ["-f", self.capture_filter]
        if self.snaplen:
            args += ["-s", str(self.snaplen)]
        if not self.promiscuous:
            args.append("--no-promisc")
        return args

    def start(self, timeout: float = START_TIMEOUT) -> None:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)  # no console window flashing
        try:
            self._process = subprocess.Popen(
                self.arguments(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
                bufsize=1, creationflags=flags)
        except OSError as exc:
            raise CaptureProcessError(f"can't start the capture process: {exc}") from exc
        self._reader = threading.Thread(target=self._read, name="capture-process", daemon=True)
        self._reader.start()
        deadline = time.monotonic() + timeout
        while not (self._started.is_set() or self._done.is_set()):  # started, or gave up
            if time.monotonic() > deadline:
                self.kill()
                raise CaptureProcessError("the capture process didn't start in time")
            self._started.wait(0.02)
        if self.error and not self._started.is_set():
            self.wait(5)
            raise CaptureProcessError(self.error)

    def _read(self) -> None:
        process = self._process
        for line in process.stdout:
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if "error" in message:
                self.error = message["error"]
            if message.get("started"):
                self.interface = message.get("interface", "")
                self.warning = message.get("warning")
                self._started.set()
            if "packets" in message:
                self.packets = message["packets"]
                self.stats = CaptureStats(message.get("received", self.packets),
                                          message.get("dropped", 0),
                                          message.get("interface_dropped", 0))
        process.wait()
        if process.returncode and not self.error:
            problem = (process.stderr.read() or "").strip().splitlines()
            self.error = problem[-1] if problem else f"exit status {process.returncode}"
        self._done.set()

    @property
    def running(self) -> bool:
        return self._process is not None and not self._done.is_set()

    @property
    def finished(self) -> bool:
        return self._done.is_set()

    def stop(self, timeout: float = 5.0) -> None:
        """Ask it to finish (it flushes everything first); kill it if it doesn't."""
        if self._process is None or self._done.is_set():
            return
        try:
            self._process.stdin.write("stop\n")
            self._process.stdin.flush()
            self._process.stdin.close()
        except (OSError, ValueError):
            pass
        if not self.wait(timeout):
            self.kill()

    def wait(self, timeout: float | None = None) -> bool:
        return self._done.wait(timeout)

    def kill(self) -> None:
        if self._process is not None and self._process.poll() is None:
            self._process.kill()
        self.wait(5)
