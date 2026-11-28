"""Runs a live capture on its own thread, appending every packet to a PacketStore.

The GUI never touches the capture handle while this runs; it polls the store's
length to add rows, reads ``stats`` for the drop counter, and calls ``stop()``.
"""

from __future__ import annotations

import time

from PySide6.QtCore import QObject, QThread, QTimer, Signal

from sniffer.capture import npcap
from sniffer.capture.live import CaptureStats, LiveCapture
from sniffer.core.store import PacketStore

STATS_INTERVAL = 0.5  # seconds between drop-counter updates


class CaptureWorker(QThread):
    failed = Signal(str)

    def __init__(self, capture: LiveCapture, store: PacketStore, parent=None):
        super().__init__(parent)
        self.capture = capture
        self.store = store
        self.stats = CaptureStats(0, 0, 0)  # replaced as a whole, so reading it is safe
        self.error: str | None = None

    def run(self) -> None:
        last = time.monotonic()
        try:
            for frame in self.capture.frames():
                self.store.append(frame)
                if time.monotonic() - last >= STATS_INTERVAL:
                    self.stats = self.capture.stats()
                    last = time.monotonic()
            self.stats = self.capture.stats()
        except npcap.PcapError as exc:
            self.error = str(exc)
            self.failed.emit(self.error)

    def stop(self) -> None:
        """Ask the capture to end; it does within one read timeout (100 ms)."""
        self.capture.stop()


class ProcessCaptureWorker(QObject):
    """The same interface as CaptureWorker, for a capture running in its own process
    (``sniffer dumpcap``): the store follows the file the process writes."""

    failed = Signal(str)
    finished = Signal()

    def __init__(self, process, store: PacketStore, parent=None):
        super().__init__(parent)
        self.process = process
        self.store = store
        self.capture = self  # the window calls capture.close(); nothing to close here
        self.stats = CaptureStats(0, 0, 0)
        self.error: str | None = None
        self._timer = QTimer(self)
        self._timer.setInterval(200)
        self._timer.timeout.connect(self._poll)

    def start(self) -> None:
        self._timer.start()

    def _poll(self) -> None:
        self.stats = self.process.stats
        if not self.process.finished:
            return
        self._timer.stop()
        self.store.refresh()
        if self.process.error:
            self.error = self.process.error
            self.failed.emit(self.error)
        self.finished.emit()

    def stop(self) -> None:
        self.process.stop()
        self.stats = self.process.stats
        self.store.refresh()  # the last packets it flushed

    def wait(self, milliseconds: int) -> bool:
        return self.process.wait(milliseconds / 1000)

    def isFinished(self) -> bool:  # noqa: N802 - like QThread's
        return self.process.finished

    def close(self) -> None:
        pass
