"""Keeps the packet list in step with the store and the display filter.

Without a filter it only adds rows for packets the store gained (live capture).
With one, it dissects the packets it hasn't checked yet in short slices on the GUI
thread (30 ms of work, then the event loop runs), so filtering a big file shows
progress and the window never freezes. The same loop then keeps following a live
capture, so new packets that match appear as they arrive.
"""

from __future__ import annotations

import time
from array import array

from PySide6.QtCore import QObject, QTimer, Signal

from sniffer.filter import DisplayFilter
from sniffer.ui.packet_list import PacketListModel


class DisplayUpdater(QObject):
    progress = Signal(int, int)  # packets checked, packets in the store
    caughtUp = Signal()  # a filter pass reached the end  # noqa: N815
    rowsAdded = Signal()  # noqa: N815
    analysisProgress = Signal(int, int)  # packets analyzed in order, packets in the store  # noqa: N815

    def __init__(self, model: PacketListModel, parent=None, *, slice_ms: int = 30,
                 idle_ms: int = 100):
        super().__init__(parent)
        self.model = model
        self.filter: DisplayFilter | None = None
        self.checked = 0  # packets already tested against the filter
        self.busy = False  # a filter pass is still catching up
        self._slice = slice_ms / 1000
        self._idle_ms = idle_ms
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.tick)

    def start(self) -> None:
        self._timer.start(0)

    def stop(self) -> None:
        self._timer.stop()

    def set_filter(self, display_filter: DisplayFilter | None) -> None:
        self.filter = display_filter
        self.checked = 0
        self.busy = display_filter is not None
        if display_filter is None:
            self.model.show_all()
            self.rowsAdded.emit()
        else:
            self.model.start_filtered()
        self._timer.start(0)

    def reset(self) -> None:
        """The store changed (new capture or file): start over with the same filter."""
        self.set_filter(self.filter)

    def tick(self) -> None:
        store = self.model.store
        if store is None:
            self._timer.start(self._idle_ms)
            return
        if store.following:  # a capture process writes the file: pick up its new packets
            store.refresh()
        if self.filter is None:
            if self.model.sync():
                self.rowsAdded.emit()
            # Keep the in-order analysis (TCP streams, learned names) moving in the background.
            total = len(store)
            if store.analyzed < total:
                store.analyze(deadline=time.perf_counter() + self._slice)
                self.analysisProgress.emit(store.analyzed, total)
            self._timer.start(0 if store.analyzed < total else self._idle_ms)
            return

        total = len(store)
        deadline = time.perf_counter() + self._slice
        matches = array("I")
        while self.checked < total and time.perf_counter() < deadline:
            if self.filter.matches(store.dissect(self.checked)):
                matches.append(self.checked)
            self.checked += 1
        if matches:
            self.model.append(matches)
            self.rowsAdded.emit()
        behind = self.checked < total
        if self.busy:
            self.progress.emit(self.checked, total)
            if not behind:
                self.busy = False
                self.caughtUp.emit()
        self._timer.start(0 if behind else self._idle_ms)

    def run_until_caught_up(self, timeout: float = 30.0) -> None:
        """Do all pending work now (for tests and scripts)."""
        end = time.monotonic() + timeout
        self.tick()
        while self.filter is not None and self.checked < len(self.model.store or ()):
            if time.monotonic() > end:
                raise TimeoutError("display filter didn't finish")
            self.tick()
