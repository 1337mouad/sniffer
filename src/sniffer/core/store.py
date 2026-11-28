"""The packet store: every frame of one capture, on disk, with a small index in memory.

* ``PacketStore.open(path)`` scans a pcap/pcapng file once and remembers only where
  each packet is and its metadata (about 30 bytes per packet). Bytes are read from
  the file (through a memory map) when a packet is needed.
* ``PacketStore.live(interfaces)`` appends captured frames to a temporary pcapng file,
  so a long capture doesn't fill memory either. ``close()`` deletes the file;
  ``export()`` saves packets anywhere first.
* ``row(i)`` is the packet-list row, cached in a bounded LRU; ``dissect(i)`` the full tree.
* Observers (alerts, the device inventory, ...) see each packet once, in capture order,
  as the store analyzes it.

Indexes are 0-based; frame numbers (what users see) are ``index + 1``.
Safe to append from a capture thread while another thread reads.
"""

from __future__ import annotations

import contextlib
import dataclasses
import inspect
import os
import sys
import tempfile
import threading
import time
from array import array
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from sniffer.core import linktypes
from sniffer.core.engine import Dissection, Session
from sniffer.core.frame import Frame
from sniffer.fileio import (
    CaptureFileError,
    CaptureReader,
    InterfaceInfo,
    PcapngTail,
    PcapngWriter,
    PcapWriter,
    Record,
    format_for_path,
    open_capture,
)

DEFAULT_ROW_CACHE = 20_000  # packet-list rows kept (~300-500 bytes each); the GUI shows ~60
MARKED = -2  # Row.color of a marked packet (shown in its own colors, like Wireshark)


class Row(NamedTuple):
    """One packet-list row."""

    number: int
    relative_ns: int
    source: str
    destination: str
    protocol: str
    length: int
    info: str
    color: int = -1  # index of the first coloring rule it matches, -1, or MARKED
    extra: tuple = ()  # texts of the extra columns (``set_columns``)


class PacketStore:
    def __init__(self, path: str, *, temporary: bool, row_cache: int = DEFAULT_ROW_CACHE):
        self.path = path
        self.temporary = temporary  # a live capture's spill file, deleted on close()
        self.format = "pcapng"
        self.interfaces: list[InterfaceInfo] = []
        self.sections: list = []  # pcapng section info (writing application, OS, ...)
        self.warning: str | None = None  # set when a damaged file could only be read in part
        self._offsets = array("q")
        self._captured = array("I")
        self._original = array("I")
        self._timestamps = array("q")
        self._interface_ids = array("I")
        self._comments: dict[int, tuple[str, ...]] = {}
        self._rows: OrderedDict[int, Row] = OrderedDict()
        self._row_cache = row_cache
        self._lock = threading.RLock()
        self._session = self._new_session()
        self._analyzed = 0  # packets dissected in capture order
        self.colorizer = None  # Dissection -> coloring rule index (or -1), for Row.color
        self.columns: list = []  # extra columns (ColumnSpec), for Row.extra
        self.observers: dict[str, object] = {}  # name -> observer (see attach_observer)
        self.observer_errors: dict[str, str] = {}
        self._observer_factories: dict[str, object] = {}
        self.marked: set[int] = set()  # indexes of marked packets
        self.modified = False  # packet comments were edited since opening
        self._reader: CaptureReader | None = None  # opened file
        self._tail: PcapngTail | None = None  # followed file (another process writes it)
        self._writer: PcapngWriter | None = None  # live capture
        self._write_file = None
        self._read_file = None
        self._unflushed = False

    # --- creating ---------------------------------------------------------------------------

    @classmethod
    def open(cls, path, *, row_cache: int = DEFAULT_ROW_CACHE) -> PacketStore:
        """Index a pcap/pcapng file. A file damaged part-way opens with the packets before
        the damage, and ``warning`` says what happened."""
        reader = open_capture(path)
        store = cls(os.fspath(path), temporary=False, row_cache=row_cache)
        store._reader = reader
        store.format = reader.format
        try:
            for record in reader.records():
                store._add(record)
        except CaptureFileError as exc:
            store.warning = f"{exc}. Showing the {len(store)} packets before that."
        store.interfaces = list(reader.interfaces)
        store.sections = list(getattr(reader, "sections", []))
        return store

    @classmethod
    def live(cls, interfaces: Iterable[InterfaceInfo], *, directory: str | None = None,
             row_cache: int = DEFAULT_ROW_CACHE) -> PacketStore:
        """An empty store for a live capture, backed by a temporary pcapng file."""
        fd, path = tempfile.mkstemp(prefix="sniffer-", suffix=".pcapng", dir=directory)
        store = cls(path, temporary=True, row_cache=row_cache)
        try:
            store._write_file = os.fdopen(fd, "wb")
            store._writer = PcapngWriter(store._write_file)
            for info in interfaces:
                store._writer.add_interface(info)
            store.interfaces = list(store._writer.interfaces)
            store._read_file = open(path, "rb")  # noqa: SIM115 - closed in close()
        except BaseException:
            store.close()
            raise
        return store

    @classmethod
    def follow(cls, path, *, temporary: bool = True,
               row_cache: int = DEFAULT_ROW_CACHE) -> PacketStore:
        """A store over a pcapng file another process is writing (``sniffer dumpcap``):
        ``refresh()`` indexes what was added. With ``temporary``, close() deletes it."""
        store = cls(os.fspath(path), temporary=temporary, row_cache=row_cache)
        try:
            store._tail = PcapngTail(path)
            store._read_file = open(path, "rb")  # noqa: SIM115 - closed in close()
            store.refresh()
        except BaseException:
            store.close()
            raise
        return store

    @property
    def following(self) -> bool:
        return self._tail is not None

    def refresh(self) -> int:
        """A followed file: index the packets written since last time; returns how many."""
        if self._tail is None:
            return 0
        with self._lock:
            records = self._tail.poll()
            for record in records:
                self._add(record)
            if len(self._tail.interfaces) != len(self.interfaces):
                self.interfaces = list(self._tail.interfaces)
                self.sections = list(self._tail.sections)
        return len(records)

    def append(self, frame: Frame) -> int:
        """Add a captured frame (live stores only); returns its index."""
        with self._lock:
            if self._writer is None:
                raise CaptureFileError("this capture was opened from a file and is read-only")
            interface = self._writer.interface_for(frame)
            offset = self._writer.write(frame, interface)
            if interface >= len(self.interfaces):
                self.interfaces = list(self._writer.interfaces)
            self._unflushed = True
            self._add(Record(offset, len(frame.data), frame.original_length, frame.timestamp_ns,
                             interface, frame.link_type, frame.comments))
            return len(self._offsets) - 1

    def _add(self, record: Record) -> None:
        if record.comments:
            self._comments[len(self._offsets)] = record.comments
        self._offsets.append(record.data_offset)
        self._captured.append(record.captured_length)
        self._original.append(record.original_length)
        self._timestamps.append(record.timestamp_ns)
        self._interface_ids.append(record.interface_id)

    # --- reading ---------------------------------------------------------------------------

    def __len__(self) -> int:
        return len(self._offsets)

    def frame(self, index: int) -> Frame:
        with self._lock:
            index = self._check(index)
            data = self._read(self._offsets[index], self._captured[index])
            interface = self._interface_ids[index]
            return Frame(
                number=index + 1,
                timestamp_ns=self._timestamps[index],
                data=data,
                original_length=self._original[index],
                link_type=self.interfaces[interface].link_type,
                interface_id=interface,
                comments=self._comments.get(index, ()),
                marked=index in self.marked,
            )

    @property
    def analyzed(self) -> int:
        """How many packets have been dissected in capture order (see ``analyze``)."""
        return self._analyzed

    def analyze(self, until: int | None = None, *, deadline: float | None = None) -> int:
        """Dissect packets in capture order, up to ``until`` (default: all).

        Stateful analysis (TCP streams and their flags, names learned from DNS) needs every
        packet seen in order the first time. ``dissect()`` catches up automatically; the GUI
        also calls this in the background with a ``deadline`` (time.perf_counter() value) so
        the work happens in small slices. Returns how many packets are now analyzed.
        """
        end = len(self) if until is None else min(until, len(self))
        while self._analyzed < end:
            index = self._analyzed
            self._observe(index, self._dissect_at(index))
            self._analyzed += 1
            if deadline is not None and time.perf_counter() >= deadline:
                break
        return self._analyzed

    def dissect(self, index: int) -> Dissection:
        """The full protocol tree of one packet, with times relative to the first packet."""
        self._check(index)
        if index > self._analyzed:
            self.analyze(index)  # earlier packets first, in order
        dissection = self._dissect_at(index)
        if index == self._analyzed:
            self._observe(index, dissection)
            self._analyzed += 1
        return dissection

    # --- seeing every packet once, in order -------------------------------------------------

    def attach_observer(self, name: str, factory) -> object:
        """Make an observer with ``factory()`` (or ``factory(store)``); it gets
        ``packet(index, dissection)`` for every packet, once, in capture order (from the
        packets not analyzed yet on: attach before analyzing to see them all)."""
        self._observer_factories[name] = factory
        observer = self.observers[name] = _make(factory, self)
        self.observer_errors.pop(name, None)
        return observer

    def detach_observer(self, name: str) -> None:
        self._observer_factories.pop(name, None)
        self.observers.pop(name, None)
        self.observer_errors.pop(name, None)

    def _observe(self, index: int, dissection: Dissection) -> None:
        for name, observer in list(self.observers.items()):
            if name in self.observer_errors:
                continue
            try:
                observer.packet(index, dissection)
            except Exception as exc:  # a broken observer is switched off, not fatal
                self.observer_errors[name] = f"{type(exc).__name__}: {exc}"

    def reset_analysis(self) -> None:
        """Forget everything worked out from the packets (after dissectors or observers
        changed, e.g. a plugin reloaded): analysis starts again from the first packet."""
        with self._lock:
            self._session = self._new_session()
            self._analyzed = 0
            self._rows.clear()
            self.observer_errors.clear()
            for name, factory in self._observer_factories.items():
                self.observers[name] = _make(factory, self)

    def _new_session(self) -> Session:
        session = Session()
        # Dissectors re-read earlier frames through this (frame number -> bytes): a message
        # reassembled from several TCP segments is rebuilt instead of kept in memory.
        session.state["frame_reader"] = self._frame_data
        return session

    def _dissect_at(self, index: int) -> Dissection:
        frame = self.frame(index)
        previous = self._timestamps[index - 1] if index else frame.timestamp_ns
        dissection = self._session.dissect_at(
            frame,
            relative_ns=frame.timestamp_ns - self._timestamps[0],
            delta_ns=frame.timestamp_ns - previous,
        )
        changed = self._session.state.get("changed_frames")
        if changed:  # e.g. out-of-order TCP segments decoded once the gap filled
            with self._lock:
                for number in changed:
                    self._rows.pop(number - 1, None)
            changed.clear()
        return dissection

    def _frame_data(self, number: int) -> bytes:
        return self.frame(number - 1).data

    @property
    def state(self) -> dict:
        """Capture-wide dissector state (TCP/UDP stream tables, learned names)."""
        return self._session.state

    @property
    def names(self) -> dict[str, str]:
        """Host names learned from the capture so far (address -> name)."""
        return self._session.state.setdefault("names", {})

    def row(self, index: int) -> Row:
        """The packet-list row for one packet (dissected once, then cached)."""
        with self._lock:
            cached = self._rows.get(index)
            if cached is not None:
                self._rows.move_to_end(index)
                return cached
        d = self.dissect(index)
        c = d.columns
        if index in self.marked:
            color = MARKED
        else:
            color = self.colorizer(d) if self.colorizer is not None else -1
        extra = tuple(column.text(d, self) for column in self.columns)
        # Addresses and protocol names repeat across rows: share one copy of each.
        row = Row(index + 1, d.relative_ns or 0, sys.intern(c.source), sys.intern(c.destination),
                  sys.intern(c.protocol), d.frame.original_length, c.info, color, extra)
        with self._lock:
            self._rows[index] = row
            if len(self._rows) > self._row_cache:
                self._rows.popitem(last=False)
        return row

    def matching(self, display_filter, indices: Iterable[int] | None = None) -> Iterator[int]:
        """Indexes of the packets that match a display filter (``sniffer.filter``).

        This dissects every packet it checks, so run it in the background for big captures;
        it yields as it goes, which makes progress reporting and cancelling easy."""
        for index in range(len(self)) if indices is None else indices:
            if display_filter.matches(self.dissect(index)):
                yield index

    def set_colorizer(self, colorizer) -> None:
        """Change how rows are colored; cached rows are dropped so they're recolored."""
        with self._lock:
            self.colorizer = colorizer
            self._rows.clear()

    def set_columns(self, columns: list) -> None:
        """Choose the extra columns (``ColumnSpec``) whose texts go in ``Row.extra``."""
        with self._lock:
            self.columns = list(columns)
            self._rows.clear()

    # --- marks and comments ----------------------------------------------------------------

    def set_marked(self, index: int, marked: bool = True) -> None:
        self._check(index)
        with self._lock:
            if marked:
                self.marked.add(index)
            else:
                self.marked.discard(index)
            self._rows.pop(index, None)

    def toggle_mark(self, index: int) -> bool:
        marked = index not in self.marked
        self.set_marked(index, marked)
        return marked

    def comments(self, index: int) -> tuple[str, ...]:
        return self._comments.get(self._check(index), ())

    def set_comments(self, index: int, comments: Iterable[str]) -> None:
        """Replace a packet's comments (saved as pcapng packet comments)."""
        self._check(index)
        cleaned = tuple(c for c in (str(c).strip() for c in comments) if c)
        with self._lock:
            if cleaned:
                self._comments[index] = cleaned
            else:
                self._comments.pop(index, None)
            self._rows.pop(index, None)
            self.modified = True

    def commented(self) -> list[int]:
        """Indexes of the packets that have comments, in order."""
        return sorted(self._comments)

    def timestamp_ns(self, index: int) -> int:
        return self._timestamps[self._check(index)]

    @property
    def first_timestamp_ns(self) -> int | None:
        return min(self._timestamps) if self._timestamps else None

    @property
    def last_timestamp_ns(self) -> int | None:
        return max(self._timestamps) if self._timestamps else None

    @property
    def bytes_on_wire(self) -> int:
        return sum(self._original)

    @property
    def file_size(self) -> int:
        with self._lock:
            if self._unflushed and self._writer is not None:
                self._writer.flush()
                self._unflushed = False
        return os.path.getsize(self.path)

    def index_memory(self) -> int:
        """Bytes used by the per-packet index (not counting cached rows)."""
        arrays = (self._offsets, self._captured, self._original, self._timestamps,
                  self._interface_ids)
        return sum(a.buffer_info()[1] * a.itemsize for a in arrays)

    def _check(self, index: int) -> int:
        if not 0 <= index < len(self._offsets):
            raise IndexError(f"packet index {index} out of range (0..{len(self) - 1})")
        return index

    def _read(self, offset: int, length: int) -> bytes:
        if self._reader is not None:
            return self._reader.read_at(offset, length)
        if self._unflushed:
            self._writer.flush()
            self._unflushed = False
        self._read_file.seek(offset)
        return self._read_file.read(length)

    # --- saving -----------------------------------------------------------------------------

    def export(self, path, indices: Iterable[int] | None = None, *,
               format: str | None = None, extra_comments=None) -> int:  # noqa: A002
        """Write packets (all, or the given indices) to a .pcap/.pcapng file. Returns how many.
        ``extra_comments(index)`` can add comments to the saved packets (pcapng only)."""
        fmt = format or format_for_path(path)
        if not self.temporary and os.path.abspath(path) == os.path.abspath(self.path):
            raise CaptureFileError("choose a different file than the one that's open")
        chosen = range(len(self)) if indices is None else list(indices)
        if fmt == "pcap":
            link_types = {self.interfaces[self._interface_ids[i]].link_type for i in chosen}
            if len(link_types) > 1:
                raise CaptureFileError(
                    "these packets come from interfaces with different link types; "
                    "a .pcap file holds only one, so save as .pcapng")
            link_type = link_types.pop() if link_types else (
                self.interfaces[0].link_type if self.interfaces else linktypes.ETHERNET)
            snaplen = max((i.snaplen for i in self.interfaces), default=0) or 262_144
            writer = PcapWriter(path, link_type, snaplen=snaplen)
        else:
            writer = PcapngWriter(path)
            for info in self.interfaces:
                writer.add_interface(info)
        count = 0
        with writer:
            for i in chosen:
                frame = self.frame(i)
                added = extra_comments(i) if extra_comments is not None else ()
                if added:
                    frame = dataclasses.replace(frame, comments=frame.comments + tuple(added))
                writer.write(frame)
                count += 1
        return count

    def close(self) -> None:
        with self._lock:
            for handle in (self._reader, self._tail, self._writer, self._write_file,
                           self._read_file):
                if handle is not None:
                    handle.close()
            self._reader = self._tail = self._writer = self._write_file = self._read_file = None
            if self.temporary:
                with contextlib.suppress(OSError):
                    os.remove(self.path)

    def __enter__(self) -> PacketStore:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _make(factory, store):
    try:
        wants_store = len(inspect.signature(factory).parameters) >= 1
    except (TypeError, ValueError):
        wants_store = False
    return factory(store) if wants_store else factory()
