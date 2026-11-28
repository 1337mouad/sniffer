"""Which program owns each connection (Windows): the "Process" column.

While capturing, a ``ProcessMonitor`` thread reads Windows' connection tables
(``GetExtendedTcpTable``/``GetExtendedUdpTable``, which name the owning process ID; no
admin rights needed) a few times a second, and remembers who owned each local port, so a
connection that closes quickly is still known. Each TCP/UDP conversation is matched to a
program the first time it's seen.

Saving a capture writes "Process: chrome.exe (PID 1234)" as a comment on each
conversation's first packet, so it's there when you open the file again (Wireshark shows
the comment too).
"""

from __future__ import annotations

import contextlib
import ctypes
import re
import sys
import threading
import time
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address

from sniffer.api import add_column, add_observer
from sniffer.features.common import addresses, conversation, ports

COMMENT = re.compile(r"^Process: (?P<name>.+) \(PID (?P<pid>\d+)\)$")
HISTORY_SECONDS = 120  # how long a closed socket's owner is remembered
MISS_LIMIT = 20  # packets of a conversation tried before giving up on it
REFRESH_ON_MISS = 0.02  # seconds between extra table reads for unknown local ports
WILDCARDS = ("0.0.0.0", "::")


@dataclass(frozen=True, slots=True)
class Process:
    name: str
    pid: int

    def comment(self) -> str:
        return f"Process: {self.name} (PID {self.pid})"


# --- reading the connection tables ------------------------------------------------------------

_AF_INET, _AF_INET6 = 2, 23
_TCP_TABLE_OWNER_PID_ALL = 5
_UDP_TABLE_OWNER_PID = 1
# (row size, offset of local address, address length, offset of local port, offset of PID)
_LAYOUTS = {
    ("tcp", 4): (24, 4, 4, 8, 20),
    ("tcp", 6): (56, 0, 16, 20, 52),
    ("udp", 4): (12, 0, 4, 4, 8),
    ("udp", 6): (28, 0, 16, 20, 24),
}


def available() -> bool:
    return sys.platform == "win32"


def _read_table(proto: str, version: int) -> list[tuple[object, int, int]]:
    """(local address, local port, PID) of every socket of one kind."""
    iphlpapi = ctypes.WinDLL("iphlpapi")
    family = _AF_INET if version == 4 else _AF_INET6
    if proto == "tcp":
        function, table_class = iphlpapi.GetExtendedTcpTable, _TCP_TABLE_OWNER_PID_ALL
    else:
        function, table_class = iphlpapi.GetExtendedUdpTable, _UDP_TABLE_OWNER_PID
    size = ctypes.c_ulong(0)
    function(None, ctypes.byref(size), False, family, table_class, 0)
    for _ in range(5):  # the table can grow between the two calls
        buffer = ctypes.create_string_buffer(size.value + 4096)
        size = ctypes.c_ulong(len(buffer))
        result = function(buffer, ctypes.byref(size), False, family, table_class, 0)
        if result == 0:
            break
        if result != 122:  # ERROR_INSUFFICIENT_BUFFER
            return []
    else:
        return []
    raw = buffer.raw
    count = int.from_bytes(raw[0:4], "little")
    row_size, address_at, address_length, port_at, pid_at = _LAYOUTS[(proto, version)]
    address_type = IPv4Address if version == 4 else IPv6Address
    rows = []
    for i in range(count):
        row = 4 + i * row_size
        address = address_type(raw[row + address_at : row + address_at + address_length])
        port = int.from_bytes(raw[row + port_at : row + port_at + 2], "big")
        pid = int.from_bytes(raw[row + pid_at : row + pid_at + 4], "little")
        rows.append((address, port, pid))
    return rows


def snapshot() -> dict[tuple[str, str, int], int]:
    """(protocol, local address, local port) -> PID, for every socket now open."""
    sockets = {}
    for proto in ("tcp", "udp"):
        for version in (4, 6):
            for address, port, pid in _read_table(proto, version):
                sockets[(proto, str(address), port)] = pid
    return sockets


def process_name(pid: int) -> str:
    if pid == 0:
        return "System Idle Process"
    if pid == 4:
        return "System"
    kernel32 = ctypes.WinDLL("kernel32")
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return f"PID {pid}"
    try:
        buffer = ctypes.create_unicode_buffer(1024)
        size = ctypes.c_ulong(len(buffer))
        if kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            return buffer.value.rsplit("\\", 1)[-1]
        return f"PID {pid}"
    finally:
        kernel32.CloseHandle(handle)


# --- the monitor (one while capturing) -----------------------------------------------------


class ProcessMonitor:
    """Polls the connection tables in a thread; ``lookup`` answers from what it saw."""

    def __init__(self, interval: float = 0.25, reader=snapshot, namer=process_name):
        self.interval = interval
        self._reader, self._namer = reader, namer
        self._owners: dict[tuple[str, str, int], tuple[int, float]] = {}  # -> (pid, seen)
        self._names: dict[int, str] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_refresh = 0.0
        self.local_addresses: set[str] = set()  # this machine's, as seen in the tables
        self.error: str | None = None

    def start(self) -> None:
        self.refresh()
        self._thread = threading.Thread(target=self._run, name="process-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.refresh()

    def refresh(self) -> None:
        try:
            sockets = self._reader()
        except Exception as exc:  # keep capturing without process names
            self.error = f"{type(exc).__name__}: {exc}"
            return
        now = time.monotonic()
        with self._lock:
            self._last_refresh = now
            for key, pid in sockets.items():
                self._owners[key] = (pid, now)
                if key[1] not in WILDCARDS:
                    self.local_addresses.add(key[1])
            if len(self._owners) > 50_000:
                cutoff = now - HISTORY_SECONDS
                self._owners = {k: v for k, v in self._owners.items() if v[1] >= cutoff}

    def lookup(self, proto: str, address, port) -> Process | None:
        """Who owns (or owned recently) this local port. If nobody is known yet and the
        address is this machine's, the tables are read again (a brand-new connection)."""
        if address is None or port is None:
            return None
        address = str(address)
        found = self._find(proto, address, port)
        ours = address in self.local_addresses or not self.local_addresses
        if found is None and ours and time.monotonic() - self._last_refresh > REFRESH_ON_MISS:
            self.refresh()
            found = self._find(proto, address, port)
        if found is None or found == 0:  # PID 0: a closing (TIME_WAIT) socket
            return None
        name = self._names.get(found)
        if name is None:
            try:
                name = self._namer(found)
            except Exception:
                name = f"PID {found}"
            self._names[found] = name
        return Process(name, found)

    def _find(self, proto: str, address: str, port: int) -> int | None:
        with self._lock:
            for key in ((proto, address, port), (proto, "0.0.0.0", port), (proto, "::", port)):
                owner = self._owners.get(key)
                if owner is not None:
                    return owner[0]
        return None


_monitor: ProcessMonitor | None = None


def start_monitor(**options) -> ProcessMonitor | None:
    """Start watching process connections (for a live capture). None if not on Windows."""
    global _monitor
    stop_monitor()
    if not available():
        return None
    _monitor = ProcessMonitor(**options)
    _monitor.start()
    return _monitor


def stop_monitor() -> None:
    """Stop polling; what was learned stays available for lookups."""
    if _monitor is not None:
        _monitor.stop()


def current_monitor() -> ProcessMonitor | None:
    return _monitor


@contextlib.contextmanager
def using_monitor(monitor: ProcessMonitor | None):
    """Use a given monitor for a while (tests, scripts)."""
    global _monitor
    previous, _monitor = _monitor, monitor
    try:
        yield monitor
    finally:
        _monitor = previous


# --- per capture: conversation -> program ------------------------------------------------------


class ProcessMap:
    def __init__(self, store=None):
        self.store = store
        self.conversations: dict[tuple, Process] = {}
        self.first_packets: dict[int, Process] = {}  # index -> process, to save as comments
        self._misses: dict[tuple, int] = {}

    def packet(self, index: int, d) -> None:
        key = conversation(d)
        if key is None or key in self.conversations:
            return
        for comment in d.frame.comments:  # saved by an earlier capture
            match = COMMENT.match(comment)
            if match:
                self.conversations[key] = Process(match["name"], int(match["pid"]))
                return
        monitor = current_monitor()
        if monitor is None or self._misses.get(key, 0) >= MISS_LIMIT:
            return
        source, destination = addresses(d)
        source_port, destination_port = ports(d)
        process = (monitor.lookup(key[0], source, source_port)
                   or monitor.lookup(key[0], destination, destination_port))
        if process is None:
            self._misses[key] = self._misses.get(key, 0) + 1
            return
        self.conversations[key] = process
        self.first_packets[index] = process

    def process_of(self, key) -> Process | None:
        return self.conversations.get(key) if key is not None else None

    def comments_for(self, index: int) -> tuple[str, ...]:
        """Comments to add when saving packet ``index`` (its conversation's program)."""
        process = self.first_packets.get(index)
        if process is None or self.store is None:
            return ()
        if any(COMMENT.match(c) for c in self.store.comments(index)):
            return ()
        return (process.comment(),)


def process_column(d, store) -> str:
    mapping = store.observers.get("processes") if store is not None else None
    if mapping is None:
        return ""
    process = mapping.process_of(conversation(d))
    return process.name if process else ""


add_observer("processes", ProcessMap)
add_column("Process", func=process_column, width=130, visible=False,
           description="The program that owns the connection (live captures on Windows)")
