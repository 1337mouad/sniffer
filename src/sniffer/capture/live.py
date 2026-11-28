"""Live packet capture from a network interface through Npcap/libpcap.

    with LiveCapture(r"\\Device\\NPF_Loopback", CaptureOptions(capture_filter="udp")) as cap:
        for frame in cap.frames(count=10):
            ...

Threading: ``frames()`` blocks in short slices (``timeout_ms``), so another thread
(a GUI, a Ctrl+C handler) can call ``stop()`` and the loop ends within one slice.
Only call ``close()`` once iteration has finished.
"""

from __future__ import annotations

import ctypes
import threading
import time
from collections.abc import Iterator
from ctypes import POINTER, byref, c_ubyte
from dataclasses import dataclass

from sniffer.capture import npcap
from sniffer.core import linktypes
from sniffer.core.frame import Frame

_LONG_IS_32_BIT = ctypes.sizeof(ctypes.c_long) == 4


class CaptureFilterError(npcap.PcapError):
    """The capture filter (BPF) expression is invalid."""


@dataclass(frozen=True)
class CaptureOptions:
    snaplen: int = 262_144  # bytes kept per packet
    promiscuous: bool = True  # also see traffic not addressed to this machine
    buffer_size: int = 4 * 1024 * 1024  # kernel buffer; bigger means fewer drops in bursts
    timeout_ms: int = 100  # how long one read waits; also how fast stop() takes effect
    immediate: bool = True  # deliver each packet at once instead of batching
    capture_filter: str = ""  # BPF, e.g. "tcp port 443"; empty means everything


@dataclass(frozen=True)
class CaptureStats:
    received: int  # packets the driver saw
    dropped: int  # dropped because the buffer was full (we read too slowly)
    interface_dropped: int  # dropped by the network interface (not always reported)


class LiveCapture:
    def __init__(
        self,
        device: str,
        options: CaptureOptions | None = None,
        *,
        netmask: int = npcap.PCAP_NETMASK_UNKNOWN,
        lib: npcap.PcapLibrary | None = None,
    ):
        self.device = device
        self.options = options or CaptureOptions()
        self.warning: str | None = None  # set when activation succeeded with a warning
        self._lib = lib or npcap.load()
        self._dll = self._lib.dll
        self._stop = threading.Event()
        self._number = 0
        self._handle: int | None = self._open(netmask)
        self.link_type = linktypes.from_dlt(self._dll.pcap_datalink(self._handle))
        self.snaplen = self._dll.pcap_snapshot(self._handle)

    def _open(self, netmask: int) -> int:
        errbuf = npcap.make_errbuf()
        handle = self._dll.pcap_create(self._lib.encode(self.device), errbuf)
        if not handle:
            raise npcap.PcapError(self._lib.decode(errbuf.value) or "pcap_create failed")
        try:
            opts = self.options
            self._dll.pcap_set_snaplen(handle, opts.snaplen)
            self._dll.pcap_set_promisc(handle, int(opts.promiscuous))
            self._dll.pcap_set_timeout(handle, opts.timeout_ms)
            self._dll.pcap_set_immediate_mode(handle, int(opts.immediate))
            self._dll.pcap_set_buffer_size(handle, opts.buffer_size)
            status = self._dll.pcap_activate(handle)
            if status < 0:
                raise npcap.PcapError(self._lib.status_message(handle, status))
            if status > 0:
                self.warning = self._lib.status_message(handle, status)
            if opts.capture_filter:
                self._set_filter(handle, opts.capture_filter, netmask)
        except BaseException:
            self._dll.pcap_close(handle)
            raise
        return handle

    def _set_filter(self, handle: int, expression: str, netmask: int) -> None:
        program = npcap.bpf_program()
        if self._dll.pcap_compile(handle, byref(program), self._lib.encode(expression), 1, netmask):
            detail = self._lib.decode(self._dll.pcap_geterr(handle))
            raise CaptureFilterError(f"invalid capture filter {expression!r}: {detail}")
        try:
            if self._dll.pcap_setfilter(handle, byref(program)):
                detail = self._lib.decode(self._dll.pcap_geterr(handle))
                raise CaptureFilterError(f"cannot apply capture filter {expression!r}: {detail}")
        finally:
            self._dll.pcap_freecode(byref(program))

    def frames(self, *, count: int | None = None, duration: float | None = None,
               idle: bool = False) -> Iterator[Frame]:
        """Yield frames until stop(), ``count`` frames, or ``duration`` seconds. With
        ``idle``, also yield None whenever a read times out with nothing captured (so a
        writer can flush during quiet moments)."""
        handle = self._require_open()
        header = POINTER(npcap.pcap_pkthdr)()
        data = POINTER(c_ubyte)()
        deadline = None if duration is None else time.monotonic() + duration
        captured = 0
        while not self._stop.is_set():
            if count is not None and captured >= count:
                return
            if deadline is not None and time.monotonic() >= deadline:
                return
            status = self._dll.pcap_next_ex(handle, byref(header), byref(data))
            if status == 1:
                h = header.contents
                captured += 1
                self._number += 1
                yield Frame(
                    number=self._number,
                    timestamp_ns=_timestamp_ns(h.ts),
                    # The buffer is reused by the next read: copy the bytes out now.
                    data=ctypes.string_at(data, h.caplen),
                    original_length=h.len,
                    link_type=self.link_type,
                )
            elif status == 0:  # read timeout with no packets; check stop/deadline again
                if idle:
                    yield None
            elif status == npcap.PCAP_ERROR_BREAK:
                return
            else:
                raise npcap.PcapError(self._lib.status_message(handle, status))

    def stop(self) -> None:
        """Make frames() return soon. Safe to call from any thread."""
        self._stop.set()
        if self._handle:
            self._dll.pcap_breakloop(self._handle)

    def stats(self) -> CaptureStats:
        handle = self._require_open()
        st = npcap.pcap_stat()
        if self._dll.pcap_stats(handle, byref(st)):
            raise npcap.PcapError(self._lib.decode(self._dll.pcap_geterr(handle)))
        return CaptureStats(st.ps_recv, st.ps_drop, st.ps_ifdrop)

    def close(self) -> None:
        if self._handle:
            self._dll.pcap_close(self._handle)
            self._handle = None

    def _require_open(self) -> int:
        if not self._handle:
            raise npcap.PcapError("capture is closed")
        return self._handle

    def __enter__(self) -> LiveCapture:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def check_capture_filter(expression: str, link_type: int = linktypes.ETHERNET,
                         lib: npcap.PcapLibrary | None = None) -> str | None:
    """Compile a BPF capture filter without opening a device: None if it's valid,
    otherwise libpcap's complaint. Lets the GUI check the filter as you type."""
    if not expression.strip():
        return None
    lib = lib or npcap.load()
    dll = lib.dll
    handle = dll.pcap_open_dead(link_type, CaptureOptions.snaplen)
    if not handle:
        return "libpcap couldn't check the filter"
    program = npcap.bpf_program()
    try:
        if dll.pcap_compile(handle, byref(program), lib.encode(expression), 1,
                            npcap.PCAP_NETMASK_UNKNOWN):
            return lib.decode(dll.pcap_geterr(handle)) or "invalid capture filter"
        dll.pcap_freecode(byref(program))
        return None
    finally:
        dll.pcap_close(handle)


def _timestamp_ns(ts: npcap.timeval) -> int:
    seconds = ts.tv_sec
    if _LONG_IS_32_BIT:
        seconds &= 0xFFFFFFFF  # Windows' 32-bit tv_sec: read it unsigned so it survives 2038
    return seconds * 1_000_000_000 + ts.tv_usec * 1_000
