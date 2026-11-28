"""Low-level ctypes binding to Npcap's ``wpcap.dll`` (or libpcap on Linux/macOS).

Only the raw C API lives here: finding and loading the library, the C structures,
constants and function signatures. Friendlier Python objects are built on top of
it in :mod:`sniffer.capture.interfaces` and :mod:`sniffer.capture.live`.

No compiler or Npcap SDK is needed: ctypes loads the DLL at runtime.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import functools
import locale
import os
import sys
from collections.abc import Iterable, Iterator
from ctypes import (
    POINTER,
    Structure,
    c_char,
    c_char_p,
    c_int,
    c_int32,
    c_long,
    c_ubyte,
    c_uint,
    c_uint32,
    c_ushort,
    c_void_p,
)
from dataclasses import dataclass
from pathlib import Path

PCAP_ERRBUF_SIZE = 256
PCAP_NETMASK_UNKNOWN = 0xFFFFFFFF

# pcap_if.flags
PCAP_IF_LOOPBACK = 0x00000001
PCAP_IF_UP = 0x00000002
PCAP_IF_RUNNING = 0x00000004
PCAP_IF_WIRELESS = 0x00000008
PCAP_IF_CONNECTION_STATUS = 0x00000030
PCAP_IF_CONNECTION_STATUS_UNKNOWN = 0x00000000
PCAP_IF_CONNECTION_STATUS_CONNECTED = 0x00000010
PCAP_IF_CONNECTION_STATUS_DISCONNECTED = 0x00000020
PCAP_IF_CONNECTION_STATUS_NOT_APPLICABLE = 0x00000030

# pcap_init() options
PCAP_CHAR_ENC_LOCAL = 0x00000000
PCAP_CHAR_ENC_UTF_8 = 0x00000001

# Status codes returned by pcap_activate(), pcap_next_ex(), ...
PCAP_WARNING = 1
PCAP_WARNING_PROMISC_NOTSUP = 2
PCAP_WARNING_TSTAMP_TYPE_NOTSUP = 3
PCAP_ERROR = -1
PCAP_ERROR_BREAK = -2
PCAP_ERROR_NOT_ACTIVATED = -3
PCAP_ERROR_ACTIVATED = -4
PCAP_ERROR_NO_SUCH_DEVICE = -5
PCAP_ERROR_RFMON_NOTSUP = -6
PCAP_ERROR_NOT_RFMON = -7
PCAP_ERROR_PERM_DENIED = -8
PCAP_ERROR_IFACE_NOT_UP = -9
PCAP_ERROR_CANTSET_TSTAMP_TYPE = -10
PCAP_ERROR_PROMISC_PERM_DENIED = -11
PCAP_ERROR_TSTAMP_PRECISION_NOTSUP = -12

# Codes for which pcap_geterr() holds a more detailed message.
STATUS_WITH_DETAIL = frozenset(
    {
        PCAP_WARNING,
        PCAP_WARNING_PROMISC_NOTSUP,
        PCAP_ERROR,
        PCAP_ERROR_NO_SUCH_DEVICE,
        PCAP_ERROR_PERM_DENIED,
        PCAP_ERROR_PROMISC_PERM_DENIED,
    }
)

SYSTEM32 = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32"
NPCAP_DIR = SYSTEM32 / "Npcap"
NPCAP_URL = "https://npcap.com"
LIB_ENV_VAR = "SNIFFER_PCAP_LIB"


class PcapError(RuntimeError):
    """An error reported by libpcap/Npcap."""


class NpcapNotFoundError(PcapError):
    """No usable packet capture library is installed."""


# --- C structures (mirroring pcap/pcap.h) -------------------------------------

_BSD_SOCKADDR = sys.platform == "darwin" or "bsd" in sys.platform


class sockaddr(Structure):  # noqa: N801 - C name
    if _BSD_SOCKADDR:
        _fields_ = [("sa_len", c_ubyte), ("sa_family", c_ubyte), ("sa_data", c_char * 14)]
    else:
        _fields_ = [("sa_family", c_ushort), ("sa_data", c_char * 14)]


class pcap_addr(Structure):  # noqa: N801 - C name
    pass


pcap_addr._fields_ = [
    ("next", POINTER(pcap_addr)),
    ("addr", POINTER(sockaddr)),
    ("netmask", POINTER(sockaddr)),
    ("broadaddr", POINTER(sockaddr)),
    ("dstaddr", POINTER(sockaddr)),
]


class pcap_if(Structure):  # noqa: N801 - C name
    pass


pcap_if._fields_ = [
    ("next", POINTER(pcap_if)),
    ("name", c_char_p),
    ("description", c_char_p),
    ("addresses", POINTER(pcap_addr)),
    ("flags", c_uint32),
]


class timeval(Structure):  # noqa: N801 - C name
    # Windows: two 32-bit longs. Linux 64-bit: two 64-bit longs. macOS: long + int.
    _fields_ = [
        ("tv_sec", c_long),
        ("tv_usec", c_int32 if sys.platform == "darwin" else c_long),
    ]


class pcap_pkthdr(Structure):  # noqa: N801 - C name
    _fields_ = [("ts", timeval), ("caplen", c_uint32), ("len", c_uint32)]


class bpf_program(Structure):  # noqa: N801 - C name
    _fields_ = [("bf_len", c_uint), ("bf_insns", c_void_p)]


class pcap_stat(Structure):  # noqa: N801 - C name
    _fields_ = [("ps_recv", c_uint), ("ps_drop", c_uint), ("ps_ifdrop", c_uint)]
    if sys.platform == "win32":
        # Npcap's struct is longer; give it room even though pcap_stats() fills the first 3.
        _fields_ += [("ps_capt", c_uint), ("ps_sent", c_uint), ("ps_netdrop", c_uint)]


# --- Loading the library ------------------------------------------------------


@dataclass(frozen=True)
class PcapLibrary:
    """A loaded capture library plus the text encoding its strings use."""

    dll: ctypes.CDLL
    path: str
    encoding: str

    def decode(self, raw: bytes | None) -> str:
        return raw.decode(self.encoding, errors="replace") if raw else ""

    def encode(self, text: str) -> bytes:
        return text.encode(self.encoding)

    def version(self) -> str:
        return self.decode(self.dll.pcap_lib_version())

    def status_message(self, handle: int, status: int) -> str:
        """Readable text for a pcap status code, with pcap_geterr() detail when it has some."""
        text = self.decode(self.dll.pcap_statustostr(status))
        if status in STATUS_WITH_DETAIL:
            detail = self.decode(self.dll.pcap_geterr(handle))
            if detail:
                return detail if status in (PCAP_ERROR, PCAP_WARNING) else f"{text}: {detail}"
        return text


def make_errbuf() -> ctypes.Array[c_char]:
    """A buffer for libpcap to write an error message into."""
    return ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)


def candidate_paths() -> Iterator[str]:
    """Where to look for the capture library, in order."""
    override = os.environ.get(LIB_ENV_VAR)
    if override:
        yield override
    if sys.platform == "win32":
        # Only Npcap. A wpcap.dll directly in System32 is usually a leftover WinPcap,
        # which is unmaintained and does not work on current Windows.
        yield str(NPCAP_DIR / "wpcap.dll")
    else:
        found = ctypes.util.find_library("pcap")
        if found:
            yield found


def open_library(paths: Iterable[str]) -> PcapLibrary:
    """Load the first library in ``paths`` that works."""
    tried: list[str] = []
    for path in paths:
        if os.path.isabs(path) and not os.path.exists(path):
            tried.append(f"{path} (not found)")
            continue
        try:
            # With a full path, ctypes also resolves the DLL's dependencies
            # (Npcap's Packet.dll) from the DLL's own folder first.
            dll = ctypes.CDLL(path)
        except OSError as exc:
            tried.append(f"{path} ({exc})")
            continue
        return PcapLibrary(dll=dll, path=path, encoding=_declare(dll))
    raise NpcapNotFoundError(_not_found_message(tried))


@functools.cache
def load() -> PcapLibrary:
    """Load the capture library once per process. Raises NpcapNotFoundError."""
    return open_library(candidate_paths())


def is_available() -> bool:
    try:
        load()
    except NpcapNotFoundError:
        return False
    return True


def _sig(func, argtypes: list, restype) -> None:
    func.argtypes = argtypes
    func.restype = restype


def _declare(dll: ctypes.CDLL) -> str:
    """Declare C signatures and return the encoding libpcap will use for strings."""
    pcap_t = c_void_p  # opaque handle
    _sig(dll.pcap_lib_version, [], c_char_p)
    _sig(dll.pcap_findalldevs, [POINTER(POINTER(pcap_if)), c_char_p], c_int)
    _sig(dll.pcap_freealldevs, [POINTER(pcap_if)], None)

    _sig(dll.pcap_create, [c_char_p, c_char_p], pcap_t)
    _sig(dll.pcap_open_dead, [c_int, c_int], pcap_t)
    for setter in (
        "pcap_set_snaplen",
        "pcap_set_promisc",
        "pcap_set_timeout",
        "pcap_set_immediate_mode",
        "pcap_set_buffer_size",
    ):
        _sig(getattr(dll, setter), [pcap_t, c_int], c_int)
    _sig(dll.pcap_activate, [pcap_t], c_int)
    _sig(dll.pcap_compile, [pcap_t, POINTER(bpf_program), c_char_p, c_int, c_uint32], c_int)
    _sig(dll.pcap_setfilter, [pcap_t, POINTER(bpf_program)], c_int)
    _sig(dll.pcap_freecode, [POINTER(bpf_program)], None)
    _sig(
        dll.pcap_next_ex,
        [pcap_t, POINTER(POINTER(pcap_pkthdr)), POINTER(POINTER(c_ubyte))],
        c_int,
    )
    _sig(dll.pcap_stats, [pcap_t, POINTER(pcap_stat)], c_int)
    _sig(dll.pcap_breakloop, [pcap_t], None)
    _sig(dll.pcap_datalink, [pcap_t], c_int)
    _sig(dll.pcap_snapshot, [pcap_t], c_int)
    _sig(dll.pcap_geterr, [pcap_t], c_char_p)
    _sig(dll.pcap_statustostr, [c_int], c_char_p)
    _sig(dll.pcap_close, [pcap_t], None)

    # libpcap 1.10+ (and Npcap) can return device names and errors as UTF-8.
    pcap_init = getattr(dll, "pcap_init", None)
    if pcap_init is not None:
        _sig(pcap_init, [c_uint, c_char_p], c_int)
        if pcap_init(PCAP_CHAR_ENC_UTF_8, make_errbuf()) == 0:
            return "utf-8"
    return "mbcs" if sys.platform == "win32" else locale.getpreferredencoding(False)


def _not_found_message(tried: list[str]) -> str:
    lines = ["No packet capture library found."]
    if sys.platform == "win32":
        lines.append(f"Install Npcap from {NPCAP_URL} (tick 'Support loopback traffic').")
        if (SYSTEM32 / "wpcap.dll").exists() and not NPCAP_DIR.exists():
            lines.append(
                "An old WinPcap install was found in System32. WinPcap is unsupported; "
                "let the Npcap installer remove it."
            )
    else:
        lines.append(
            "Install libpcap (for example 'apt install libpcap0.8' or 'brew install libpcap')."
        )
    if tried:
        lines.append("Tried: " + "; ".join(tried))
    lines.append(f"To load a library from somewhere else, set {LIB_ENV_VAR} to its full path.")
    return "\n".join(lines)
