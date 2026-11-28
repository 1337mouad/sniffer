"""Command-line interface: ``sniffer <command>``."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import itertools
import os
import platform
import signal
import sys
import threading
import time
from collections.abc import Iterable, Iterator, Sequence

from sniffer import __version__, cli_features, printing, resolve
from sniffer.analysis.follow import follow, stream_of
from sniffer.analysis.stats import KINDS, Statistics
from sniffer.capture import interfaces, npcap
from sniffer.capture.interfaces import Interface
from sniffer.capture.live import CaptureOptions, LiveCapture
from sniffer.core import linktypes
from sniffer.core.engine import Session, load_builtin_dissectors
from sniffer.core.fields import FIELDS
from sniffer.core.frame import Frame
from sniffer.core.store import PacketStore
from sniffer.fileio import (
    CaptureFileError,
    InterfaceInfo,
    format_for_path,
    open_capture,
    open_writer,
)
from sniffer.filter import DisplayFilter, FilterError, compile_filter

NO_INTERFACES_HINT = (
    "No capture interfaces found. If Npcap was installed with "
    "'Restrict Npcap driver's access to Administrators only', run this from an "
    "administrator terminal, or reinstall Npcap without that option."
)


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        # Never crash on a character the console/pipe encoding can't show.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "handler"):
        parser.print_help()
        return 0
    if args.profile:
        from sniffer import paths

        if args.profile not in paths.list_profiles():
            return _fail(f"there's no profile called {args.profile!r} "
                         f"(have: {', '.join(paths.list_profiles())})")
        os.environ[paths.PROFILE_ENV] = args.profile
    if args.handler not in (cmd_gui, cmd_dumpcap):  # the window loads plugins itself;
        cli_features.load_extensions(args)          # dumpcap doesn't dissect
    return args.handler(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sniffer", description="A customizable Wireshark-style packet sniffer."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--no-plugins", action="store_true",
                        help="don't load plugins from your plugin folders")
    parser.add_argument("--profile", metavar="NAME",
                        help="use this configuration profile (see 'sniffer profiles')")
    commands = parser.add_subparsers(title="commands", metavar="<command>")

    p = commands.add_parser(
        "interfaces",
        help="list capture interfaces",
        description="List the network interfaces the capture library can see.",
    )
    p.add_argument(
        "-v", "--verbose", action="store_true",
        help="show adapter descriptions, device names and every address",
    )
    p.set_defaults(handler=cmd_interfaces)

    p = commands.add_parser(
        "capture",
        help="capture live packets",
        description="Capture packets from a network interface. Press Ctrl+C to stop.",
    )
    p.add_argument(
        "-i", "--interface", metavar="IFACE",
        help="number, name or description from 'sniffer interfaces' "
        "(default: the interface your internet traffic uses)",
    )
    p.add_argument(
        "-f", "--filter", default="", metavar="BPF",
        help="capture filter, e.g. \"tcp port 443\" or \"host 1.1.1.1\"",
    )
    p.add_argument(
        "-c", "--count", type=_positive_int,
        help="stop after this many packets (with -Y: this many matching packets)",
    )
    p.add_argument(
        "-d", "--duration", type=_positive_float, metavar="SECONDS",
        help="stop after this many seconds",
    )
    p.add_argument(
        "-w", "--write", metavar="FILE",
        help="also save the packets: .pcap for the classic format, anything else is pcapng",
    )
    p.add_argument(
        "-s", "--snaplen", type=_positive_int, default=CaptureOptions.snaplen, metavar="BYTES",
        help="keep at most this many bytes of each packet (default: %(default)s)",
    )
    p.add_argument(
        "--no-promisc", action="store_true",
        help="only capture traffic to and from this computer",
    )
    p.add_argument("-q", "--quiet", action="store_true", help="don't print each packet")
    _add_display_options(p)
    p.set_defaults(handler=cmd_capture)

    p = commands.add_parser(
        "dumpcap",
        help="capture straight to a pcapng file (no dissection; what the window runs)",
        description="Capture to a pcapng file and nothing else, reporting progress as JSON "
        "lines on stdout. Type 'stop' (or close stdin) to end it.",
    )
    p.add_argument("-i", "--interface", required=True, metavar="IFACE",
                   help="number, name or device from 'sniffer interfaces'")
    p.add_argument("-w", "--write", required=True, metavar="FILE", help="the pcapng file")
    p.add_argument("-f", "--filter", default="", metavar="BPF", help="capture filter")
    p.add_argument("-s", "--snaplen", type=_positive_int, default=CaptureOptions.snaplen,
                   metavar="BYTES", help="keep at most this many bytes of each packet")
    p.add_argument("--no-promisc", action="store_true",
                   help="only capture traffic to and from this computer")
    p.set_defaults(handler=cmd_dumpcap)

    p = commands.add_parser(
        "read", help="read a capture file",
        description="Print the packets in a .pcap or .pcapng file.",
    )
    p.add_argument("file", help="the capture file")
    p.add_argument("-c", "--count", type=_positive_int, help="only show the first N packets")
    _add_display_options(p)
    p.set_defaults(handler=cmd_read)

    p = commands.add_parser(
        "info", help="summarize a capture file",
        description="Show what's in a .pcap or .pcapng file: packets, interfaces, time span, "
        "data rate (like Wireshark's capinfos).",
    )
    p.add_argument("file", help="the capture file")
    p.set_defaults(handler=cmd_info)

    p = commands.add_parser(
        "fields", help="list the fields display filters can use",
        description="List protocols and fields for display filters (like tshark -G fields). "
        "Give a word to search for, e.g. 'dns' or 'port'.",
    )
    p.add_argument("search", nargs="?", default="", help="part of a field name or description")
    p.set_defaults(handler=cmd_fields)

    p = commands.add_parser(
        "gui", help="open the graphical interface",
        description="Open the Wireshark-style window, optionally with a capture file.",
    )
    p.add_argument("file", nargs="?", help="a .pcap or .pcapng file to open")
    p.set_defaults(handler=cmd_gui)

    p = commands.add_parser(
        "follow", help="show a TCP/UDP conversation's data",
        description="Reassemble what both sides of a TCP or UDP stream sent (retransmissions "
        "removed), like Wireshark's Follow Stream.",
    )
    p.add_argument("file", help="the capture file")
    which = p.add_mutually_exclusive_group(required=True)
    which.add_argument("--tcp", type=int, metavar="N", help="follow tcp.stream == N")
    which.add_argument("--udp", type=int, metavar="N", help="follow udp.stream == N")
    which.add_argument("--frame", type=_positive_int, metavar="N",
                       help="follow the stream that frame N belongs to")
    p.add_argument("--format", choices=("ascii", "hex", "raw"), default="ascii",
                   help="ascii (default), a hex dump, or the raw bytes")
    p.add_argument("--side", choices=("both", "a", "b"), default="both",
                   help="only what side A (who spoke first) or side B sent")
    p.set_defaults(handler=cmd_follow)

    p = commands.add_parser(
        "stats", help="capture statistics",
        description="Protocol hierarchy, conversations, endpoints, traffic over time and "
        "expert info (like Wireshark's Statistics menu). Without options: a summary.",
    )
    p.add_argument("file", help="the capture file")
    p.add_argument("--hierarchy", action="store_true", help="protocol hierarchy")
    p.add_argument("--conversations", choices=KINDS, metavar="TYPE",
                   help=f"conversations of one type: {', '.join(KINDS)}")
    p.add_argument("--endpoints", choices=KINDS, metavar="TYPE",
                   help=f"endpoints of one type: {', '.join(KINDS)}")
    p.add_argument("--io", type=_positive_float, metavar="SECONDS",
                   help="packets and bytes per interval")
    p.add_argument("--experts", action="store_true", help="every expert info item")
    p.add_argument("-Y", "--display-filter", metavar="FILTER",
                   help="only count packets matching this display filter")
    p.set_defaults(handler=cmd_stats)

    p = commands.add_parser(
        "oui", help="MAC vendor names",
        description="Look up the vendor of a MAC address, or download the IEEE vendor list "
        "(about 4 MB from standards-oui.ieee.org) so vendors show up everywhere.",
    )
    action = p.add_subparsers(dest="oui_action", metavar="<action>", required=True)
    action.add_parser("update", help="download the IEEE vendor list")
    lookup = action.add_parser("lookup", help="the vendor of a MAC address")
    lookup.add_argument("mac", help="e.g. 00:1b:21:aa:bb:cc")
    p.set_defaults(handler=cmd_oui)
    cli_features.add_commands(commands)
    return parser


def _add_display_options(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "-Y", "--display-filter", metavar="FILTER",
        help="only show packets matching this display filter, e.g. "
        "'dns && ip.addr == 10.0.0.0/8' (see 'sniffer fields' for names)",
    )
    p.add_argument(
        "-V", "--verbose", action="store_true",
        help="print the full protocol tree of each packet instead of one line",
    )
    p.add_argument("-x", "--hex", action="store_true", help="also print each packet's bytes")
    p.add_argument(
        "-N", "--resolve", action="store_true",
        help="show names learned from DNS in the capture, and MAC vendors, instead of addresses",
    )
    cli_features.add_column_options(p)


# --- interfaces -----------------------------------------------------------------


def cmd_interfaces(args: argparse.Namespace) -> int:
    try:
        lib = npcap.load()
        found = interfaces.list_interfaces(lib)
    except npcap.PcapError as exc:
        return _fail(str(exc))
    print(lib.version())
    print()
    if not found:
        return _fail(NO_INTERFACES_HINT)
    print(format_interfaces(found, verbose=args.verbose))
    return 0


def format_interfaces(found: Sequence[Interface], verbose: bool = False) -> str:
    if verbose:
        return "\n\n".join(_describe(iface) for iface in found)
    rows = [("#", "Name", "Status", "IPv4")]
    rows += [
        (
            str(iface.index),
            iface.display_name,
            ", ".join(iface.status_words()),
            ", ".join(str(a) for a in iface.ipv4) or "-",
        )
        for iface in found
    ]
    widths = [max(len(row[col]) for row in rows) for col in range(3)]
    return "\n".join(
        f"{row[0]:>{widths[0]}}  {row[1]:<{widths[1]}}  {row[2]:<{widths[2]}}  {row[3]}".rstrip()
        for row in rows
    )


def _describe(iface: Interface) -> str:
    lines = [f"{iface.index}. {iface.display_name}"]
    details = [
        ("description", iface.description or "-"),
        ("device", iface.name),
        ("status", ", ".join(iface.status_words())),
    ]
    addresses = [
        f"{a} (broadcast {a.broadcast})" if a.broadcast else str(a) for a in iface.addresses
    ] or ["-"]
    details.append(("addresses", addresses[0]))
    details += [("", extra) for extra in addresses[1:]]
    lines += [f"   {label:<12}{value}" for label, value in details]
    return "\n".join(lines)


# --- capture --------------------------------------------------------------------


def cmd_capture(args: argparse.Namespace) -> int:
    try:
        display_filter = _display_filter(args)
    except FilterError as exc:
        return _filter_error(exc)
    try:
        args.extra_columns = cli_features.resolve_columns(args.column)
    except LookupError as exc:
        return _fail(str(exc))
    try:
        lib = npcap.load()
        found = interfaces.list_interfaces(lib)
        if args.interface:
            iface = interfaces.find_interface(args.interface, found)
        else:
            iface = interfaces.default_interface(found)
    except (npcap.PcapError, LookupError) as exc:
        return _fail(str(exc))

    options = CaptureOptions(
        snaplen=args.snaplen, promiscuous=not args.no_promisc, capture_filter=args.filter
    )
    netmask = iface.ipv4_netmask
    try:
        capture = LiveCapture(
            iface.name,
            options,
            netmask=npcap.PCAP_NETMASK_UNKNOWN if netmask is None else netmask,
            lib=lib,
        )
    except npcap.PcapError as exc:
        return _fail(f"cannot capture on '{iface.display_name}': {exc}")

    with capture:
        try:
            writer = None
            if args.write:
                described = InterfaceInfo(
                    capture.link_type, capture.snaplen, name=iface.name,
                    description=iface.display_name, filter=args.filter,
                    os=f"{platform.system()} {platform.release()} ({platform.version()})",
                )
                writer = open_writer(args.write, described)
        except OSError as exc:
            return _fail(f"cannot write {args.write}: {exc}")
        if capture.warning:
            _status(f"warning: {capture.warning}")
        what = f" with filter {args.filter!r}" if args.filter else ""
        _status(
            f"Capturing on '{iface.display_name}' ({linktypes.name(capture.link_type)}){what}. "
            "Press Ctrl+C to stop."
        )
        tally = _Tally()
        error = None
        watching = any(c.title == "Process" for c in args.extra_columns)
        if watching:
            from sniffer.features import processes

            processes.start_monitor()
        try:
            with _ctrl_break_interrupts():
                # With a display filter, -c counts matching packets, so the capture itself
                # can't stop at -c.
                limit = None if display_filter else args.count
                frames = tally.count(capture.frames(count=limit, duration=args.duration))
                shown = _show(frames, args, display_filter)
                for frame in itertools.islice(shown, args.count):
                    tally.shown += 1
                    if writer:
                        writer.write(frame)
        except KeyboardInterrupt:
            pass
        except npcap.PcapError as exc:
            error = str(exc)
        finally:
            if writer:
                writer.close()
            if watching:
                processes.stop_monitor()
        stats = capture.stats()

    matched = f", {tally.shown} matched the display filter" if display_filter else ""
    saved = f", saved to {args.write} ({format_for_path(args.write)})" if args.write else ""
    _status(f"{tally.seen} packets captured{matched}, {stats.dropped} dropped by Npcap{saved}")
    return _fail(error) if error else 0


def cmd_dumpcap(args: argparse.Namespace) -> int:
    from sniffer.capture import dumpcap

    with _ctrl_break_interrupts():
        try:
            return dumpcap.run(args.interface, args.write, capture_filter=args.filter,
                               snaplen=args.snaplen, promiscuous=not args.no_promisc)
        except KeyboardInterrupt:
            return 0


class _Tally:
    def __init__(self) -> None:
        self.seen = 0
        self.shown = 0

    def count(self, frames: Iterable[Frame]) -> Iterator[Frame]:
        for frame in frames:
            self.seen += 1
            yield frame


# --- read / info ----------------------------------------------------------------


def cmd_read(args: argparse.Namespace) -> int:
    try:
        display_filter = _display_filter(args)
    except FilterError as exc:
        return _filter_error(exc)
    try:
        args.extra_columns = cli_features.resolve_columns(args.column)
    except LookupError as exc:
        return _fail(str(exc))
    try:
        reader = open_capture(args.file)
    except (OSError, CaptureFileError) as exc:
        return _fail(f"cannot read {args.file}: {exc}")
    with reader:
        try:
            for _ in itertools.islice(_show(reader, args, display_filter), args.count):
                pass
        except CaptureFileError as exc:
            return _fail(f"{args.file}: {exc}")
    return 0


def cmd_gui(args: argparse.Namespace) -> int:
    try:
        from sniffer.ui.app import run
    except ImportError as exc:
        return _fail(f"the GUI needs PySide6 ({exc}). Install it with: "
                     '.venv\\Scripts\\python -m pip install -e ".[gui]"')
    return run(args.file)


def cmd_fields(args: argparse.Namespace) -> int:
    load_builtin_dissectors()
    search = args.search.lower()
    found = sorted(
        (f for f in FIELDS if search in f.abbrev.lower() or search in f.name.lower()),
        key=lambda f: f.abbrev,
    )
    if not found:
        return _fail(f"no field matches {args.search!r}")
    width = max(len(f.abbrev) for f in found)
    for f in found:
        kind = "protocol" if f.is_protocol else f.type.value
        _out(f"{f.abbrev:<{width}}  {kind:<13}  {f.name}")
    return 0


def cmd_follow(args: argparse.Namespace) -> int:
    try:
        store = PacketStore.open(args.file)
    except (OSError, CaptureFileError) as exc:
        return _fail(f"cannot read {args.file}: {exc}")
    with store:
        if args.frame is not None:
            if args.frame > len(store):
                return _fail(f"there is no frame {args.frame} (the capture has {len(store)})")
            which = stream_of(store.dissect(args.frame - 1))
            if which is None:
                return _fail(f"frame {args.frame} isn't part of a TCP or UDP stream")
        else:
            which = ("tcp", args.tcp) if args.tcp is not None else ("udp", args.udp)
        try:
            stream = follow(store, *which)
        except LookupError as exc:
            return _fail(str(exc))
    side = {"both": None, "a": 0, "b": 1}[args.side]
    if args.format == "raw":
        sys.stdout.flush()
        sys.stdout.buffer.write(stream.data(side))
        sys.stdout.buffer.flush()
        return 0
    a_bytes, b_bytes = stream.byte_counts()
    _status(f"Follow {stream.kind.upper()} stream {stream.index} ({stream.filter}): "
            f"A {stream.endpoints[0]} sent {a_bytes:,} bytes, "
            f"B {stream.endpoints[1]} sent {b_bytes:,} bytes, {len(stream.frames)} packets")
    _out(stream.text(side, hex_dump=args.format == "hex"))
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    try:
        display_filter = _display_filter(args)
    except FilterError as exc:
        return _filter_error(exc)
    try:
        store = PacketStore.open(args.file)
    except (OSError, CaptureFileError) as exc:
        return _fail(f"cannot read {args.file}: {exc}")
    interval = int((args.io or 1) * 1_000_000_000)
    with store:
        stats = Statistics(interval)
        for i in range(len(store)):
            d = store.dissect(i)
            if display_filter is None or display_filter.matches(d):
                stats.add(d)
    chosen = [args.hierarchy, args.conversations, args.endpoints, args.io, args.experts]
    sections = []
    if args.hierarchy or not any(chosen):
        sections.append(printing.hierarchy_text(stats))
    if args.conversations or not any(chosen):
        sections.append(printing.conversations_text(stats, args.conversations or "ipv4"))
    if args.endpoints:
        sections.append(printing.endpoints_text(stats, args.endpoints))
    if args.io:
        sections.append(printing.io_text(stats))
    if args.experts or not any(chosen):
        sections.append(printing.experts_text(stats, full=args.experts))
    _out("\n\n".join(sections))
    return 0


def cmd_oui(args: argparse.Namespace) -> int:
    if args.oui_action == "lookup":
        db = resolve.vendors()
        vendor = db.lookup(args.mac)
        if vendor is None and resolve._mac_bytes(args.mac) is None:
            return _fail(f"{args.mac!r} isn't a MAC address")
        _out(f"{db.label(args.mac)}  ({vendor or 'unknown vendor'})")
        if vendor is None and not resolve.oui_path().exists():
            _status("tip: 'sniffer oui update' downloads the IEEE vendor list")
        return 0
    _status(f"Downloading {resolve.IEEE_OUI_URL} ...")
    try:
        count = resolve.download_ieee()
    except (OSError, ValueError) as exc:
        return _fail(f"download failed: {exc}")
    _status(f"Saved {count:,} vendors to {resolve.oui_path()}")
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    try:
        store = PacketStore.open(args.file)
    except (OSError, CaptureFileError) as exc:
        return _fail(f"cannot read {args.file}: {exc}")
    with store:
        _out(printing.capture_info(store, indexed_in=time.perf_counter() - started))
        if store.warning:
            _status(f"warning: {store.warning}")
    return 0


# --- helpers --------------------------------------------------------------------


def _display_filter(args: argparse.Namespace) -> DisplayFilter | None:
    text = getattr(args, "display_filter", None)
    return compile_filter(text) if text else None


def _filter_error(exc: FilterError) -> int:
    print(f"error: invalid display filter: {exc.message}", file=sys.stderr)
    print(exc.caret(indent="    "), file=sys.stderr)
    return 1


def _show(frames: Iterable[Frame], args: argparse.Namespace,
          display_filter: DisplayFilter | None = None) -> Iterator[Frame]:
    """Pass through the frames that match ``display_filter`` (all without one), printing
    each as a list row or (-V) a full tree, plus (-x) hex. Every frame is dissected in
    order either way, so times and (later) stream state stay right."""
    quiet = getattr(args, "quiet", False)
    columns = getattr(args, "extra_columns", [])
    fields = getattr(args, "field", [])
    alerts = getattr(args, "alerts", False)
    session = Session()
    host = cli_features.SessionHost(session, alerts) if columns or alerts else None
    printed_header = False
    for index, frame in enumerate(frames):
        if quiet and display_filter is None and host is None:
            yield frame
            continue
        d = session.dissect(frame)
        if host is not None:
            host.see(index, d)
            frame = _with_process_comment(frame, index, host)
        if display_filter is not None and not display_filter.matches(d):
            continue
        if not quiet:
            if fields:
                _out("\t".join(",".join(printing.field_texts(d, f)) for f in fields))
            elif args.verbose:
                _out(printing.tree_text(d.tree))
            else:
                if not printed_header:
                    _out(printing.header([c.title for c in columns]))
                    printed_header = True
                names = session.state.get("names", {}) if getattr(args, "resolve", False) else None
                extra = [c.text(d, host) for c in columns]
                _out(printing.packet_line(d, names=names, extra=extra))
            if args.hex:
                _out(printing.sources_hexdump(d))
            if args.verbose or args.hex:
                _out("")
        if host is not None and alerts:
            for alert in host.new_alerts():
                _out(cli_features.alert_line(alert))
        sys.stdout.flush()
        yield frame


def _with_process_comment(frame: Frame, index: int, host) -> Frame:
    """Saving a capture: note which program owns each conversation on its first packet."""
    mapping = host.observers.get("processes")
    process = mapping.first_packets.get(index) if mapping is not None else None
    if process is None:
        return frame
    return dataclasses.replace(frame, comments=frame.comments + (process.comment(),))


def _out(text: str) -> None:
    """Print, swapping the → arrow for -> when the console or pipe can't show it."""
    encoding = sys.stdout.encoding or "utf-8"
    try:
        text.encode(encoding)
    except UnicodeEncodeError:
        text = text.replace("→", "->")
    print(text)


@contextlib.contextmanager
def _ctrl_break_interrupts() -> Iterator[None]:
    """On Windows, make Ctrl+Break stop a capture cleanly, the same way Ctrl+C does."""
    sigbreak = getattr(signal, "SIGBREAK", None)
    if sigbreak is None or threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = signal.signal(sigbreak, signal.default_int_handler)
    try:
        yield
    finally:
        signal.signal(sigbreak, previous)


def _positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive whole number")
    return value


def _positive_float(text: str) -> float:
    value = float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return value


def _status(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def _fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1
