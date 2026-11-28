"""Command-line commands for the extra features: plugins, alerts, devices, domains,
export, shell and geoip; plus the extra columns and alerts of ``read``/``capture``."""

from __future__ import annotations

import argparse
import code
import sys
from datetime import datetime

from sniffer import geo
from sniffer.analysis.columns import field_column
from sniffer.extensions import EXTENSIONS, ColumnSpec
from sniffer.features import attach_features, load_features
from sniffer.fileio import CaptureFileError


def load_extensions(args: argparse.Namespace) -> None:
    """Built-in features, then your plugins (unless --no-plugins); report broken plugins."""
    from sniffer.core.engine import load_builtin_dissectors
    from sniffer.plugins import default_manager

    load_builtin_dissectors()
    load_features()
    if getattr(args, "no_plugins", False):
        return
    for plugin in default_manager().load_all():
        if plugin.error:
            print(f"warning: plugin {plugin.name} didn't load: {plugin.error}", file=sys.stderr)


def add_commands(commands) -> None:
    p = commands.add_parser("plugins", help="list the plugins found and what they add",
                            description="List plugins in your plugin folders.")
    p.set_defaults(handler=cmd_plugins)

    p = commands.add_parser("alerts", help="run the alert rules over a capture file",
                            description="Run the alert rules (port scans, ARP spoofing, "
                            "cleartext passwords, new domains, plugin rules) over a file.")
    p.add_argument("file", nargs="?", help="the capture file (not needed with --rules)")
    p.add_argument("--learn-domains", action="store_true",
                   help="add the domains this file contacts to your known list")
    p.add_argument("--rules", action="store_true", help="list the rules and exit")
    p.set_defaults(handler=cmd_alerts)

    p = commands.add_parser("devices", help="devices seen on the local network",
                            description="The device inventory of a capture file.")
    p.add_argument("file")
    p.set_defaults(handler=cmd_devices)

    p = commands.add_parser("domains", help="traffic per domain name",
                            description="Traffic grouped by server name (TLS/QUIC SNI, "
                            "HTTP Host, DNS answers).")
    p.add_argument("file")
    p.add_argument("--by-domain", action="store_true",
                   help="add up per registrable domain (google.com) instead of per host")
    p.add_argument("-n", "--top", type=int, default=30, help="rows to show (default 30)")
    p.set_defaults(handler=cmd_domains)

    p = commands.add_parser("export", help="export packets as JSON, CSV, HAR, ...",
                            description="Export packets with a built-in or plugin exporter.")
    p.add_argument("file")
    p.add_argument("-F", "--format", required=True,
                   help="exporter name or extension: json, csv, har, or a plugin's")
    p.add_argument("-o", "--output", required=True, help="file to write")
    p.add_argument("-Y", "--display-filter", metavar="FILTER", help="only matching packets")
    p.add_argument("-C", "--column", action="append", default=[], metavar="TITLE",
                   help="extra column for CSV/JSON (a column title, or field:NAME)")
    p.set_defaults(handler=cmd_export)

    p = commands.add_parser("shell", help="a Python console on a capture file",
                            description="Interactive Python with the capture loaded.")
    p.add_argument("file")
    p.set_defaults(handler=cmd_shell)

    p = commands.add_parser("profiles", help="configuration profiles: list, create, switch",
                            description="Profiles keep their own coloring rules, columns, "
                            "alert rules and known domains.")
    action = p.add_subparsers(dest="action")
    action.add_parser("list", help="the profiles (the one in use is marked)")
    new = action.add_parser("new", help="create a profile")
    new.add_argument("name")
    new.add_argument("--copy", metavar="FROM", help="start from another profile's settings")
    use = action.add_parser("use", help="switch to a profile (for the window too)")
    use.add_argument("name")
    rename = action.add_parser("rename", help="rename a profile")
    rename.add_argument("old")
    rename.add_argument("new")
    delete = action.add_parser("delete", help="delete a profile and its settings")
    delete.add_argument("name")
    p.set_defaults(handler=cmd_profiles)

    p = commands.add_parser("geoip", help="GeoIP/ASN databases: download, look up",
                            description="Country and network owner of IP addresses.")
    action = p.add_subparsers(dest="action", required=True)
    action.add_parser("update", help="download the free DB-IP Lite databases (~20 MB)")
    lookup = action.add_parser("lookup", help="where an IP address is")
    lookup.add_argument("address")
    p.set_defaults(handler=cmd_geoip)


def add_column_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("-C", "--column", action="append", default=[], metavar="TITLE",
                   help="add a column before Info: Process, Country, AS, a plugin's column, "
                   "or field:NAME (e.g. field:dns.qry.name)")
    p.add_argument("-e", "--field", action="append", default=[], metavar="FIELD",
                   help="print only these fields' values, tab-separated (like tshark -T "
                   "fields); repeat for more")
    p.add_argument("--alerts", action="store_true",
                   help="print alerts (port scans, cleartext passwords, ...) as they happen")


def resolve_columns(titles: list[str]) -> list[ColumnSpec]:
    load_features()
    columns = []
    for title in titles:
        if title.startswith("field:"):
            columns.append(field_column(title[6:]))
            continue
        match = next((c for c in EXTENSIONS.columns if c.title.lower() == title.lower()), None)
        if match is None:
            known = ", ".join(c.title for c in EXTENSIONS.columns)
            raise LookupError(f"no column called {title!r} (try one of: {known}, or field:NAME)")
        columns.append(match)
    return columns


class SessionHost:
    """What observers and columns expect of a store, for one-pass ``read``/``capture``."""

    def __init__(self, session, alerts: bool):
        self.session = session
        self.observers: dict = {}
        self.observer_errors: dict = {}
        self._factories = {}
        attach_features(self, None)
        if not alerts:
            self.observers.pop("alerts", None)
        self._printed = 0

    @property
    def names(self) -> dict:
        return self.session.state.setdefault("names", {})

    def attach_observer(self, name, factory):
        from sniffer.core.store import _make

        self.observers[name] = _make(factory, self)
        return self.observers[name]

    def detach_observer(self, name):
        self.observers.pop(name, None)

    def comments(self, index):
        return ()

    def see(self, index: int, dissection) -> None:
        for name, observer in self.observers.items():
            if name not in self.observer_errors:
                try:
                    observer.packet(index, dissection)
                except Exception as exc:
                    self.observer_errors[name] = str(exc)

    def new_alerts(self) -> list:
        engine = self.observers.get("alerts")
        if engine is None:
            return []
        fresh = engine.alerts[self._printed:]
        self._printed = len(engine.alerts)
        return fresh


def alert_line(alert) -> str:
    return f"  !! [{alert.severity}] {alert.rule}: {alert.message}"


# --- commands -----------------------------------------------------------------------------------


def _open_store(path):
    from sniffer.core.store import PacketStore

    try:
        store = PacketStore.open(path)
    except (OSError, CaptureFileError) as exc:
        print(f"error: cannot read {path}: {exc}", file=sys.stderr)
        return None
    attach_features(store)
    store.analyze()
    return store


def cmd_plugins(args) -> int:
    from sniffer.plugins import default_manager

    if getattr(args, "no_plugins", False):
        print("(--no-plugins: nothing loaded)")
        return 0
    manager = default_manager()
    found = manager.load_all()
    print("Plugin folders:")
    for folder in manager.dirs:
        print(f"  {folder}{'' if folder.is_dir() else '  (not created yet)'}")
    print()
    if not found:
        print("No plugins found. Drop a .py file in one of the folders above.")
        return 0
    for plugin in found:
        state = f"ERROR: {plugin.error}" if plugin.error else plugin.summary()
        print(f"{plugin.name:<20} {state}")
        if plugin.description:
            print(f"{'':<20} {plugin.description}")
    return 1 if any(p.error for p in found) else 0


def cmd_alerts(args) -> int:
    from sniffer.analysis.alerts import configured_rules
    from sniffer.features.alert_rules import learn_domains

    load_features()
    if args.rules:
        for rule in configured_rules():
            state = "on " if rule.enabled else "off"
            settings = ", ".join(f"{k}={v}" for k, v in rule.settings.items())
            print(f"[{state}] {rule.name:<24} {rule.severity:<8} {rule.description}"
                  + (f" ({settings})" if settings else ""))
        return 0
    if not args.file:
        print("error: give a capture file (or --rules to list the rules)", file=sys.stderr)
        return 2
    store = _open_store(args.file)
    if store is None:
        return 1
    with store:
        engine = store.observers["alerts"]
        for alert in engine.alerts:
            when = datetime.fromtimestamp(alert.time_ns / 1e9).strftime("%H:%M:%S")
            print(f"{alert.number:>7}  {when}  {alert.severity:<8}  {alert.rule}: {alert.message}")
        counts = engine.counts()
        print(f"\n{len(engine.alerts)} alerts: {counts['critical']} critical, "
              f"{counts['warning']} warnings, {counts['info']} info")
        for name, error in engine.errors.items():
            print(f"warning: rule {name!r} was switched off: {error}", file=sys.stderr)
        if args.learn_domains:
            seen = engine.state("New domain").get("seen", set())
            added = learn_domains(seen)
            print(f"{added} domains added to your known list")
    return 0


def cmd_devices(args) -> int:
    store = _open_store(args.file)
    if store is None:
        return 1
    with store:
        rows = store.observers["devices"].rows()
        print(f"{'MAC':<17}  {'Vendor':<22}  {'Addresses':<30}  {'Name':<20}  "
              f"{'System':<14}  {'Packets':>8}")
        for device in rows:
            addresses = ", ".join(str(a) for a in list(device.addresses)[:3])
            name = ", ".join(list(device.names)[:2])
            system = "router" if device.is_router else device.system
            print(f"{device.mac:<17}  {device.vendor[:22]:<22}  {addresses[:30]:<30}  "
                  f"{name[:20]:<20}  {system[:14]:<14}  {device.packets:>8}")
        print(f"\n{len(rows)} devices")
    return 0


def cmd_domains(args) -> int:
    store = _open_store(args.file)
    if store is None:
        return 1
    with store:
        rows = store.observers["domains"].rows(by_domain=args.by_domain)
        print(f"{'Name':<40}  {'Bytes':>12}  {'Packets':>8}  {'Conns':>5}  Protocols")
        for row in rows[: args.top]:
            print(f"{row.name[:40]:<40}  {row.bytes:>12,}  {row.packets:>8}  "
                  f"{row.connections:>5}  {', '.join(sorted(row.protocols))}")
        total = sum(r.bytes for r in rows)
        print(f"\n{len(rows)} names, {total:,} bytes")
    return 0


def cmd_export(args) -> int:
    from sniffer.features.exporters import export_packets, find_exporter
    from sniffer.filter import FilterError, compile_filter

    load_features()
    exporter = find_exporter(args.format)
    if exporter is None:
        names = ", ".join(e.name for e in EXTENSIONS.exporters)
        print(f"error: no exporter {args.format!r} (choose from {names})", file=sys.stderr)
        return 2
    try:
        columns = resolve_columns(args.column)
        test = compile_filter(args.display_filter) if args.display_filter else None
    except (LookupError, FilterError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    store = _open_store(args.file)
    if store is None:
        return 1
    with store:
        indices = [i for i in range(len(store)) if test is None or test.matches(store.dissect(i))]
        count = export_packets(store, exporter, args.output, indices, columns=columns)
    print(f"{count} packets exported to {args.output} ({exporter.name})")
    return 0


def cmd_shell(args) -> int:
    from sniffer.features.console import BANNER, namespace

    store = _open_store(args.file)
    if store is None:
        return 1
    with store:
        code.interact(banner=f"{BANNER}\n\n{args.file}: {len(store)} packets",
                      local=namespace(store), exitmsg="")
    return 0


def cmd_profiles(args) -> int:
    from sniffer import paths

    try:
        if args.action == "new":
            folder = paths.create_profile(args.name, args.copy)
            print(f"Created profile {args.name.strip()!r} in {folder}")
        elif args.action == "use":
            paths.set_active_profile(args.name)
            print(f"Now using profile {args.name!r}")
        elif args.action == "rename":
            paths.rename_profile(args.old, args.new)
            print(f"Renamed {args.old!r} to {args.new.strip()!r}")
        elif args.action == "delete":
            paths.delete_profile(args.name)
            print(f"Deleted profile {args.name!r}")
        else:
            active = paths.active_profile()
            for name in paths.list_profiles():
                print(f"{'*' if name == active else ' '} {name:<24} {paths.profile_dir(name)}")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_geoip(args) -> int:
    if args.action == "update":
        print("Downloading the DB-IP Lite databases (country and ASN)...")
        try:
            saved = geo.download_dbip()
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        for path in saved:
            print(f"  {path} ({path.stat().st_size:,} bytes)")
        print(geo.ATTRIBUTION)
        return 0
    databases = geo.databases()
    if not databases:
        print(f"No GeoIP databases in {geo.geoip_dir()}. Run 'sniffer geoip update'.",
              file=sys.stderr)
        return 1
    try:
        where = geo.locate(args.address)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(where.label() or "not found (private, or not in the databases)")
    return 0
