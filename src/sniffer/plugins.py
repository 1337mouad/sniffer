"""Loading, unloading and reloading plugins.

A plugin is a ``.py`` file (or a folder with ``__init__.py``) in a plugins folder:

* ``%APPDATA%\\sniffer\\plugins`` (yours, wherever sniffer is installed);
* ``plugins/`` in the project, when running from the source tree;
* or the folders in ``$SNIFFER_PLUGIN_PATH`` (separated by ``;``), which replace both.

Files starting with ``_`` are skipped. While a plugin runs its top level, everything it
registers is recorded: dissectors, dissector-table entries, heuristics and fields (by
comparing the registries before and after), and columns, alerts, ... (tagged with its
name). Unloading undoes all of it, restoring anything it had replaced, so a plugin can be
edited and reloaded while the window is open.

Plugins are Python code that runs with your permissions: only add files you trust.
"""

from __future__ import annotations

import contextlib
import importlib.util
import os
import sys
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType

from sniffer.core.engine import load_builtin_dissectors
from sniffer.core.fields import FIELDS
from sniffer.core.registry import REGISTRY
from sniffer.extensions import EXTENSIONS
from sniffer.paths import config_dir

ENV_VAR = "SNIFFER_PLUGIN_PATH"
MODULE_PREFIX = "sniffer_plugin_"


def default_plugin_dirs() -> list[Path]:
    override = os.environ.get(ENV_VAR)
    if override is not None:
        return [Path(p) for p in override.split(os.pathsep) if p.strip()]
    dirs = [config_dir() / "plugins"]
    if getattr(sys, "frozen", False):  # the packaged app: plugins/ next to sniffer.exe
        dirs.append(Path(sys.executable).parent / "plugins")
        return dirs
    project = Path(__file__).resolve().parents[2] / "plugins"  # src/sniffer/ -> project
    if project.is_dir() and (project.parent / "pyproject.toml").is_file():
        dirs.append(project)
    return dirs


@dataclass
class _Snapshot:
    dissectors: dict
    tables: dict
    heuristics: dict
    fields: set

    @classmethod
    def take(cls) -> _Snapshot:
        return cls(dict(REGISTRY.dissectors),
                   {name: dict(table.items()) for name, table in REGISTRY.tables.items()},
                   {name: list(entries) for name, entries in REGISTRY.heuristics.items()},
                   {f.abbrev for f in FIELDS})


@dataclass
class Plugin:
    name: str
    path: Path  # the .py file (or the folder's __init__.py)
    module: ModuleType | None = None
    error: str | None = None  # why it didn't load
    description: str = ""
    mtime: float = 0.0
    # what it registered, to undo: name -> replaced dissector (None if new), ...
    dissectors: dict = field(default_factory=dict)
    table_entries: list = field(default_factory=list)  # (table, key, replaced name or None)
    heuristics: list = field(default_factory=list)  # (table, entry)
    replaced_heuristics: list = field(default_factory=list)  # (table, entry) it pushed out
    fields: list = field(default_factory=list)

    @property
    def loaded(self) -> bool:
        return self.module is not None

    def summary(self) -> str:
        """What it adds, for the plugin list: "1 dissector, 2 columns, ..."."""
        parts = []
        counts = {"dissector": len(self.dissectors), "field": len(self.fields),
                  "port": len(self.table_entries), "heuristic": len(self.heuristics)}
        for kind, items in EXTENSIONS.owned_by(self.name).items():
            counts[kind.rstrip("s").replace("_", " ")] = len(items)
        for kind, count in counts.items():
            if count:
                parts.append(f"{count} {kind}{'s' if count != 1 else ''}")
        return ", ".join(parts) or "nothing"


class PluginManager:
    def __init__(self, dirs: list[Path] | None = None):
        self.dirs = list(default_plugin_dirs() if dirs is None else dirs)
        self.plugins: dict[str, Plugin] = {}

    # --- finding ---------------------------------------------------------------------------

    def discover(self) -> dict[str, Path]:
        """Plugin name -> file, for every plugin in the folders (the first folder wins)."""
        found: dict[str, Path] = {}
        for folder in self.dirs:
            if not folder.is_dir():
                continue
            for entry in sorted(folder.iterdir()):
                if entry.name.startswith(("_", ".")):
                    continue
                if entry.suffix == ".py" and entry.is_file():
                    found.setdefault(entry.stem, entry)
                elif entry.is_dir() and (entry / "__init__.py").is_file():
                    found.setdefault(entry.name, entry / "__init__.py")
        return found

    # --- loading ---------------------------------------------------------------------------

    def load_all(self) -> list[Plugin]:
        load_builtin_dissectors()
        for name, path in self.discover().items():
            if name not in self.plugins:
                self.load(name, path)
        EXTENSIONS.notify()
        return list(self.plugins.values())

    def load(self, name: str, path: Path) -> Plugin:
        """Run one plugin, recording what it registers. A failure is kept in ``error``
        (with nothing left registered); it never raises."""
        load_builtin_dissectors()
        if name in self.plugins:  # loading again means reloading
            self.unload(name)
        EXTENSIONS.remove_owner(name)  # leftovers from another manager
        plugin = Plugin(name, path)
        self.plugins[name] = plugin
        with contextlib.suppress(OSError):
            plugin.mtime = _mtime(path)
        before = _Snapshot.take()
        module_name = MODULE_PREFIX + name
        try:
            spec = importlib.util.spec_from_file_location(
                module_name, path,
                submodule_search_locations=[str(path.parent)] if path.name == "__init__.py"
                else None)
            if spec is None or spec.loader is None:
                raise ImportError(f"can't load {path}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            with EXTENSIONS.owned(name):
                spec.loader.exec_module(module)
        except BaseException as exc:  # noqa: BLE001 - a plugin's SystemExit mustn't close us
            if isinstance(exc, KeyboardInterrupt):
                raise
            plugin.error = _describe(exc, path)
            self._record(plugin, before)
            self._undo(plugin)
            sys.modules.pop(module_name, None)
            return plugin
        plugin.module = module
        plugin.description = (module.__doc__ or "").strip().split("\n")[0]
        self._record(plugin, before)
        return plugin

    def unload(self, name: str) -> None:
        plugin = self.plugins.pop(name, None)
        if plugin is None:
            return
        self._undo(plugin)
        sys.modules.pop(MODULE_PREFIX + name, None)
        for module_name in [m for m in sys.modules if m.startswith(MODULE_PREFIX + name + ".")]:
            del sys.modules[module_name]

    def reload(self, name: str) -> Plugin | None:
        path = self.discover().get(name)
        self.unload(name)
        if path is None:  # deleted
            return None
        return self.load(name, path)

    def reload_changed(self) -> list[str]:
        """Reload plugins whose files changed, load new ones, unload deleted ones.
        Returns the names that changed (listeners are notified if any did)."""
        found = self.discover()
        changed = []
        for name in list(self.plugins):
            if name not in found:
                self.unload(name)
                changed.append(name)
        for name, path in found.items():
            plugin = self.plugins.get(name)
            try:
                stamp = _mtime(path)
            except OSError:
                continue
            if plugin is None or plugin.path != path or stamp != plugin.mtime:
                self.unload(name)
                self.load(name, path)
                changed.append(name)
        if changed:
            EXTENSIONS.notify()
        return changed

    def unload_all(self) -> None:
        for name in list(self.plugins):
            self.unload(name)
        EXTENSIONS.notify()

    # --- bookkeeping -----------------------------------------------------------------------

    @staticmethod
    def _record(plugin: Plugin, before: _Snapshot) -> None:
        for name, dissector in REGISTRY.dissectors.items():
            if before.dissectors.get(name) is not dissector:
                plugin.dissectors[name] = before.dissectors.get(name)
        for table_name, table in REGISTRY.tables.items():
            old = before.tables.get(table_name, {})
            for key, value in table.items():
                if old.get(key) != value or key not in old:
                    plugin.table_entries.append((table_name, key, old.get(key)))
        for table_name, entries in REGISTRY.heuristics.items():
            old = before.heuristics.get(table_name, [])
            for entry in entries:
                if entry not in old:
                    plugin.heuristics.append((table_name, entry))
            for entry in old:
                if entry not in entries:  # re-registering a name replaces its entry
                    plugin.replaced_heuristics.append((table_name, entry))
        plugin.fields = [f.abbrev for f in FIELDS if f.abbrev not in before.fields]

    @staticmethod
    def _undo(plugin: Plugin) -> None:
        for name, previous in plugin.dissectors.items():
            if previous is None:
                REGISTRY.dissectors.pop(name, None)
            else:
                REGISTRY.dissectors[name] = previous
        for table_name, key, previous in plugin.table_entries:
            table = REGISTRY.table(table_name)
            if previous is None:
                table.remove(key)
            else:
                table.add(key, previous)
        for table_name, entry in plugin.heuristics:
            entries = REGISTRY.heuristics.get(table_name, [])
            if entry in entries:
                entries.remove(entry)
        for table_name, entry in plugin.replaced_heuristics:
            REGISTRY.heuristics.setdefault(table_name, []).append(entry)
        for abbrev in plugin.fields:
            FIELDS.unregister(abbrev)
        EXTENSIONS.remove_owner(plugin.name)
        plugin.dissectors, plugin.table_entries, plugin.fields = {}, [], []
        plugin.heuristics, plugin.replaced_heuristics = [], []


_default: PluginManager | None = None


def default_manager() -> PluginManager:
    """The manager for your plugin folders (one per program, so plugins load once)."""
    global _default
    dirs = default_plugin_dirs()
    if _default is None or _default.dirs != dirs:
        if _default is not None:
            _default.unload_all()
        _default = PluginManager(dirs)
    return _default


def _mtime(path: Path) -> float:
    if path.name == "__init__.py":  # a folder plugin: its newest file
        return max(p.stat().st_mtime for p in path.parent.rglob("*.py"))
    return path.stat().st_mtime


def _describe(exc: BaseException, path: Path) -> str:
    """The error, pointing at the plugin's own line when there is one."""
    frames = [f for f in traceback.extract_tb(exc.__traceback__)
              if Path(f.filename).resolve().is_relative_to(path.parent.resolve())]
    where = f" (line {frames[-1].lineno})" if frames else ""
    if isinstance(exc, SyntaxError) and exc.lineno:
        where = f" (line {exc.lineno})"
    return f"{type(exc).__name__}{where}: {exc}"
