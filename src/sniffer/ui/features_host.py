"""Brings plugins and the feature panels and columns into the window.

* Columns: View > Columns (yours from "Apply as Column", plugins', Process, Country, AS).
* Panels: View > Panels (alerts, bookmarks, devices, domains, bandwidth, Python console,
  and plugins' panels), as dock widgets.
* Edit: mark packets and write comments. File > Export Packet Dissections (JSON, CSV, HAR,
  plugins' exporters). Tools: plugins, alert rules, known domains, GeoIP databases.
* Plugins are reloaded when their files are saved; everything that depends on them
  (columns, colors, alerts, analysis) is rebuilt.
* While capturing, a process monitor names the program behind each connection.
"""

from __future__ import annotations

import os

from PySide6.QtCore import QFileSystemWatcher, QObject, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import (
    QDialog,
    QDockWidget,
    QFileDialog,
    QInputDialog,
    QLabel,
    QMenu,
    QMessageBox,
    QProgressDialog,
    QToolButton,
)

from sniffer import geo
from sniffer.analysis.alerts import configured_rules, save_config
from sniffer.analysis.coloring import ColoringRule
from sniffer.analysis.columns import (
    available_columns,
    column_choices,
    field_column,
    load_user_columns,
    save_column_choices,
    save_user_columns,
)
from sniffer.extensions import EXTENSIONS
from sniffer.features import attach_features, load_features, processes
from sniffer.features.alert_rules import learn_domains
from sniffer.features.exporters import export_packets
from sniffer.paths import active_profile, config_dir, list_profiles, set_active_profile
from sniffer.plugins import default_manager
from sniffer.ui.panels import SEVERITY_COLORS, PanelContext
from sniffer.ui.plugin_dialogs import AlertRulesDialog, PluginsDialog, ProfilesDialog

AREAS = {"bottom": Qt.DockWidgetArea.BottomDockWidgetArea,
         "right": Qt.DockWidgetArea.RightDockWidgetArea,
         "left": Qt.DockWidgetArea.LeftDockWidgetArea}


class _Task(QThread):
    """Run a function off the GUI thread (a download)."""

    done = Signal(object, object)  # result, error

    def __init__(self, function, parent=None):
        super().__init__(parent)
        self._function = function

    def run(self) -> None:
        try:
            self.done.emit(self._function(), None)
        except Exception as exc:
            self.done.emit(None, exc)


class FeatureHost(QObject):
    def __init__(self, window):
        super().__init__(window)
        import sniffer.ui.panels  # noqa: F401 - registers the built-in panels

        load_features()
        self.window = window
        self.settings = window.settings
        self.context = PanelContext(window, self)
        self.manager = default_manager()
        self.user_columns = load_user_columns()
        self.docks: dict[object, QDockWidget] = {}
        self.plugin_errors = [p for p in self.manager.load_all() if p.error]
        EXTENSIONS.subscribe(self._extensions_changed)
        self._build_actions()
        self._build_menus()
        self._build_status()
        self.watcher = QFileSystemWatcher(self)
        self.watcher.directoryChanged.connect(self._schedule_reload)
        self.watcher.fileChanged.connect(self._schedule_reload)
        self._reload_timer = QTimer(self)
        self._reload_timer.setSingleShot(True)
        self._reload_timer.setInterval(400)
        self._reload_timer.timeout.connect(self.reload_plugins)
        self._watch()
        self.sync_docks()
        self.apply_columns()
        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self.refresh)
        self.refresh_timer.start(1000)
        if self.plugin_errors:
            names = ", ".join(p.name for p in self.plugin_errors)
            window.statusBar().showMessage(f"Plugins that didn't load: {names} (Tools > "
                                           "Plugins)", 15000)

    # --- building ---------------------------------------------------------------------------

    def _action(self, text, slot, shortcut=None) -> QAction:
        action = QAction(text, self.window)
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        action.triggered.connect(lambda _=False: slot())
        return action

    def _build_actions(self) -> None:
        self.mark_action = self._action("&Mark/Unmark Packet", self.toggle_mark, "Ctrl+M")
        self.next_mark_action = self._action("Next Mark", lambda: self.go_to_mark(1),
                                             "Ctrl+Shift+N")
        self.previous_mark_action = self._action("Previous Mark", lambda: self.go_to_mark(-1),
                                                 "Ctrl+Shift+B")
        self.unmark_all_action = self._action("Unmark All", self.unmark_all)
        self.comment_action = self._action("Packet &Comment...", self.edit_comment,
                                           "Ctrl+Alt+C")
        self.profiles_action = self._action("Configuration &Profiles...", self.manage_profiles,
                                            "Ctrl+Shift+A")
        self.delete_comments_action = self._action("Delete Packet Comments",
                                                   self.delete_comments)

    def _build_menus(self) -> None:
        w = self.window
        bar = w.menuBar()
        edit = QMenu("&Edit", w)
        for action in (self.mark_action, self.next_mark_action, self.previous_mark_action,
                       self.unmark_all_action):
            edit.addAction(action)
        edit.addSeparator()
        edit.addAction(self.comment_action)
        edit.addAction(self.delete_comments_action)
        edit.addSeparator()
        edit.addAction(self.profiles_action)
        bar.insertMenu(w.capture_menu.menuAction(), edit)
        self.edit_menu = edit
        self.export_menu = QMenu("Export Packet &Dissections", w)
        self.export_menu.aboutToShow.connect(self._fill_export_menu)
        w.file_menu.insertMenu(w.close_action, self.export_menu)
        self.columns_menu = QMenu("&Columns", w)
        self.columns_menu.aboutToShow.connect(lambda: self._fill_columns_menu(self.columns_menu))
        self.panels_menu = QMenu("&Panels", w)
        self.panels_menu.aboutToShow.connect(self._fill_panels_menu)
        first = w.view_menu.actions()[0]
        w.view_menu.insertMenu(first, self.columns_menu)
        w.view_menu.insertMenu(first, self.panels_menu)
        w.view_menu.insertSeparator(first)
        tools = QMenu("&Tools", w)
        tools.addAction(self._action("&Plugins...", self.show_plugins))
        tools.addAction(self._action("&Reload Plugins", self.reload_all_plugins, "F6"))
        tools.addAction(self._action("Open Plugins &Folder", self.open_plugins_folder))
        tools.addSeparator()
        tools.addAction(self._action("&Alert Rules...", self.edit_alert_rules))
        tools.addAction(self._action("Mark Seen &Domains as Known", self.learn_domains))
        tools.addSeparator()
        tools.addAction(self._action("Download &GeoIP Databases...", self.download_geoip))
        bar.insertMenu(w.help_menu.menuAction(), tools)
        self.tools_menu = tools
        header = w.packet_list.horizontalHeader()
        header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header.customContextMenuRequested.connect(self._header_menu)
        w.details.columnRequested.connect(self.add_user_column)

    def _build_status(self) -> None:
        self.profile_button = QToolButton()
        self.profile_button.setAutoRaise(True)
        self.profile_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.profile_menu = QMenu(self.profile_button)
        self.profile_menu.aboutToShow.connect(self._fill_profile_menu)
        self.profile_button.setMenu(self.profile_menu)
        self.profile_button.setToolTip("Configuration profile: coloring rules, columns, "
                                       "alert rules and known domains")
        self._update_profile_button()
        self.window.statusBar().addPermanentWidget(self.profile_button)
        self.alert_button = QToolButton()
        self.alert_button.setAutoRaise(True)
        self.alert_button.clicked.connect(lambda: self.show_panel("Alerts"))
        self.alert_button.hide()
        self.window.statusBar().addPermanentWidget(self.alert_button)

    def shutdown(self) -> None:
        processes.stop_monitor()
        self.refresh_timer.stop()
        EXTENSIONS.unsubscribe(self._extensions_changed)

    # --- the capture ------------------------------------------------------------------------

    def store_changed(self, store) -> None:
        """A new capture or file: give it the observers, alerts and columns."""
        if store is not None:
            attach_features(store)
            store.set_columns(self.visible_columns())
        self.window.model.set_extra_columns(self.visible_columns())
        self.refresh()

    def capture_started(self) -> None:
        if processes.start_monitor() is not None and "Process" not in self._hidden():
            self._show_column_titles(["Process"])

    def capture_stopped(self) -> None:
        processes.stop_monitor()

    def extra_comments(self):
        """For saving: "Process: ..." comments on each conversation's first packet."""
        store = self.window.store
        mapping = store.observers.get("processes") if store is not None else None
        return mapping.comments_for if mapping is not None and mapping.first_packets else None

    def reanalyze(self) -> None:
        """Dissectors, rules or observers changed: work everything out again."""
        w = self.window
        store = w.store
        if store is None:
            return
        attach_features(store)
        store.set_columns(self.visible_columns())
        store.reset_analysis()
        w.model.set_extra_columns(self.visible_columns())
        w.updater.reset()
        w._show_packet(w._selected_packet())

    # --- columns ----------------------------------------------------------------------------

    def _shown(self) -> list[str]:
        return column_choices()[0]

    def _hidden(self) -> list[str]:
        return column_choices()[1]

    def visible_columns(self) -> list:
        shown, hidden = set(self._shown()), set(self._hidden())
        result = []
        for spec in available_columns(self.user_columns):
            if spec.title in shown or (spec.title not in hidden
                                       and (spec.visible or spec in self.user_columns)):
                result.append(spec)
        return result

    def apply_columns(self) -> None:
        columns = self.visible_columns()
        if self.window.store is not None:
            self.window.store.set_columns(columns)
        self.window.model.set_extra_columns(columns)

    def set_column_visible(self, title: str, visible: bool) -> None:
        shown = [t for t in self._shown() if t != title]
        hidden = [t for t in self._hidden() if t != title]
        (shown if visible else hidden).append(title)
        save_column_choices(shown, hidden)
        self.apply_columns()

    def _show_column_titles(self, titles) -> None:
        shown = self._shown()
        hidden = [t for t in self._hidden() if t not in titles]
        save_column_choices(shown + [t for t in titles if t not in shown], hidden)
        self.apply_columns()

    def add_user_column(self, abbrev: str) -> None:
        if not any(c.field == abbrev for c in self.user_columns):
            self.user_columns.append(field_column(abbrev))
            save_user_columns(self.user_columns)
        title = next(c.title for c in self.user_columns if c.field == abbrev)
        self.set_column_visible(title, True)

    def remove_user_column(self, spec) -> None:
        self.user_columns = [c for c in self.user_columns if c is not spec]
        save_user_columns(self.user_columns)
        self.apply_columns()

    def _fill_columns_menu(self, menu: QMenu) -> None:
        menu.clear()
        visible = {id(c) for c in self.visible_columns()}
        for spec in available_columns(self.user_columns):
            action = menu.addAction(spec.title)
            action.setCheckable(True)
            action.setChecked(id(spec) in visible)
            tip = spec.description or (f"Values of {spec.field}" if spec.field else "")
            if spec.owner not in ("builtin",) and spec not in self.user_columns:
                tip = f"{tip} (from plugin {spec.owner})".strip()
            action.setToolTip(tip)
            action.toggled.connect(lambda on, t=spec.title: self.set_column_visible(t, on))
        menu.setToolTipsVisible(True)
        if self.user_columns:
            remove = menu.addMenu("Remove Column")
            for spec in self.user_columns:
                remove.addAction(spec.title, lambda s=spec: self.remove_user_column(s))
        menu.addSeparator()
        hint = menu.addAction("Right-click a field in the details to add it as a column")
        hint.setEnabled(False)

    def _header_menu(self, position) -> None:
        menu = QMenu(self.window)
        self._fill_columns_menu(menu)
        menu.exec(self.window.packet_list.horizontalHeader().mapToGlobal(position))

    # --- panels -----------------------------------------------------------------------------

    def sync_docks(self) -> None:
        """A dock for every registered panel (plugins' come and go with them)."""
        w = self.window
        specs = list(EXTENSIONS.panels)
        for spec in [s for s in self.docks if s not in specs]:
            dock = self.docks.pop(spec)
            w.removeDockWidget(dock)
            dock.deleteLater()
        for spec in specs:
            if spec in self.docks:
                continue
            dock = QDockWidget(spec.title, w)
            dock.setObjectName(f"panel-{spec.owner}-{spec.title}")
            try:
                widget = spec.factory(self.context)
            except Exception as exc:  # a plugin panel that fails shows why
                widget = QLabel(f"This panel failed to open: {type(exc).__name__}: {exc}")
                widget.setWordWrap(True)
            dock.setWidget(widget)
            area = AREAS.get(spec.area, AREAS["bottom"])
            w.addDockWidget(area, dock)
            siblings = [d for s, d in self.docks.items() if AREAS.get(s.area) == area]
            if siblings:
                w.tabifyDockWidget(siblings[0], dock)
            dock.hide()
            dock.visibilityChanged.connect(lambda visible, d=dock: visible and self._refresh(d))
            self.docks[spec] = dock

    def _fill_panels_menu(self) -> None:
        self.panels_menu.clear()
        for spec, dock in self.docks.items():
            action = dock.toggleViewAction()
            action.setText(spec.title if spec.owner == "builtin"
                           else f"{spec.title} ({spec.owner})")
            self.panels_menu.addAction(action)

    def panel(self, title: str):
        """The widget of a panel (for tests and scripts)."""
        return next((d.widget() for s, d in self.docks.items() if s.title == title), None)

    def show_panel(self, title: str) -> None:
        for spec, dock in self.docks.items():
            if spec.title == title:
                dock.show()
                dock.raise_()
                self._refresh(dock)

    def refresh(self) -> None:
        for dock in self.docks.values():
            if dock.isVisible():
                self._refresh(dock)
        self._update_alert_button()

    def _refresh(self, dock: QDockWidget) -> None:
        widget = dock.widget()
        refresh = getattr(widget, "refresh", None)
        if refresh is None:
            return
        try:
            refresh()
        except Exception as exc:  # keep the timer alive; say what broke once
            self.window.statusBar().showMessage(
                f"Panel {dock.windowTitle()!r} failed: {type(exc).__name__}: {exc}", 8000)

    def _update_alert_button(self) -> None:
        engine = self.context.observer("alerts")
        if engine is None or not engine.alerts:
            self.alert_button.hide()
            return
        counts = engine.counts()
        worst = next(s for s in ("critical", "warning", "info") if counts[s])
        self.alert_button.setText(f"⚠ {len(engine.alerts):,} alert"
                                  f"{'s' if len(engine.alerts) != 1 else ''}")
        self.alert_button.setStyleSheet(f"color: {SEVERITY_COLORS[worst]}; font-weight: bold;")
        self.alert_button.setToolTip(f"{counts['critical']} critical, {counts['warning']} "
                                     f"warnings, {counts['info']} info: click to show them")
        self.alert_button.show()

    # --- profiles ---------------------------------------------------------------------------

    def _update_profile_button(self) -> None:
        self.profile_button.setText(f"Profile: {active_profile()}")

    def _fill_profile_menu(self) -> None:
        self.profile_menu.clear()
        current = active_profile()
        for name in list_profiles():
            action = self.profile_menu.addAction(name, lambda n=name: self.switch_profile(n))
            action.setCheckable(True)
            action.setChecked(name == current)
        self.profile_menu.addSeparator()
        self.profile_menu.addAction("Manage Profiles...", self.manage_profiles)

    def manage_profiles(self) -> None:
        dialog = ProfilesDialog(self.window)
        dialog.exec()
        if dialog.chosen and dialog.chosen != active_profile():
            self.switch_profile(dialog.chosen)
        else:
            self._update_profile_button()

    def switch_profile(self, name: str) -> None:
        """Use another profile's coloring rules, columns, alert rules and known domains."""
        from sniffer.analysis.coloring import load_rules

        set_active_profile(name)
        self.user_columns = load_user_columns()
        self.window.rules = load_rules()
        self.window.apply_coloring()
        self.apply_columns()
        self.reanalyze()
        self._update_profile_button()
        self.window.statusBar().showMessage(f"Switched to profile {name}", 6000)

    # --- marks and comments -------------------------------------------------------------------

    def _selected(self) -> int:
        return self.window._selected_packet()

    def toggle_mark(self) -> None:
        index, store = self._selected(), self.window.store
        if index < 0 or store is None:
            return
        store.toggle_mark(index)
        self.window.model.refresh_packet(index)
        self.window._show_packet(index)
        self.refresh()

    def unmark_all(self) -> None:
        store = self.window.store
        if store is None:
            return
        for index in list(store.marked):
            store.set_marked(index, False)
        self.window.model.refresh()
        self.refresh()

    def go_to_mark(self, step: int) -> bool:
        store = self.window.store
        if store is None or not store.marked:
            return False
        current = self._selected()
        marks = sorted(store.marked)
        later = [m for m in marks if (m > current if step > 0 else m < current)]
        target = (later[0] if step > 0 else later[-1]) if later else (
            marks[0] if step > 0 else marks[-1])
        return self.window.go_to_packet(target + 1)

    def edit_comment(self) -> None:
        index, store = self._selected(), self.window.store
        if index < 0 or store is None:
            return
        text, ok = QInputDialog.getMultiLineText(
            self.window, "Packet Comments",
            f"Comments on packet {index + 1} (one per line; saved in pcapng files):",
            "\n".join(store.comments(index)))
        if ok:
            self.set_comments(index, text.splitlines())

    def set_comments(self, index: int, comments) -> None:
        store = self.window.store
        store.set_comments(index, comments)
        self.window.unsaved = True
        self.window.model.refresh_packet(index)
        self.window._show_packet(index)
        self.window._update_ui()
        self.refresh()

    def delete_comments(self) -> None:
        index = self._selected()
        if index >= 0 and self.window.store is not None and self.window.store.comments(index):
            self.set_comments(index, [])

    # --- export -------------------------------------------------------------------------------

    def _fill_export_menu(self) -> None:
        self.export_menu.clear()
        for exporter in EXTENSIONS.exporters:
            text = f"As {exporter.name}..."
            if exporter.owner != "builtin":
                text = f"As {exporter.name} ({exporter.owner})..."
            action = self.export_menu.addAction(text, lambda e=exporter: self.export_with(e))
            action.setEnabled(self.window.store is not None)
            action.setToolTip(exporter.description)
        self.export_menu.setToolTipsVisible(True)

    def export_with(self, exporter, path: str | None = None) -> int:
        """Export the displayed packets; returns how many."""
        w = self.window
        if w.store is None:
            return 0
        if path is None:
            path, _ = QFileDialog.getSaveFileName(
                w, f"Export displayed packets as {exporter.name}", w._last_dir(),
                f"{exporter.name} (*{exporter.extension});;All files (*)")
            if not path:
                return 0
            if not os.path.splitext(path)[1]:
                path += exporter.extension
        indices = [w.model.packet_index(r) for r in range(w.model.rowCount())]
        dialog = QProgressDialog(f"Exporting as {exporter.name}...", "Cancel", 0,
                                 max(len(indices), 1), w)
        dialog.setMinimumDuration(400)

        def progress(done: int, total: int) -> bool:
            dialog.setValue(done)
            from PySide6.QtWidgets import QApplication

            QApplication.processEvents()
            return not dialog.wasCanceled()

        try:
            count = export_packets(w.store, exporter, path, indices,
                                   columns=self.visible_columns(), progress=progress)
        except Exception as exc:
            dialog.close()
            w._error("Export failed", f"{path}\n\n{type(exc).__name__}: {exc}")
            return 0
        dialog.close()
        w.statusBar().showMessage(f"Exported {count:,} packets to {path}", 8000)
        return count

    # --- plugins ------------------------------------------------------------------------------

    def _watch(self) -> None:
        paths = [str(d) for d in self.manager.dirs if d.is_dir()]
        paths += [str(p.path) for p in self.manager.plugins.values() if p.path.exists()]
        current = set(self.watcher.files() + self.watcher.directories())
        missing = [p for p in paths if p not in current]
        if missing:
            self.watcher.addPaths(missing)

    def _schedule_reload(self, _path: str = "") -> None:
        self._reload_timer.start()

    def reload_plugins(self) -> list[str]:
        """Reload what changed on disk (called when a plugin file is saved)."""
        changed = self.manager.reload_changed()
        self._watch()
        if changed:
            failed = [n for n in changed if n in self.manager.plugins
                      and self.manager.plugins[n].error]
            text = f"Reloaded plugin{'s' if len(changed) > 1 else ''}: {', '.join(changed)}"
            if failed:
                errors = "; ".join(f"{n}: {self.manager.plugins[n].error}" for n in failed)
                text += f"  (failed: {errors})"
            self.window.statusBar().showMessage(text, 15000)
        return changed

    def reload_all_plugins(self) -> None:
        for name in list(self.manager.plugins):
            self.manager.unload(name)
        self.manager.load_all()
        self._watch()
        loaded = len([p for p in self.manager.plugins.values() if not p.error])
        self.window.statusBar().showMessage(f"Reloaded {loaded} plugins", 6000)

    def _extensions_changed(self) -> None:
        self.window.apply_coloring()
        self.sync_docks()
        self.reanalyze()
        if self.window.store is None:
            self.apply_columns()

    def show_plugins(self) -> None:
        PluginsDialog(self.manager, self.window, on_reload=self._watch,
                      on_open_folder=self.open_plugins_folder).exec()

    def open_plugins_folder(self) -> None:
        folder = next((d for d in self.manager.dirs if d.parent == config_dir()),
                      self.manager.dirs[0] if self.manager.dirs else config_dir() / "plugins")
        folder.mkdir(parents=True, exist_ok=True)
        self._watch()
        if hasattr(os, "startfile"):
            os.startfile(folder)  # noqa: S606 - opens Explorer on our own folder
        else:
            self.window.statusBar().showMessage(f"Plugins folder: {folder}", 10000)

    def plugin_color_rules(self) -> list[ColoringRule]:
        return [ColoringRule(f"{r.name} ({r.owner})", r.filter, r.foreground, r.background)
                for r in EXTENSIONS.color_rules]

    # --- alert rules, known domains, GeoIP ------------------------------------------------------

    def edit_alert_rules(self) -> None:
        dialog = AlertRulesDialog(configured_rules(), self.window)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            save_config(dialog.rules())
            self.reanalyze()

    def learn_domains(self) -> int:
        engine = self.context.observer("alerts")
        seen = engine.state("New domain").get("seen", set()) if engine is not None else set()
        added = learn_domains(seen)
        self.window.statusBar().showMessage(
            f"{added} domains added to your known list; they won't alert again", 8000)
        if added:
            self.reanalyze()
        return added

    def download_geoip(self, *, confirm: bool = True) -> None:
        if confirm:
            answer = QMessageBox.question(
                self.window, "Download GeoIP databases",
                "Download the free DB-IP Lite country and ASN databases (about 20 MB, from "
                "download.db-ip.com) into your sniffer folder?\n\nThey're used offline to show "
                "the country and network of internet addresses. License: CC BY 4.0, "
                "IP Geolocation by DB-IP.")
            if answer != QMessageBox.StandardButton.Yes:
                return
        self.window.statusBar().showMessage("Downloading the GeoIP databases...")
        self._task = _Task(geo.download_dbip, self)
        self._task.done.connect(self._geoip_downloaded)
        self._task.start()

    def _geoip_downloaded(self, saved, error) -> None:
        if error is not None:
            self.window._error("GeoIP download failed", str(error))
            return
        geo.reload_databases()
        self._show_column_titles(["Country", "AS"])
        self.reanalyze()
        self.window.statusBar().showMessage(
            f"GeoIP databases ready ({len(saved)} files). {geo.ATTRIBUTION}", 12000)
