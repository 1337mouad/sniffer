"""Tools dialogs: the plugin list, and which alert rules are on (with their thresholds)."""

from __future__ import annotations

import copy

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QListWidget,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from sniffer import paths
from sniffer.extensions import EXTENSIONS, AlertRule

ERROR_COLOR = "#e5484d"


class PluginsDialog(QDialog):
    def __init__(self, manager, parent=None, *, on_reload=None, on_open_folder=None):
        super().__init__(parent)
        self.manager = manager
        self._on_reload = on_reload
        self.setWindowTitle("Plugins - sniffer")
        self.resize(900, 420)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Plugin", "Status", "Adds", "Details"])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().hide()
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.table.setColumnWidth(0, 150)
        self.table.setColumnWidth(1, 80)
        self.table.setColumnWidth(2, 260)
        folders = ("<br>".join(str(d) for d in manager.dirs)
                   or "(none: SNIFFER_PLUGIN_PATH is empty)")
        info = QLabel(f"Plugins are loaded from:<br>{folders}<br>Saving a plugin file reloads it. "
                      "Plugins run as Python code with your permissions: only add files you "
                      "trust.")
        info.setWordWrap(True)
        buttons = QHBoxLayout()
        reload_button = QPushButton("Reload All")
        reload_button.clicked.connect(self.reload_all)
        buttons.addWidget(reload_button)
        if on_open_folder is not None:
            folder_button = QPushButton("Open Plugins Folder")
            folder_button.clicked.connect(on_open_folder)
            buttons.addWidget(folder_button)
        buttons.addStretch(1)
        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        buttons.addWidget(close)
        layout = QVBoxLayout(self)
        layout.addWidget(info)
        layout.addWidget(self.table, 1)
        layout.addLayout(buttons)
        self.fill()

    def fill(self) -> None:
        plugins = list(self.manager.plugins.values())
        self.table.setRowCount(len(plugins))
        for row, plugin in enumerate(plugins):
            status = QTableWidgetItem("Error" if plugin.error else "Loaded")
            if plugin.error:
                status.setForeground(QBrush(QColor(ERROR_COLOR)))
            details = plugin.error or plugin.description or ""
            cells = [QTableWidgetItem(plugin.name), status,
                     QTableWidgetItem("" if plugin.error else plugin.summary()),
                     QTableWidgetItem(f"{details}  ({plugin.path})")]
            for column, cell in enumerate(cells):
                cell.setToolTip(str(plugin.path))
                self.table.setItem(row, column, cell)

    def reload_all(self) -> None:
        for name in list(self.manager.plugins):
            self.manager.unload(name)
        self.manager.load_all()  # notifies the window
        if self._on_reload is not None:
            self._on_reload()
        self.fill()


class AlertRulesDialog(QDialog):
    """Turn rules on and off, and change thresholds ("ports=20, window=10")."""

    def __init__(self, rules: list[AlertRule], parent=None):
        super().__init__(parent)
        self._rules = [copy.copy(r) for r in rules]
        self.setWindowTitle("Alert Rules - sniffer")
        self.resize(900, 360)
        self.table = QTableWidget(len(self._rules), 5)
        self.table.setHorizontalHeaderLabels(["Rule", "Severity", "From", "Thresholds",
                                              "What it looks for"])
        self.table.verticalHeader().hide()
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(0, 190)
        self.table.setColumnWidth(3, 170)
        for row, rule in enumerate(self._rules):
            name = QTableWidgetItem(rule.name)
            name.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
            name.setCheckState(Qt.CheckState.Checked if rule.enabled else Qt.CheckState.Unchecked)
            settings = QTableWidgetItem(", ".join(f"{k}={v:g}" for k, v in rule.settings.items()))
            if not rule.settings:
                settings.setFlags(Qt.ItemFlag.ItemIsEnabled)
            fixed = [QTableWidgetItem(rule.severity), QTableWidgetItem(rule.owner),
                     QTableWidgetItem(rule.description or rule.filter or "")]
            for item in fixed:
                item.setFlags(Qt.ItemFlag.ItemIsEnabled)
            for column, item in zip((0, 3, 1, 2, 4), (name, settings, *fixed), strict=True):
                self.table.setItem(row, column, item)
        info = QLabel("Untick a rule to switch it off. Double-click thresholds to change them. "
                      "Plugins can add rules with sniffer.api.add_alert.")
        info.setWordWrap(True)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                                   | QDialogButtonBox.StandardButton.Cancel
                                   | QDialogButtonBox.StandardButton.RestoreDefaults)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        buttons.button(QDialogButtonBox.StandardButton.RestoreDefaults).clicked.connect(
            self.restore_defaults)
        layout = QVBoxLayout(self)
        layout.addWidget(info)
        layout.addWidget(self.table, 1)
        layout.addWidget(buttons)

    def restore_defaults(self) -> None:
        defaults = {r.name: r for r in EXTENSIONS.alerts}
        for row, rule in enumerate(self._rules):
            original = defaults.get(rule.name)
            if original is None:
                continue
            self.table.item(row, 0).setCheckState(
                Qt.CheckState.Checked if original.enabled else Qt.CheckState.Unchecked)
            self.table.item(row, 3).setText(
                ", ".join(f"{k}={v:g}" for k, v in original.settings.items()))

    def rules(self) -> list[AlertRule]:
        """The rules as chosen (raises ValueError for a threshold that isn't a number)."""
        chosen = []
        for row, rule in enumerate(self._rules):
            rule = copy.copy(rule)
            rule.enabled = self.table.item(row, 0).checkState() == Qt.CheckState.Checked
            settings = dict(rule.settings)
            text = self.table.item(row, 3).text()
            for part in filter(None, (p.strip() for p in text.split(","))):
                name, _, value = part.partition("=")
                name = name.strip()
                if name not in settings:
                    raise ValueError(f"{rule.name}: unknown threshold {name!r}")
                number = float(value)
                settings[name] = int(number) if number.is_integer() else number
            rule.settings = settings
            chosen.append(rule)
        return chosen

    def accept(self) -> None:
        try:
            self.rules()
        except ValueError as exc:
            QMessageBox.warning(self, "Alert rules", f"Can't use these thresholds: {exc}")
            return
        super().accept()


class ProfilesDialog(QDialog):
    """Create, copy, rename, delete and pick configuration profiles."""

    def __init__(self, parent=None, *, ask=None):
        super().__init__(parent)
        self.setWindowTitle("Configuration Profiles - sniffer")
        self.resize(460, 340)
        self.chosen: str | None = None
        self._ask = ask or (lambda title, label, text="": QInputDialog.getText(
            self, title, label, text=text))
        self.list = QListWidget()
        self.list.itemDoubleClicked.connect(lambda _item: self.use())
        info = QLabel("A profile keeps its own coloring rules, extra columns, alert rules and "
                      "known domains. Plugins and downloaded databases are shared.")
        info.setWordWrap(True)
        buttons = QVBoxLayout()
        for text, slot in (("New...", self.new), ("Copy...", self.copy),
                           ("Rename...", self.rename), ("Delete", self.delete),
                           ("Use", self.use)):
            button = QPushButton(text)
            button.clicked.connect(slot)
            buttons.addWidget(button)
        buttons.addStretch(1)
        row = QHBoxLayout()
        row.addWidget(self.list, 1)
        row.addLayout(buttons)
        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addWidget(info)
        layout.addLayout(row, 1)
        layout.addWidget(close)
        self.fill()

    def fill(self, select: str | None = None) -> None:
        active = paths.active_profile()
        self.list.clear()
        for name in paths.list_profiles():
            self.list.addItem(f"{name}  (in use)" if name == active else name)
            if name == (select or active):
                self.list.setCurrentRow(self.list.count() - 1)

    def selected(self) -> str | None:
        item = self.list.currentItem()
        return item.text().removesuffix("  (in use)") if item is not None else None

    def _try(self, action) -> bool:
        try:
            action()
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "Profiles", str(exc))
            return False
        return True

    def new(self, copy_from: str | None = None) -> None:
        name, ok = self._ask("New profile", "Name:")
        if ok and self._try(lambda: paths.create_profile(name, copy_from)):
            self.fill(name.strip())

    def copy(self) -> None:
        self.new(self.selected())

    def rename(self) -> None:
        old = self.selected()
        if old is None or old == paths.DEFAULT_PROFILE:
            return
        name, ok = self._ask("Rename profile", "New name:", old)
        if ok and self._try(lambda: paths.rename_profile(old, name)):
            self.fill(name.strip())

    def delete(self) -> None:
        name = self.selected()
        if name is None or name == paths.DEFAULT_PROFILE:
            return
        answer = QMessageBox.question(self, "Delete profile",
                                      f"Delete the profile {name!r} and its settings?")
        if answer == QMessageBox.StandardButton.Yes and self._try(
                lambda: paths.delete_profile(name)):
            self.fill()

    def use(self) -> None:
        self.chosen = self.selected()
        self.accept()
