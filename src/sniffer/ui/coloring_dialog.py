"""Coloring Rules editor: enable, name, filter (checked as you type), colors, order."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QColorDialog,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from sniffer.analysis.coloring import ColoringRule, default_rules
from sniffer.filter import FilterError, compile_filter
from sniffer.ui.theme import INVALID, pick

ENABLED, NAME, FILTER, FOREGROUND, BACKGROUND = range(5)


class ColoringRulesDialog(QDialog):
    """``rules()`` returns the edited list once the dialog is accepted."""

    def __init__(self, rules: list[ColoringRule], parent=None):
        super().__init__(parent)
        self.setWindowTitle("Coloring Rules - sniffer")
        self.resize(920, 520)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["On", "Name", "Filter", "Text", "Background"])
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(FILTER, QHeaderView.ResizeMode.Stretch)
        for column in (ENABLED, FOREGROUND, BACKGROUND):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        self.table.setColumnWidth(NAME, 160)
        for rule in rules:
            self._append(rule)
        self.table.itemChanged.connect(self._changed)
        self.table.cellDoubleClicked.connect(self._pick_color)

        buttons = QHBoxLayout()
        for text, slot in (("Add", self._add), ("Remove", self._remove),
                           ("Move Up", lambda: self._move(-1)),
                           ("Move Down", lambda: self._move(1)),
                           ("Restore Defaults", self._restore)):
            button = QPushButton(text)
            button.clicked.connect(slot)
            buttons.addWidget(button)
        buttons.addStretch()
        box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                               | QDialogButtonBox.StandardButton.Cancel)
        box.accepted.connect(self.accept)
        box.rejected.connect(self.reject)
        buttons.addWidget(box)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("The first enabled rule that matches a packet colors it. "
                                "Double-click a color to change it."))
        layout.addWidget(self.table, 1)
        layout.addLayout(buttons)

    def rules(self) -> list[ColoringRule]:
        result = []
        for row in range(self.table.rowCount()):
            result.append(ColoringRule(
                name=self.table.item(row, NAME).text(),
                filter=self.table.item(row, FILTER).text(),
                foreground=self.table.item(row, FOREGROUND).data(Qt.ItemDataRole.UserRole),
                background=self.table.item(row, BACKGROUND).data(Qt.ItemDataRole.UserRole),
                enabled=self.table.item(row, ENABLED).checkState() == Qt.CheckState.Checked,
            ))
        return result

    def _append(self, rule: ColoringRule, row: int | None = None) -> None:
        row = self.table.rowCount() if row is None else row
        self.table.blockSignals(True)
        self.table.insertRow(row)
        enabled = QTableWidgetItem()
        enabled.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled
                         | Qt.ItemFlag.ItemIsSelectable)
        enabled.setCheckState(Qt.CheckState.Checked if rule.enabled else Qt.CheckState.Unchecked)
        self.table.setItem(row, ENABLED, enabled)
        self.table.setItem(row, NAME, QTableWidgetItem(rule.name))
        self.table.setItem(row, FILTER, QTableWidgetItem(rule.filter))
        for column, color in ((FOREGROUND, rule.foreground), (BACKGROUND, rule.background)):
            item = QTableWidgetItem(color)
            item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            item.setData(Qt.ItemDataRole.UserRole, color)
            self.table.setItem(row, column, item)
        self.table.blockSignals(False)
        self._restyle(row)

    def _restyle(self, row: int) -> None:
        """Show the rule in its own colors, and its filter in red if it doesn't compile."""
        self.table.blockSignals(True)
        fg = QColor(self.table.item(row, FOREGROUND).data(Qt.ItemDataRole.UserRole))
        bg = QColor(self.table.item(row, BACKGROUND).data(Qt.ItemDataRole.UserRole))
        name = self.table.item(row, NAME)
        name.setForeground(QBrush(fg))
        name.setBackground(QBrush(bg))
        for column in (FOREGROUND, BACKGROUND):
            swatch = self.table.item(row, column)
            color = QColor(swatch.data(Qt.ItemDataRole.UserRole))
            swatch.setBackground(QBrush(color))
            swatch.setForeground(QBrush(QColor("#000000" if color.lightness() > 128
                                               else "#ffffff")))
            swatch.setText(color.name())
        filter_item = self.table.item(row, FILTER)
        try:
            compile_filter(filter_item.text())
            filter_item.setBackground(QBrush())
            filter_item.setToolTip("")
        except FilterError as exc:
            filter_item.setBackground(QBrush(QColor(pick(INVALID))))
            filter_item.setToolTip(exc.message)
        self.table.blockSignals(False)

    def _changed(self, item: QTableWidgetItem) -> None:
        self._restyle(item.row())

    def _pick_color(self, row: int, column: int) -> None:
        if column not in (FOREGROUND, BACKGROUND):
            return
        item = self.table.item(row, column)
        color = QColorDialog.getColor(QColor(item.data(Qt.ItemDataRole.UserRole)), self)
        if color.isValid():
            item.setData(Qt.ItemDataRole.UserRole, color.name())
            self._restyle(row)

    def _add(self) -> None:
        self._append(ColoringRule("New rule", "frame", "#12272e", "#ffffcc"), 0)
        self.table.selectRow(0)

    def _remove(self) -> None:
        row = self.table.currentRow()
        if row >= 0:
            self.table.removeRow(row)

    def _move(self, step: int) -> None:
        row = self.table.currentRow()
        target = row + step
        if row < 0 or not 0 <= target < self.table.rowCount():
            return
        rules = self.rules()
        rules.insert(target, rules.pop(row))
        self._load(rules)
        self.table.selectRow(target)

    def _restore(self) -> None:
        self._load(default_rules())

    def _load(self, rules: list[ColoringRule]) -> None:
        self.table.setRowCount(0)
        for rule in rules:
            self._append(rule)
