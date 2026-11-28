"""The packet list: a virtual table over a PacketStore.

Qt only asks for the rows on screen, and the store dissects a packet the first
time its row is needed, so a capture of any size opens instantly.

Without a display filter, row *n* is packet *n*. With one, the model holds the
(sorted) store indexes of the packets that matched.

Extra columns (a field's values, the program, the country, a plugin's...) go between
Length and Info, so Info stays last and takes the remaining width.
"""

from __future__ import annotations

import bisect
from array import array

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableView

from sniffer.core.store import MARKED, PacketStore
from sniffer.ui.theme import ThemedView

COLUMNS = ("No.", "Time", "Source", "Destination", "Protocol", "Length", "Info")
NUMBER, TIME, SOURCE, DESTINATION, PROTOCOL, LENGTH, INFO = range(len(COLUMNS))
RIGHT_ALIGNED = {NUMBER, TIME, LENGTH}
WIDTHS = {NUMBER: 70, TIME: 100, SOURCE: 170, DESTINATION: 170, PROTOCOL: 80, LENGTH: 70}
EXTRA_WIDTH = 120
MARKED_COLORS = (QColor("#ffffff"), QColor("#000000"))  # like Wireshark: white on black
_ALIGN = {"left": Qt.AlignmentFlag.AlignLeft, "right": Qt.AlignmentFlag.AlignRight,
          "center": Qt.AlignmentFlag.AlignHCenter}


class PacketListModel(QAbstractTableModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.store: PacketStore | None = None
        self.colors: list[tuple[QColor, QColor]] | None = None  # per coloring rule: (fg, bg)
        self.resolve = None  # address text -> shown text (name resolution), or None
        self.filtered = False
        self.extra: list = []  # extra columns (ColumnSpec), shown before Info
        self._count = 0  # rows shown when not filtered
        self._indexes = array("I")  # store indexes shown when filtered

    @property
    def info_column(self) -> int:
        return LENGTH + 1 + len(self.extra)

    def titles(self) -> list[str]:
        return [*COLUMNS[:INFO], *(c.title for c in self.extra), COLUMNS[INFO]]

    def set_extra_columns(self, columns: list) -> None:
        """Change the extra columns (the store must compute the same ones, set_columns)."""
        self.beginResetModel()
        self.extra = list(columns)
        self.endResetModel()

    # --- what's shown -------------------------------------------------------------------

    def set_store(self, store: PacketStore | None) -> None:
        self.beginResetModel()
        self.store = store
        self.filtered = False
        self._count = 0
        self._indexes = array("I")
        self.endResetModel()

    def show_all(self) -> None:
        """No display filter: rows follow the store (call ``sync`` to catch up)."""
        self.beginResetModel()
        self.filtered = False
        self._count = 0
        self._indexes = array("I")
        self.endResetModel()
        self.sync()

    def start_filtered(self) -> None:
        """A display filter is starting: empty the list; matches arrive via ``append``."""
        self.beginResetModel()
        self.filtered = True
        self._count = 0
        self._indexes = array("I")
        self.endResetModel()

    def sync(self) -> int:
        """Unfiltered: add rows for packets the store gained. Returns how many were added."""
        if self.filtered or self.store is None:
            return 0
        total = len(self.store)
        if total <= self._count:
            return 0
        self.beginInsertRows(QModelIndex(), self._count, total - 1)
        added, self._count = total - self._count, total
        self.endInsertRows()
        return added

    def append(self, indexes) -> None:
        """Filtered: add matching packets (store indexes, increasing)."""
        if not indexes:
            return
        first = len(self._indexes)
        self.beginInsertRows(QModelIndex(), first, first + len(indexes) - 1)
        self._indexes.extend(indexes)
        self.endInsertRows()

    def refresh(self) -> None:
        """Colors or name resolution changed: repaint every row."""
        if self.rowCount():
            self.dataChanged.emit(self.index(0, 0),
                                  self.index(self.rowCount() - 1, self.info_column))

    def refresh_packet(self, packet_index: int) -> None:
        """One packet's row changed (marked, commented)."""
        row = self.row_of(packet_index)
        if row >= 0:
            self.dataChanged.emit(self.index(row, 0), self.index(row, self.info_column))

    def packet_index(self, row: int) -> int:
        return self._indexes[row] if self.filtered else row

    def row_of(self, packet_index: int) -> int:
        """The row showing a packet, or -1 if it isn't shown."""
        if not self.filtered:
            return packet_index if 0 <= packet_index < self._count else -1
        row = bisect.bisect_left(self._indexes, packet_index)
        return row if row < len(self._indexes) and self._indexes[row] == packet_index else -1

    # --- Qt model -----------------------------------------------------------------------

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: B008, N802 - Qt API
        if parent.isValid():
            return 0
        return len(self._indexes) if self.filtered else self._count

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: B008, N802 - Qt API
        return 0 if parent.isValid() else len(COLUMNS) + len(self.extra)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid() or self.store is None:
            return None
        column = index.column()
        info = self.info_column
        if role == Qt.ItemDataRole.TextAlignmentRole:
            align = Qt.AlignmentFlag
            if LENGTH < column < info:
                return _ALIGN.get(self.extra[column - LENGTH - 1].align,
                                  align.AlignLeft) | align.AlignVCenter
            return (align.AlignRight if column in RIGHT_ALIGNED else align.AlignLeft) | (
                align.AlignVCenter)
        if role in (Qt.ItemDataRole.BackgroundRole, Qt.ItemDataRole.ForegroundRole):
            color = self.store.row(self.packet_index(index.row())).color
            if color == MARKED:
                return MARKED_COLORS[role == Qt.ItemDataRole.BackgroundRole]
            if self.colors is None or color < 0 or color >= len(self.colors):
                return None
            return self.colors[color][role == Qt.ItemDataRole.BackgroundRole]
        if role not in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            return None
        if role == Qt.ItemDataRole.ToolTipRole and column != info:
            return None
        row = self.store.row(self.packet_index(index.row()))
        if LENGTH < column < info:
            extra = row.extra
            position = column - LENGTH - 1
            return extra[position] if position < len(extra) else ""
        if column == NUMBER:
            return str(row.number)
        if column == TIME:
            return f"{row.relative_ns / 1e9:.6f}"
        if column == SOURCE:
            return self.resolve(row.source) if self.resolve else row.source
        if column == DESTINATION:
            return self.resolve(row.destination) if self.resolve else row.destination
        if column == PROTOCOL:
            return row.protocol
        if column == LENGTH:
            return str(row.length)
        return row.info

    def headerData(self, section: int, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            titles = self.titles()
            return titles[section] if section < len(titles) else None
        if (orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.ToolTipRole
                and LENGTH < section < self.info_column):
            column = self.extra[section - LENGTH - 1]
            return column.description or column.title
        return None


class PacketListView(ThemedView, QTableView):
    """The table: whole-row selection, compact fixed-height rows, no sorting (yet)."""

    packetSelected = Signal(int)  # store index, or -1 when nothing is selected  # noqa: N815

    def __init__(self, model: PacketListModel, parent=None):
        super().__init__(parent)
        self.apply_view_palette()
        self.setModel(model)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setAlternatingRowColors(True)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerItem)
        rows = self.verticalHeader()
        rows.hide()
        rows.setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        rows.setDefaultSectionSize(self.fontMetrics().height() + 6)
        header = self.horizontalHeader()
        header.setHighlightSections(False)
        header.setStretchLastSection(True)
        self.apply_widths()
        self.selectionModel().currentRowChanged.connect(self._row_changed)
        model.modelReset.connect(self.apply_widths)

    def apply_widths(self) -> None:
        for column, width in WIDTHS.items():
            self.setColumnWidth(column, width)
        for position, spec in enumerate(self.model().extra):
            self.setColumnWidth(LENGTH + 1 + position, spec.width or EXTRA_WIDTH)

    def _row_changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        model: PacketListModel = self.model()
        self.packetSelected.emit(model.packet_index(current.row()) if current.isValid() else -1)

    def select_packet(self, packet_index: int) -> bool:
        row = self.model().row_of(packet_index)
        if row < 0:
            return False
        self.selectRow(row)
        self.scrollTo(self.model().index(row, 0), QAbstractItemView.ScrollHint.PositionAtCenter)
        return True
