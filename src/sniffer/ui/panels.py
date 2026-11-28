"""Dockable panels: alerts, bookmarks, devices, domains, bandwidth, Python console.

They're registered with ``sniffer.api.add_panel`` like a plugin's panels, and refreshed
about once a second while shown (``refresh()``), from what the capture's observers found.
"""

from __future__ import annotations

import code
import contextlib
from datetime import datetime

from PySide6.QtCharts import QChart, QChartView, QLineSeries, QValueAxis
from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QBrush, QColor, QFontDatabase, QPainter, QTextCursor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sniffer.api import add_panel
from sniffer.features.console import BANNER, namespace
from sniffer.features.domains import domain_filter
from sniffer.printing import bit_rate
from sniffer.ui.stats_dialog import NumberItem
from sniffer.ui.theme import is_dark

SEVERITY_COLORS = {"critical": "#e5484d", "warning": "#d9822b", "info": "#3e8ed0"}
PAYLOAD = Qt.ItemDataRole.UserRole


class PanelContext:
    """What a panel can reach: the open capture, the selection, and the window."""

    def __init__(self, window, features=None):
        self.window = window
        self.features = features  # the window's FeatureHost (marks, rules, ...)

    @property
    def store(self):
        return self.window.store

    def selected(self):
        return self.window.selected_dissection()

    def apply_filter(self, text: str) -> None:
        self.window._apply_filter_text(text)

    def go_to(self, number: int) -> bool:
        return self.window.go_to_packet(number)

    def observer(self, name: str):
        store = self.store
        return store.observers.get(name) if store is not None else None


def clock(ns: int) -> str:
    return datetime.fromtimestamp(ns / 1e9).strftime("%H:%M:%S")


class TablePanel(QWidget):
    """A summary line (with optional buttons) over a sortable table."""

    COLUMNS: tuple[str, ...] = ()

    def __init__(self, context: PanelContext, parent=None):
        super().__init__(parent)
        self.context = context
        self._key = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        self.bar = QHBoxLayout()
        self.summary = QLabel()
        self.bar.addWidget(self.summary, 1)
        layout.addLayout(self.bar)
        self.table = self._table(self.COLUMNS)
        self.table.doubleClicked.connect(lambda index: self.activated(self.payload(index.row())))
        layout.addWidget(self.table, 1)

    @staticmethod
    def _table(columns) -> QTableWidget:
        table = QTableWidget(0, len(columns))
        table.setHorizontalHeaderLabels(list(columns))
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setAlternatingRowColors(True)
        table.verticalHeader().hide()
        table.horizontalHeader().setStretchLastSection(True)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        # keep the order rows come in (by time, biggest first...) until a header is clicked
        table.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        table.setSortingEnabled(True)
        return table

    def button(self, text: str, slot) -> QPushButton:
        button = QPushButton(text)
        button.clicked.connect(slot)
        self.bar.addWidget(button)
        return button

    @staticmethod
    def fill(table: QTableWidget, rows: list[tuple[list, object]]) -> None:
        """Replace the rows: each is (cells, payload); numbers sort as numbers."""
        table.setSortingEnabled(False)
        table.setRowCount(len(rows))
        for r, (cells, payload) in enumerate(rows):
            for c, cell in enumerate(cells):
                if isinstance(cell, tuple):  # (value, text): sorts by value
                    item = NumberItem(cell[0], cell[1])
                elif isinstance(cell, int | float):
                    item = NumberItem(cell)
                else:
                    item = QTableWidgetItem(str(cell))
                if c == 0:
                    item.setData(PAYLOAD, payload)
                table.setItem(r, c, item)
        table.setSortingEnabled(True)

    def payload(self, row: int):
        item = self.table.item(row, 0)
        return item.data(PAYLOAD) if item is not None else None

    def changed(self, *key) -> bool:
        """True when ``key`` differs from the last refresh (so quiet captures cost nothing)."""
        if key == self._key:
            return False
        self._key = key
        return True

    def activated(self, payload) -> None:
        pass


# --- alerts ------------------------------------------------------------------------------------


class AlertsPanel(TablePanel):
    COLUMNS = ("No.", "Time", "Severity", "Rule", "Message")

    def __init__(self, context, parent=None):
        super().__init__(context, parent)
        features = context.features
        self.button("Rules...", features.edit_alert_rules)
        self.button("Mark Seen Domains as Known", features.learn_domains)
        self._engine = None
        self._shown = 0
        self.table.setColumnWidth(0, 70)
        self.table.setColumnWidth(3, 150)

    def refresh(self) -> None:
        engine = self.context.observer("alerts")
        if engine is not self._engine:
            self._engine, self._shown = engine, 0
            self.table.setRowCount(0)
        if engine is None:
            self.summary.setText("No capture open.")
            return
        fresh = engine.alerts[self._shown:]
        if fresh:
            self.table.setSortingEnabled(False)
            start = self.table.rowCount()
            self.table.setRowCount(start + len(fresh))
            for offset, alert in enumerate(fresh):
                cells = [NumberItem(alert.number), QTableWidgetItem(clock(alert.time_ns)),
                         QTableWidgetItem(alert.severity), QTableWidgetItem(alert.rule),
                         QTableWidgetItem(alert.message)]
                cells[0].setData(PAYLOAD, alert.number)
                cells[2].setForeground(QBrush(QColor(SEVERITY_COLORS[alert.severity])))
                for column, cell in enumerate(cells):
                    self.table.setItem(start + offset, column, cell)
            self.table.setSortingEnabled(True)
            self._shown = len(engine.alerts)
        counts = engine.counts()
        text = (f"{len(engine.alerts):,} alerts: {counts['critical']} critical, "
                f"{counts['warning']} warnings, {counts['info']} info. Double-click one to go "
                "to its packet.")
        if engine.errors:
            text += "  Rules switched off: " + ", ".join(engine.errors)
        self.summary.setText(text)

    def activated(self, payload) -> None:
        if payload:
            self.context.go_to(payload)


# --- bookmarks ---------------------------------------------------------------------------------


class BookmarksPanel(TablePanel):
    COLUMNS = ("No.", "Marked", "Comments")

    def __init__(self, context, parent=None):
        super().__init__(context, parent)
        features = context.features
        self.button("Mark/Unmark", features.toggle_mark)
        self.button("Comment...", features.edit_comment)

    def refresh(self) -> None:
        store = self.context.store
        if store is None:
            self.fill(self.table, [])
            self.summary.setText("No capture open.")
            return
        indexes = sorted(set(store.marked) | set(store.commented()))
        rows = [([i + 1, "✓" if i in store.marked else "", "  |  ".join(store.comments(i))],
                 i + 1) for i in indexes]
        if self.changed(id(store), tuple((r[0][0], r[0][1], r[0][2]) for r in rows)):
            self.fill(self.table, rows)
        self.summary.setText(f"{len(store.marked)} marked, {len(store.commented())} with "
                             "comments (Ctrl+M marks, Ctrl+Alt+C comments; comments are saved "
                             "in pcapng files).")

    def activated(self, payload) -> None:
        if payload:
            self.context.go_to(payload)


# --- devices -----------------------------------------------------------------------------------


class DevicesPanel(TablePanel):
    COLUMNS = ("MAC", "Vendor", "Addresses", "Names", "System", "First seen", "Last seen",
               "Packets", "Bytes")

    def refresh(self) -> None:
        inventory = self.context.observer("devices")
        store = self.context.store
        if inventory is None:
            self.fill(self.table, [])
            self.summary.setText("No capture open.")
            return
        if not self.changed(id(inventory), store.analyzed):
            return
        rows = []
        for device in inventory.rows():
            system = "Router (gateway)" if device.is_router else device.system
            rows.append(([device.mac, device.vendor,
                          ", ".join(str(a) for a in device.addresses),
                          ", ".join(device.names), system, clock(device.first_ns),
                          clock(device.last_ns), device.packets, device.bytes], device.mac))
        self.fill(self.table, rows)
        self.summary.setText(f"{len(rows)} devices on the local network. Double-click one to "
                             "filter its traffic.")

    def activated(self, payload) -> None:
        if payload:
            self.context.apply_filter(f"eth.addr == {payload}")


# --- domains -----------------------------------------------------------------------------------


class DomainsPanel(TablePanel):
    COLUMNS = ("Name", "Bytes", "Packets", "Connections", "Protocols", "Programs", "Addresses")

    def __init__(self, context, parent=None):
        super().__init__(context, parent)
        self.grouped = QCheckBox("Group by domain (google.com)")
        self.grouped.toggled.connect(lambda _: self.refresh(force=True))
        self.bar.addWidget(self.grouped)
        self.table.setColumnWidth(0, 260)

    def refresh(self, force: bool = False) -> None:
        stats = self.context.observer("domains")
        store = self.context.store
        if stats is None:
            self.fill(self.table, [])
            self.summary.setText("No capture open.")
            return
        if not self.changed(id(stats), store.analyzed, self.grouped.isChecked()) and not force:
            return
        rows = stats.rows(by_domain=self.grouped.isChecked())
        self.fill(self.table, [([row.name, row.bytes, row.packets, row.connections,
                                 ", ".join(sorted(row.protocols)),
                                 ", ".join(sorted(row.processes)),
                                 ", ".join(sorted(str(a) for a in row.addresses))], row)
                                for row in rows])
        named = sum(1 for r in rows if r.named)
        self.summary.setText(f"{len(rows)} names ({len(rows) - named} unnamed addresses). "
                             "Double-click one to filter its traffic.")

    def activated(self, payload) -> None:
        if payload is not None:
            self.context.apply_filter(domain_filter(payload))


# --- bandwidth ---------------------------------------------------------------------------------


class BandwidthPanel(QWidget):
    TABLES = (("hosts", "Hosts"), ("processes", "Programs"), ("protocols", "Protocols"))

    def __init__(self, context, parent=None):
        super().__init__(parent)
        self.context = context
        self._key = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        self.summary = QLabel()
        layout.addWidget(self.summary)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.series = QLineSeries()
        self.chart = QChart()
        self.chart.addSeries(self.series)
        self.chart.legend().hide()
        self.x_axis, self.y_axis = QValueAxis(), QValueAxis()
        self.x_axis.setTitleText("seconds")
        self.x_axis.setLabelFormat("%d")
        self.y_axis.setTitleText("Mbit/s")
        self.chart.addAxis(self.x_axis, Qt.AlignmentFlag.AlignBottom)
        self.chart.addAxis(self.y_axis, Qt.AlignmentFlag.AlignLeft)
        self.series.attachAxis(self.x_axis)
        self.series.attachAxis(self.y_axis)
        view = QChartView(self.chart)
        view.setRenderHint(QPainter.RenderHint.Antialiasing)
        splitter.addWidget(view)
        self.tabs = QTabWidget()
        self.tables = {}
        for key, title in self.TABLES:
            table = TablePanel._table(("Name", "Total", "Now"))
            self.tables[key] = table
            self.tabs.addTab(table, title)
        splitter.addWidget(self.tabs)
        splitter.setSizes([520, 420])
        layout.addWidget(splitter, 1)

    def refresh(self) -> None:
        bandwidth = self.context.observer("bandwidth")
        store = self.context.store
        if bandwidth is None:
            self.summary.setText("No capture open.")
            self.series.clear()
            return
        if self._key == (id(bandwidth), store.analyzed):
            return
        self._key = (id(bandwidth), store.analyzed)
        self.chart.setTheme(QChart.ChartTheme.ChartThemeDark if is_dark()
                            else QChart.ChartTheme.ChartThemeLight)
        points = bandwidth.series(60)
        self.series.clear()
        peak = 0.0
        for i, (_, size) in enumerate(points):
            mbits = size * 8 / 1e6
            peak = max(peak, mbits)
            self.series.append(i - len(points) + 1, mbits)
        self.x_axis.setRange(-59, 0)
        self.y_axis.setRange(0, max(peak * 1.15, 0.01))
        for key, table in self.tables.items():
            TablePanel.fill(table, [([name, (total, f"{total:,} bytes"),
                                      (rate, bit_rate(rate * 8))], name)
                                     for name, total, rate in bandwidth.top(key, 50)])
        self.summary.setText(f"Now: {bit_rate(bandwidth.rate() * 8)}  ·  Total: "
                             f"{bandwidth.total_bytes:,} bytes in {bandwidth.total_packets:,} "
                             "packets  ·  the chart shows the last 60 seconds of the capture")


# --- Python console ----------------------------------------------------------------------------


class _Interpreter(code.InteractiveConsole):
    def __init__(self, names: dict, write):
        super().__init__(names)
        self._out = write

    def write(self, data: str) -> None:
        self._out(data)


class _Writer:
    def __init__(self, write):
        self.write = write

    def flush(self) -> None:
        pass


class ConsolePanel(QWidget):
    def __init__(self, context, parent=None):
        super().__init__(parent)
        self.context = context
        self._store = object()
        self.history: list[str] = []
        self._position = 0
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        self.output.setFont(font)
        layout.addWidget(self.output, 1)
        row = QHBoxLayout()
        self.prompt = QLabel(">>>")
        self.prompt.setFont(font)
        self.input = QLineEdit()
        self.input.setFont(font)
        self.input.returnPressed.connect(self.run_line)
        self.input.installEventFilter(self)
        row.addWidget(self.prompt)
        row.addWidget(self.input, 1)
        layout.addLayout(row)
        self.interpreter = _Interpreter({}, self.append)
        self.append(BANNER + "\n")
        self.refresh()

    def append(self, text: str) -> None:
        cursor = self.output.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(text)
        self.output.setTextCursor(cursor)
        self.output.ensureCursorVisible()

    def refresh(self) -> None:
        store = self.context.store
        if store is self._store:
            return
        self._store = store
        if store is None:
            self.interpreter.locals.pop("store", None)
            return
        self.interpreter.locals.update(namespace(store, self.context.window))
        self.append(f"# capture changed: {len(store):,} packets so far\n")

    def run_line(self, line: str | None = None) -> bool:
        """Run one line (as typed in the input); True when more lines are needed."""
        line = self.input.text() if line is None else line
        self.input.clear()
        if line.strip():
            self.history.append(line)
        self._position = len(self.history)
        self.append(f"{self.prompt.text()} {line}\n")
        writer = _Writer(self.append)
        with contextlib.redirect_stdout(writer), contextlib.redirect_stderr(writer):
            more = self.interpreter.push(line)
        self.prompt.setText("..." if more else ">>>")
        return more

    def eventFilter(self, watched, event) -> bool:  # noqa: N802 - Qt API
        if watched is self.input and event.type() == QEvent.Type.KeyPress and self.history:
            if event.key() == Qt.Key.Key_Up:
                self._position = max(self._position - 1, 0)
            elif event.key() == Qt.Key.Key_Down:
                self._position = min(self._position + 1, len(self.history))
            else:
                return False
            text = self.history[self._position] if self._position < len(self.history) else ""
            self.input.setText(text)
            return True
        return False


add_panel("Alerts", AlertsPanel)
add_panel("Bookmarks", BookmarksPanel)
add_panel("Devices", DevicesPanel)
add_panel("Domains", DomainsPanel)
add_panel("Bandwidth", BandwidthPanel)
add_panel("Python Console", ConsolePanel)
