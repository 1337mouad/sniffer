"""Statistics window: protocol hierarchy, conversations, endpoints, I/O graph, expert info."""

from __future__ import annotations

from collections import defaultdict

from PySide6.QtCharts import QChart, QChartView, QLineSeries, QValueAxis
from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor, QPainter
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QHeaderView,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
)

from sniffer.analysis.stats import KIND_NAMES, KINDS, Layer, Statistics
from sniffer.core.fields import format_relative_time
from sniffer.ui.detail_tree import SEVERITY_COLORS
from sniffer.ui.theme import is_dark

TABS = ("hierarchy", "conversations", "endpoints", "io", "experts")


class NumberItem(QTableWidgetItem):
    """A table cell that shows a formatted number but sorts by its value."""

    def __init__(self, value: float, text: str | None = None):
        super().__init__(text if text is not None else f"{value:,}")
        self.value = value
        self.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

    def __lt__(self, other) -> bool:
        return self.value < getattr(other, "value", 0)


class StatisticsDialog(QDialog):
    def __init__(self, stats: Statistics, parent=None, *, tab: str = "hierarchy",
                 on_filter=None, on_go_to=None):
        super().__init__(parent)
        self.stats = stats
        self._on_filter = on_filter
        self._on_go_to = on_go_to
        self.setWindowTitle("Statistics - sniffer")
        self.resize(1000, 640)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._hierarchy(), "Protocol Hierarchy")
        self.tabs.addTab(self._tables(conversations=True), "Conversations")
        self.tabs.addTab(self._tables(conversations=False), "Endpoints")
        self.tabs.addTab(self._io_graph(), "I/O Graph")
        self.tabs.addTab(self._experts(), f"Expert Info ({len(stats.experts):,})")
        self.tabs.setCurrentIndex(TABS.index(tab))
        duration = stats.duration_ns / 1e9
        summary = QLabel(f"{stats.packets:,} packets, {stats.bytes:,} bytes, "
                         f"{duration:.3f} seconds. Double-click a conversation to filter it, "
                         "an expert item to go to its packet.")
        layout = QVBoxLayout(self)
        layout.addWidget(self.tabs, 1)
        layout.addWidget(summary)

    # --- tabs ---------------------------------------------------------------------------

    def _hierarchy(self) -> QTreeWidget:
        tree = QTreeWidget()
        tree.setHeaderLabels(["Protocol", "Packets %", "Packets", "Bytes %", "Bytes"])
        total_packets, total_bytes = max(self.stats.packets, 1), max(self.stats.bytes, 1)

        def add(parent, layer: Layer) -> None:
            item = QTreeWidgetItem(parent, [
                layer.name, f"{layer.packets / total_packets * 100:.1f}%", f"{layer.packets:,}",
                f"{layer.bytes / total_bytes * 100:.1f}%", f"{layer.bytes:,}"])
            for column in range(1, 5):
                item.setTextAlignment(column, Qt.AlignmentFlag.AlignRight)
            for child in sorted(layer.children.values(), key=lambda c: -c.packets):
                add(item, child)

        add(tree, self.stats.hierarchy)
        tree.expandAll()
        tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.hierarchy_tree = tree
        return tree

    def _tables(self, *, conversations: bool) -> QTabWidget:
        tabs = QTabWidget()
        for kind in KINDS:
            rows = (self.stats.conversation_list(kind) if conversations
                    else self.stats.endpoint_list(kind))
            table = self._conversation_table(kind, rows) if conversations else (
                self._endpoint_table(rows))
            tabs.addTab(table, f"{KIND_NAMES[kind]} ({len(rows):,})")
        if conversations:
            self.conversation_tabs = tabs
        return tabs

    def _conversation_table(self, kind: str, rows) -> QTableWidget:
        headers = ["Address A", "Address B", "Packets", "Bytes", "Packets A→B", "Bytes A→B",
                   "Packets B→A", "Bytes B→A", "Rel Start", "Duration"]
        table = _table(headers, len(rows))
        first = self.stats.first_ns or 0
        for r, c in enumerate(rows):
            cells = [QTableWidgetItem(c.a), QTableWidgetItem(c.b), NumberItem(c.packets),
                     NumberItem(c.bytes), NumberItem(c.packets_ab), NumberItem(c.bytes_ab),
                     NumberItem(c.packets_ba), NumberItem(c.bytes_ba),
                     NumberItem(c.start_ns - first,
                                format_relative_time(c.start_ns - first)[:-3]),
                     NumberItem(c.duration_ns, format_relative_time(c.duration_ns)[:-3])]
            for column, cell in enumerate(cells):
                table.setItem(r, column, cell)
            table.item(r, 0).setData(Qt.ItemDataRole.UserRole, conversation_filter(kind, c))
        table.setSortingEnabled(True)
        table.sortItems(3, Qt.SortOrder.DescendingOrder)  # busiest (most bytes) first
        table.cellDoubleClicked.connect(lambda row, _col, t=table: self._filter_row(t, row))
        return table

    def _endpoint_table(self, rows) -> QTableWidget:
        headers = ["Address", "Packets", "Bytes", "Tx Packets", "Tx Bytes", "Rx Packets",
                   "Rx Bytes"]
        table = _table(headers, len(rows))
        for r, e in enumerate(rows):
            cells = [QTableWidgetItem(e.address), NumberItem(e.packets), NumberItem(e.bytes),
                     NumberItem(e.tx_packets), NumberItem(e.tx_bytes), NumberItem(e.rx_packets),
                     NumberItem(e.rx_bytes)]
            for column, cell in enumerate(cells):
                table.setItem(r, column, cell)
        table.setSortingEnabled(True)
        table.sortItems(2, Qt.SortOrder.DescendingOrder)  # busiest (most bytes) first
        return table

    def _io_graph(self) -> QChartView:
        packets = QLineSeries()
        packets.setName("Packets per second")
        seconds = self.stats.interval_ns / 1e9
        for i, (count, _) in enumerate(self.stats.io):  # steps: each interval's rate is flat
            rate = count / seconds
            packets.append(i * seconds, rate)
            packets.append((i + 1) * seconds, rate)
        chart = QChart()
        chart.addSeries(packets)
        chart.setTheme(QChart.ChartTheme.ChartThemeDark if is_dark()
                       else QChart.ChartTheme.ChartThemeLight)
        x_axis, y_axis = QValueAxis(), QValueAxis()
        x_axis.setTitleText("Time (s)")
        y_axis.setTitleText("Packets/s")
        x_axis.setRange(0, max(len(self.stats.io) * seconds, seconds))
        y_axis.setRange(0, max((c for c, _ in self.stats.io), default=1) / seconds * 1.1 or 1)
        for axis in (x_axis, y_axis):
            axis.applyNiceNumbers()
            axis.setLabelFormat("%g")
        chart.addAxis(x_axis, Qt.AlignmentFlag.AlignBottom)
        chart.addAxis(y_axis, Qt.AlignmentFlag.AlignLeft)
        packets.attachAxis(x_axis)
        packets.attachAxis(y_axis)
        chart.legend().setVisible(False)
        chart.setTitle(f"Packets per second, in {seconds:g} s intervals")
        view = QChartView(chart)
        view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.io_series = packets
        return view

    def _experts(self) -> QTreeWidget:
        tree = QTreeWidget()
        tree.setHeaderLabels(["Severity / message", "Count", "Protocol"])
        groups: dict[tuple, list] = defaultdict(list)
        for item in self.stats.experts:
            groups[(item.severity, item.protocol, item.message)].append(item.frame)
        for (severity, protocol, message), frames in sorted(
                groups.items(), key=lambda g: (-g[0][0], -len(g[1]))):
            parent = QTreeWidgetItem(tree, [f"{severity.name.capitalize()}: {message}",
                                            f"{len(frames):,}", protocol])
            parent.setForeground(0, QBrush(QColor(SEVERITY_COLORS[severity])))
            for frame in frames[:1000]:
                child = QTreeWidgetItem(parent, [f"Frame {frame}", "", protocol])
                child.setData(0, Qt.ItemDataRole.UserRole, frame)
        tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        tree.itemDoubleClicked.connect(self._go_to)
        self.expert_tree = tree
        return tree

    # --- actions ----------------------------------------------------------------------------

    def _filter_row(self, table: QTableWidget, row: int) -> None:
        expression = table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        if expression and self._on_filter is not None:
            self._on_filter(expression)

    def _go_to(self, item: QTreeWidgetItem) -> None:
        frame = item.data(0, Qt.ItemDataRole.UserRole)
        if frame and self._on_go_to is not None:
            self._on_go_to(frame)


def conversation_filter(kind: str, conversation) -> str:
    """A display filter that shows one conversation."""
    if kind in ("tcp", "udp") and conversation.stream is not None:
        return f"{kind}.stream == {conversation.stream}"
    field = {"eth": "eth.addr", "ipv4": "ip.addr", "ipv6": "ipv6.addr"}[kind]
    return f"{field} == {conversation.a} && {field} == {conversation.b}"


def _table(headers: list[str], rows: int) -> QTableWidget:
    table = QTableWidget(rows, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.verticalHeader().hide()
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    table.horizontalHeader().setStretchLastSection(True)
    return table
