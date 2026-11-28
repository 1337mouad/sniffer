"""The packet-details pane: a dissection's protocol tree.

Remembers which layers you opened, so stepping through packets keeps
"Internet Protocol Version 4" expanded once you've expanded it (like Wireshark).
"""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QGuiApplication
from PySide6.QtWidgets import QAbstractItemView, QMenu, QTreeWidget, QTreeWidgetItem

from sniffer.core.engine import Dissection
from sniffer.core.tree import Node, Severity
from sniffer.filter import field_filter
from sniffer.ui.theme import ThemedView

NODE_ROLE = Qt.ItemDataRole.UserRole + 1
SEVERITY_COLORS = {
    Severity.ERROR: "#e5484d",
    Severity.WARNING: "#d9822b",
    Severity.NOTE: "#3e8ed0",
    Severity.CHAT: "#8a8f98",
}


class DetailTree(ThemedView, QTreeWidget):
    nodeSelected = Signal(object)  # the selected tree Node, or None  # noqa: N815
    filterRequested = Signal(str, bool)  # filter text, apply it now  # noqa: N815
    columnRequested = Signal(str)  # a field to show as a packet-list column  # noqa: N815

    def __init__(self, parent=None):
        super().__init__(parent)
        self.apply_view_palette()
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._context_menu)
        self.setHeaderHidden(True)
        self.setUniformRowHeights(True)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setExpandsOnDoubleClick(True)
        self._expanded: set[str] = set()
        self._filling = False
        self.dissection: Dissection | None = None
        self.itemSelectionChanged.connect(self._selection_changed)
        self.itemExpanded.connect(lambda item: self._remember(item, True))
        self.itemCollapsed.connect(lambda item: self._remember(item, False))

    def show_dissection(self, dissection: Dissection | None) -> None:
        self._filling = True
        try:
            self.clear()
            self.dissection = dissection
            if dissection is not None:
                self._add_children(self.invisibleRootItem(), dissection.tree, "")
        finally:
            self._filling = False
        self.nodeSelected.emit(None)

    def _add_children(self, parent: QTreeWidgetItem, node: Node, path: str) -> None:
        for child in node.children:
            if child.hidden:
                continue
            item = QTreeWidgetItem(parent, [child.text])
            item.setData(0, NODE_ROLE, child)
            key = f"{path}/{_key(child)}"
            item.setData(0, Qt.ItemDataRole.UserRole, key)
            if child.severity is not None:
                item.setForeground(0, QBrush(QColor(SEVERITY_COLORS[child.severity])))
            if child.field is not None and child.field.is_protocol:
                font = QFont(item.font(0))
                font.setBold(True)
                item.setFont(0, font)
            if child.children:
                self._add_children(item, child, key)
                if key in self._expanded:
                    item.setExpanded(True)

    def _remember(self, item: QTreeWidgetItem, expanded: bool) -> None:
        if self._filling:
            return
        key = item.data(0, Qt.ItemDataRole.UserRole)
        (self._expanded.add if expanded else self._expanded.discard)(key)

    def _selection_changed(self) -> None:
        if self._filling:
            return
        items = self.selectedItems()
        self.nodeSelected.emit(items[0].data(0, NODE_ROLE) if items else None)

    def selected_node(self) -> Node | None:
        items = self.selectedItems()
        return items[0].data(0, NODE_ROLE) if items else None

    def select_byte(self, offset: int, data: bytes | None = None) -> Node | None:
        """Select the field covering byte ``offset`` of ``data`` (a tab of the bytes pane;
        None: any): the smallest one, and on a tie the outermost (so a click on TCP's flags
        byte selects "Flags", not one flag)."""
        best, best_key = None, None
        order = 0
        stack = [(self.invisibleRootItem().child(i), 0)
                 for i in reversed(range(self.invisibleRootItem().childCount()))]
        while stack:  # depth first, in display order
            item, depth = stack.pop()
            node: Node = item.data(0, NODE_ROLE)
            if node.buffer is not None and node.length > 0 and (
                    data is None or node.buffer.data is data):
                start = node.absolute_offset
                key = (node.length, depth, order)
                if start <= offset < start + node.length and (best_key is None or key < best_key):
                    best, best_key = item, key
            order += 1
            stack.extend((item.child(i), depth + 1) for i in reversed(range(item.childCount())))
        if best is None:
            return None
        parent = best.parent()
        while parent is not None:
            parent.setExpanded(True)
            parent = parent.parent()
        self.setCurrentItem(best)
        self.scrollToItem(best)
        return best.data(0, NODE_ROLE)

    def select_field(self, abbrev: str) -> Node | None:
        """Select the first node of a field (handy for tests and "go to field")."""
        stack = [self.invisibleRootItem().child(i)
                 for i in reversed(range(self.invisibleRootItem().childCount()))]
        while stack:
            item = stack.pop()
            node: Node = item.data(0, NODE_ROLE)
            if node.field is not None and node.field.abbrev == abbrev:
                parent = item.parent()
                while parent is not None:
                    parent.setExpanded(True)
                    parent = parent.parent()
                self.setCurrentItem(item)
                self.scrollToItem(item)
                return node
            stack.extend(item.child(i) for i in reversed(range(item.childCount())))
        return None


    def _context_menu(self, position) -> None:
        item = self.itemAt(position)
        if item is None:
            return
        node: Node = item.data(0, NODE_ROLE)
        expression = field_filter(node)
        menu = QMenu(self)
        apply_action = menu.addAction("Apply as Filter")
        prepare_action = menu.addAction("Prepare as Filter")
        column_action = menu.addAction("Apply as Column")
        column_action.setEnabled(node.field is not None and not node.field.is_protocol
                                 and node.value is not None)
        menu.addSeparator()
        copy_line = menu.addAction("Copy Line")
        copy_name = menu.addAction("Copy Field Name")
        copy_filter = menu.addAction("Copy as Filter")
        for action in (apply_action, prepare_action, copy_name, copy_filter):
            action.setEnabled(expression is not None)
        chosen = menu.exec(self.viewport().mapToGlobal(position))
        if chosen is apply_action:
            self.filterRequested.emit(expression, True)
        elif chosen is prepare_action:
            self.filterRequested.emit(expression, False)
        elif chosen is column_action:
            self.columnRequested.emit(node.field.abbrev)
        elif chosen is copy_line:
            QGuiApplication.clipboard().setText(item.text(0))
        elif chosen is copy_name:
            QGuiApplication.clipboard().setText(node.field.abbrev)
        elif chosen is copy_filter:
            QGuiApplication.clipboard().setText(expression)


def _key(node: Node) -> str:
    return node.field.abbrev if node.field is not None else (node.label or "")
