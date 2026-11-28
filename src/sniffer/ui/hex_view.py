"""The packet-bytes pane: offset, hex and ASCII, with the selected field highlighted.

Each line shows 16 bytes::

    0000  45 00 00 54 a8 36 00 00  fa 11 17 8b 00 00 00 00  E..T.6..........
    ^col 0 ^col 6 (hex)                                       ^col 56 (ASCII)

Clicking a byte (in either column) emits ``byteClicked(offset)``.

A packet can have more bytes than the frame's own: a message reassembled from several
TCP segments, an uncompressed HTTP body, a decrypted QUIC payload. ``BytesPane`` shows
each in its own tab (the tabs appear only when there's more than the frame).
"""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFontDatabase, QPalette, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import QPlainTextEdit, QTabWidget, QTextEdit

from sniffer.ui.theme import ThemedView

PER_LINE = 16
HEX_START = 6
ASCII_START = 56


def hex_column(i: int) -> int:
    """Column of the first hex digit of the i-th byte in a line."""
    return HEX_START + 3 * i + (1 if i >= 8 else 0)


def format_line(offset: int, chunk: bytes) -> str:
    cells = [" " * 2] * PER_LINE
    for i, byte in enumerate(chunk):
        cells[i] = f"{byte:02x}"
    hex_part = " ".join(cells[:8]) + "  " + " ".join(cells[8:])
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    return f"{offset:04x}  {hex_part}  {text}"


def byte_at(line: int, column: int, size: int) -> int | None:
    """The byte offset under a (line, column) position, or None for offsets/gaps."""
    if column >= ASCII_START:
        i = column - ASCII_START
    else:
        i = next((n for n in range(PER_LINE) if hex_column(n) <= column <= hex_column(n) + 1),
                 None)
        if i is None:
            return None
    offset = line * PER_LINE + i
    return offset if i < PER_LINE and offset < size else None


class HexView(ThemedView, QPlainTextEdit):
    byteClicked = Signal(int)  # noqa: N815

    def __init__(self, parent=None):
        super().__init__(parent)
        self.apply_view_palette()
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.data = b""
        self.highlighted: tuple[int, int] | None = None  # (offset, length)

    def set_data(self, data: bytes) -> None:
        self.data = data
        self.highlighted = None
        self.setExtraSelections([])
        lines = [format_line(o, data[o : o + PER_LINE]) for o in range(0, len(data), PER_LINE)]
        self.setPlainText("\n".join(lines))

    def highlight(self, offset: int, length: int) -> None:
        """Mark bytes [offset, offset + length) in both columns and scroll to them."""
        end = min(offset + length, len(self.data))
        if offset >= end or offset < 0:
            self.clear_highlight()
            return
        self.highlighted = (offset, end - offset)
        palette = self.palette()
        fmt = QTextCharFormat()
        fmt.setBackground(palette.color(QPalette.ColorRole.Highlight))
        fmt.setForeground(palette.color(QPalette.ColorRole.HighlightedText))
        selections = []
        for line in range(offset // PER_LINE, (end - 1) // PER_LINE + 1):
            first = max(offset, line * PER_LINE) - line * PER_LINE
            last = min(end, (line + 1) * PER_LINE) - 1 - line * PER_LINE
            for start_col, end_col in ((hex_column(first), hex_column(last) + 2),
                                       (ASCII_START + first, ASCII_START + last + 1)):
                selection = QTextEdit.ExtraSelection()
                selection.format = fmt
                selection.cursor = self._cursor(line, start_col, end_col)
                selections.append(selection)
        self.setExtraSelections(selections)
        self.setTextCursor(self._cursor(offset // PER_LINE, 0, 0))
        self.ensureCursorVisible()

    def clear_highlight(self) -> None:
        self.highlighted = None
        self.setExtraSelections([])

    def highlighted_text(self) -> list[str]:
        """The highlighted pieces of text (hex parts and ASCII parts), for tests."""
        return [s.cursor.selectedText() for s in self.extraSelections()]

    def _cursor(self, line: int, start: int, end: int) -> QTextCursor:
        block = self.document().findBlockByNumber(line)
        cursor = QTextCursor(block)
        cursor.setPosition(block.position() + start)
        cursor.setPosition(block.position() + end, QTextCursor.MoveMode.KeepAnchor)
        return cursor

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        super().mouseReleaseEvent(event)
        if event.button() != Qt.MouseButton.LeftButton or self.textCursor().hasSelection():
            return
        cursor = self.cursorForPosition(event.position().toPoint())
        offset = byte_at(cursor.blockNumber(), cursor.positionInBlock(), len(self.data))
        if offset is not None:
            self.byteClicked.emit(offset)


class BytesPane(QTabWidget):
    """One hex view per data source: "Frame", then e.g. "Reassembled TCP (4,000 bytes)"."""

    byteClicked = Signal(object, int)  # noqa: N815 - (the source's bytes, offset)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setTabPosition(QTabWidget.TabPosition.South)
        self.setTabBarAutoHide(True)
        self.setDocumentMode(True)
        self.frame_view = HexView()
        self._add(self.frame_view, "Frame")

    @property
    def views(self) -> list[HexView]:
        return [self.widget(i) for i in range(self.count())]

    def _add(self, view: HexView, title: str) -> None:
        self.addTab(view, title)
        view.byteClicked.connect(lambda offset, v=view: self.byteClicked.emit(v.data, offset))

    def set_sources(self, frame: bytes, extra: list[tuple[str, bytes]] = ()) -> None:
        """Show a packet: its frame bytes, and any other bytes made while dissecting it."""
        while self.count() > 1:
            view = self.widget(1)
            self.removeTab(1)
            view.deleteLater()
        self.frame_view.set_data(frame)
        self.setTabText(0, f"Frame ({len(frame)} bytes)")
        for name, data in extra:
            view = HexView()
            view.set_data(data)
            self._add(view, name)
        self.setCurrentIndex(0)

    def show_node(self, node) -> bool:
        """Highlight a field's bytes in the tab they're in (switching to it)."""
        data = node.buffer.data if node.buffer is not None else None
        for index, view in enumerate(self.views):
            if view.data is data:
                for other in self.views:
                    if other is not view:
                        other.clear_highlight()
                self.setCurrentIndex(index)
                view.highlight(node.absolute_offset, node.length)
                return True
        self.clear_highlight()
        return False

    def clear_highlight(self) -> None:
        for view in self.views:
            view.clear_highlight()

    def apply_view_palette(self) -> None:
        for view in self.views:
            view.apply_view_palette()
            if view.highlighted:
                view.highlight(*view.highlighted)  # recolor the highlight
