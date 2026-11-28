"""Follow TCP/UDP Stream window: the conversation, side A in red, side B in blue."""

from __future__ import annotations

from PySide6.QtGui import QColor, QFontDatabase, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
)

from sniffer.analysis.follow import Stream, hex_lines, printable
from sniffer.ui.theme import is_dark

# (foreground, background) for side A and side B, in light and dark themes (Wireshark's hues)
SIDE_COLORS = {
    False: (("#7f0000", "#fbeded"), ("#00007f", "#ededfb")),
    True: (("#ff9c9c", "#3a1f22"), ("#9cb8ff", "#1f263a")),
}


class FollowDialog(QDialog):
    def __init__(self, stream: Stream, parent=None, *, on_filter=None):
        super().__init__(parent)
        self.stream = stream
        self._on_filter = on_filter
        a, b = stream.endpoints
        a_bytes, b_bytes = stream.byte_counts()
        self.setWindowTitle(f"Follow {stream.kind.upper()} Stream ({stream.filter}) - sniffer")
        self.resize(900, 640)

        self.text = QTextEdit()
        self.text.setReadOnly(True)
        self.text.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        self.text.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.summary = QLabel(f"{len(stream.frames):,} packets. A = {a}, B = {b}.")
        self.side = QComboBox()
        self.side.addItem(f"Entire conversation ({a_bytes + b_bytes:,} bytes)", None)
        self.side.addItem(f"{a} → {b} ({a_bytes:,} bytes)", 0)
        self.side.addItem(f"{b} → {a} ({b_bytes:,} bytes)", 1)
        self.format = QComboBox()
        self.format.addItems(["ASCII", "Hex Dump", "UTF-8"])
        filter_button = QPushButton("Filter This Stream")
        save_button = QPushButton("Save As...")
        close_button = QPushButton("Close")
        controls = QHBoxLayout()
        controls.addWidget(QLabel("Show:"))
        controls.addWidget(self.side, 1)
        controls.addWidget(QLabel("as"))
        controls.addWidget(self.format)
        controls.addStretch()
        for button in (filter_button, save_button, close_button):
            controls.addWidget(button)
        layout = QVBoxLayout(self)
        layout.addWidget(self.text, 1)
        layout.addWidget(self.summary)
        layout.addLayout(controls)

        self.side.currentIndexChanged.connect(self.render)
        self.format.currentIndexChanged.connect(self.render)
        filter_button.clicked.connect(self._filter)
        save_button.clicked.connect(self._save)
        close_button.clicked.connect(self.close)
        self.render()

    def render(self) -> None:
        direction = self.side.currentData()
        mode = self.format.currentText()
        palette = SIDE_COLORS[is_dark()]
        self.text.clear()
        cursor = self.text.textCursor()
        for chunk in self.stream.chunks:
            if direction not in (None, chunk.direction):
                continue
            fg, bg = palette[chunk.direction]
            fmt = QTextCharFormat()
            fmt.setForeground(QColor(fg))
            fmt.setBackground(QColor(bg))
            if mode == "Hex Dump":
                text = hex_lines(chunk.data, indent="    " * chunk.direction) + "\n"
            elif mode == "UTF-8":
                text = chunk.data.decode("utf-8", errors="replace")
            else:
                text = printable(chunk.data)
            cursor.insertText(text, fmt)
        self.text.moveCursor(QTextCursor.MoveOperation.Start)

    def shown_text(self) -> str:
        return self.text.toPlainText()

    def _filter(self) -> None:
        if self._on_filter is not None:
            self._on_filter(self.stream.filter)

    def _save(self) -> None:
        path, chosen = QFileDialog.getSaveFileName(
            self, "Save stream", f"{self.stream.kind}-stream-{self.stream.index}",
            "Raw bytes (*.bin);;Text as shown (*.txt)")
        if not path:
            return
        if chosen.startswith("Raw"):
            with open(path, "wb") as f:
                f.write(self.stream.data(self.side.currentData()))
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.shown_text())
