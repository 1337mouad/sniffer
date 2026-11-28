"""Filter inputs that check themselves as you type: green when valid, red when not.

* ``DisplayFilterBar``: the display filter, with field-name completion. Enter or
  "Apply" applies it; "Clear" shows every packet again.
* ``ValidatedLineEdit``: the building block, also used for the capture filter.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from PySide6.QtCore import QEvent, QStringListModel, Qt, Signal
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import QCompleter, QHBoxLayout, QLineEdit, QPushButton, QWidget

from sniffer.core.engine import load_builtin_dissectors
from sniffer.core.fields import FIELDS
from sniffer.filter import DisplayFilter, FilterError, compile_filter
from sniffer.ui.theme import INVALID, VALID, pick

WORD_BEFORE_CURSOR = re.compile(r"[A-Za-z_][\w.\-]*$")


class ValidatedLineEdit(QLineEdit):
    """``check(text)`` returns None when the text is fine, or a message explaining why not."""

    stateChanged = Signal(str)  # "empty", "valid" or "invalid"  # noqa: N815

    def __init__(self, check: Callable[[str], str | None], parent=None):
        super().__init__(parent)
        self._check = check
        self.state = "empty"
        self.problem: str | None = None
        self.textChanged.connect(self.revalidate)

    def revalidate(self, text: str | None = None) -> None:
        text = self.text() if text is None else text
        if not text.strip():
            self.state, self.problem = "empty", None
        else:
            self.problem = self._check(text)
            self.state = "invalid" if self.problem else "valid"
        self.setToolTip(self.problem or "")
        self.refresh_colors()
        self.stateChanged.emit(self.state)

    def refresh_colors(self) -> None:
        color = pick(VALID if self.state == "valid" else INVALID)
        style = "" if self.state == "empty" else f"QLineEdit {{ background-color: {color}; }}"
        # Only when it changes: setting a style sheet itself causes a palette-change event.
        if style != self.styleSheet():
            self.setStyleSheet(style)

    def changeEvent(self, event) -> None:  # noqa: N802 - Qt API
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange:
            self.refresh_colors()  # the theme may have switched between light and dark


class DisplayFilterBar(QWidget):
    applied = Signal(object)  # DisplayFilter, or None for "show everything"
    problem = Signal(str)  # why the filter can't be applied

    def __init__(self, parent=None):
        super().__init__(parent)
        load_builtin_dissectors()
        self.compiled: DisplayFilter | None = None
        self.applied_text = ""
        self.edit = ValidatedLineEdit(self._check)
        self.edit.setPlaceholderText(
            "Apply a display filter ...  (Ctrl+/)   e.g. dns && ip.addr == 192.168.0.0/16")
        self.edit.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.apply_button = QPushButton("Apply")
        self.clear_button = QPushButton("Clear")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(4, 2, 4, 2)
        layout.addWidget(self.edit, 1)
        layout.addWidget(self.apply_button)
        layout.addWidget(self.clear_button)
        self.edit.returnPressed.connect(self.apply)
        self.apply_button.clicked.connect(self.apply)
        self.clear_button.clicked.connect(self.clear)
        self._completer = QCompleter(QStringListModel(sorted(f.abbrev for f in FIELDS)), self)
        self._completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self._completer.setWidget(self.edit)
        self._completer.activated.connect(self._insert_completion)
        self.edit.textEdited.connect(self._complete)

    def _check(self, text: str) -> str | None:
        try:
            self.compiled = compile_filter(text)
        except FilterError as exc:
            self.compiled = None
            return f"{exc.message}\n\n{exc.caret()}"
        return None

    def set_text(self, text: str) -> None:
        self.edit.setText(text)

    def apply(self) -> bool:
        """Apply what's typed. Returns False (and emits ``problem``) if it's invalid."""
        if self._completer.popup().isVisible():
            return False
        text = self.edit.text().strip()
        if self.edit.state == "invalid":
            self.problem.emit((self.edit.problem or "invalid filter").split("\n")[0])
            return False
        self.applied_text = text
        self.applied.emit(self.compiled if text else None)
        return True

    def clear(self) -> None:
        self.edit.clear()
        self.apply()

    # --- completion of field names ----------------------------------------------------------

    def _complete(self, text: str) -> None:
        match = WORD_BEFORE_CURSOR.search(text[: self.edit.cursorPosition()])
        popup = self._completer.popup()
        if not match or len(match.group()) < 2:
            popup.hide()
            return
        prefix = match.group()
        self._completer.setCompletionPrefix(prefix)
        if self._completer.completionCount() == 0 or (
                self._completer.completionCount() == 1
                and self._completer.currentCompletion() == prefix):
            popup.hide()
            return
        rect = self.edit.cursorRect()
        rect.setWidth(320)
        self._completer.complete(rect)

    def _insert_completion(self, completion: str) -> None:
        cursor = self.edit.cursorPosition()
        before, after = self.edit.text()[:cursor], self.edit.text()[cursor:]
        match = WORD_BEFORE_CURSOR.search(before)
        start = match.start() if match else cursor
        self.edit.setText(before[:start] + completion + after)
        self.edit.setCursorPosition(start + len(completion))
