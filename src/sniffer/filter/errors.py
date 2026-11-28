"""Display filter errors that point at the exact spot in the filter text."""

from __future__ import annotations


class FilterError(ValueError):
    """A display filter that can't be understood. ``position`` is 0-based."""

    def __init__(self, message: str, text: str, position: int, length: int = 1):
        super().__init__(message)
        self.message = message
        self.text = text
        self.position = max(0, min(position, len(text)))
        self.length = max(length, 1)

    def caret(self, indent: str = "") -> str:
        """The filter with the problem underlined::

            ip.srcc == 1.2.3.4
            ^~~~~~~
        """
        marker = " " * self.position + "^" + "~" * (self.length - 1)
        return f"{indent}{self.text}\n{indent}{marker}"

    def __str__(self) -> str:
        return f"{self.message} (column {self.position + 1})"
