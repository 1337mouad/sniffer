"""Light/dark theme handling (Qt 6.8+ color schemes) and theme-aware colors."""

from __future__ import annotations

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QColor, QGuiApplication, QPalette

THEMES = ("system", "light", "dark")
_SCHEMES = {
    "system": Qt.ColorScheme.Unknown,  # follow Windows
    "light": Qt.ColorScheme.Light,
    "dark": Qt.ColorScheme.Dark,
}
# (light theme, dark theme) backgrounds for filter fields
VALID = ("#c9efc9", "#1f4a2c")
INVALID = ("#f6c9c9", "#5b2226")


def setup_style(app) -> None:
    """Fusion: whole-row selection bars in tables and consistent light/dark palettes
    (the native Windows 11 style draws a separate rounded pill per table cell)."""
    app.setStyle("Fusion")


def apply_theme(theme: str) -> None:
    QGuiApplication.styleHints().setColorScheme(_SCHEMES.get(theme, Qt.ColorScheme.Unknown))


def view_palette() -> QPalette:
    """The app palette, adjusted for data views:

    * the selection keeps its color when the window isn't focused (like Wireshark), and
    * alternate rows get a neutral tint (Fusion's dark palette takes it from the Windows
      accent color, which can turn every other row red).
    """
    palette = QPalette(QGuiApplication.palette())
    active = QPalette.ColorGroup.Active
    highlight = palette.color(active, QPalette.ColorRole.Highlight)
    highlighted_text = palette.color(active, QPalette.ColorRole.HighlightedText)
    alternate = mix(palette.color(active, QPalette.ColorRole.Base),
                    palette.color(active, QPalette.ColorRole.Text), 0.05)
    for group in (QPalette.ColorGroup.Active, QPalette.ColorGroup.Inactive):
        palette.setColor(group, QPalette.ColorRole.Highlight, highlight)
        palette.setColor(group, QPalette.ColorRole.HighlightedText, highlighted_text)
        palette.setColor(group, QPalette.ColorRole.AlternateBase, alternate)
    return palette


def mix(color: QColor, other: QColor, amount: float) -> QColor:
    return QColor(
        round(color.red() + (other.red() - color.red()) * amount),
        round(color.green() + (other.green() - color.green()) * amount),
        round(color.blue() + (other.blue() - color.blue()) * amount),
    )


class ThemedView:
    """Mixin for views: re-apply ``view_palette()`` whenever the app's colors change."""

    def apply_view_palette(self) -> None:
        palette = view_palette()
        if palette != self.palette():  # setPalette itself sends a palette-change event
            self.setPalette(palette)

    def changeEvent(self, event) -> None:  # noqa: N802 - Qt API
        super().changeEvent(event)
        if event.type() in (QEvent.Type.ApplicationPaletteChange, QEvent.Type.ThemeChange):
            self.apply_view_palette()


def is_dark() -> bool:
    palette = QGuiApplication.palette()
    return palette.color(QPalette.ColorRole.Window).lightness() < 128


def pick(colors: tuple[str, str]) -> str:
    return colors[1] if is_dark() else colors[0]
