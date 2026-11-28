"""Start the GUI: ``sniffer gui [file]``."""

from __future__ import annotations

import os
import sys

from PySide6.QtCore import QSettings, QTimer
from PySide6.QtWidgets import QApplication

from sniffer import __version__
from sniffer.ui.icons import app_icon, use_own_taskbar_identity
from sniffer.ui.main_window import MainWindow
from sniffer.ui.theme import setup_style

SELFTEST_ENV = "SNIFFER_GUI_SELFTEST"  # a file: start, write a report there, quit (packaging)


def run(file: str | None = None, argv: list[str] | None = None) -> int:
    use_own_taskbar_identity()  # before any window: the taskbar shows our icon, not Python's
    app = QApplication.instance() or QApplication(argv if argv is not None else sys.argv[:1])
    app.setWindowIcon(app_icon())  # every window and dialog
    app.setApplicationName("sniffer")
    app.setOrganizationName("sniffer")
    app.setApplicationVersion(__version__)
    setup_style(app)
    report = os.environ.get(SELFTEST_ENV)
    # a self-test keeps its window layout out of your real settings
    settings = QSettings(report + ".ini", QSettings.Format.IniFormat) if report else None
    window = MainWindow(settings)
    window.show()
    if file:
        window.open_file(file, ask=False)
    if report:
        QTimer.singleShot(2000, lambda: _selftest(window, report, app))
    return app.exec()


def _selftest(window: MainWindow, report: str, app: QApplication) -> None:
    window.updater.run_until_caught_up()
    features = window.features
    plugins = [p.name for p in features.manager.plugins.values() if not p.error]
    lines = [f"version {__version__}",
             f"packets {len(window.store) if window.store is not None else 0}",
             f"plugins {','.join(sorted(plugins))}",
             f"panels {len(features.docks)}",
             f"columns {','.join(window.model.titles())}"]
    with open(report, "w", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")
    window.unsaved = False
    window.close()
    app.quit()


def main() -> int:
    """Entry point of the window without a console: SnifferApp.exe (built app) or
    .venv\\Scripts\\sniffer-gui.exe (pip's launcher)."""
    return run(sys.argv[1] if len(sys.argv) > 1 else None)
