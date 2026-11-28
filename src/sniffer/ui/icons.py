"""The app's icon: window title bar, taskbar, dialogs (and the .exe, see packaging/).

The files in ``resources/`` are made from a picture by ``packaging/make_icon.py``.
"""

from __future__ import annotations

import contextlib
import ctypes
import sys
from pathlib import Path

from PySide6.QtGui import QIcon

RESOURCES = Path(__file__).resolve().parent / "resources"
APP_ID = "sniffer.sniffer.gui"  # Windows groups taskbar buttons by this


def app_icon() -> QIcon:
    """Every size of the icon (an empty icon if the files are missing)."""
    icon = QIcon()
    for name in ("icon.ico", "icon.png"):
        path = RESOURCES / name
        if path.is_file():
            icon.addFile(str(path))
    return icon


def use_own_taskbar_identity() -> None:
    """Run from Python, Windows would group the window under python.exe and show Python's
    icon in the taskbar; with its own app ID it shows ours. Call before any window opens."""
    if sys.platform != "win32":
        return
    with contextlib.suppress(AttributeError, OSError):
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
