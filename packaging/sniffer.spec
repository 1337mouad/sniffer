# PyInstaller spec: one folder with two programs sharing their libraries.
#   sniffer.exe      the command line (also what the window runs to capture)
#   SnifferApp.exe   the window, without a console
# Build with:  .venv\Scripts\python packaging\build.py
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).parent
SOURCE = str(ROOT / "src")
RESOURCES = ROOT / "src" / "sniffer" / "ui" / "resources"
ICON = str(RESOURCES / "icon.ico")  # made by packaging/make_icon.py

# Built-in features, panels and dissectors are imported inside functions or by name;
# take the whole package so plugins can use any of it.
HIDDEN = collect_submodules("sniffer") + ["cryptography.hazmat.primitives.ciphers.aead"]
# Qt parts sniffer doesn't use (they'd add a lot of megabytes).
EXCLUDES = [
    "tkinter", "unittest", "pydoc_data", "test", "pytest", "ruff",
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebEngineQuick",
    "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtQuickWidgets", "PySide6.Qt3DCore",
    "PySide6.Qt3DRender", "PySide6.QtMultimedia", "PySide6.QtMultimediaWidgets",
    "PySide6.QtPdf", "PySide6.QtPdfWidgets", "PySide6.QtBluetooth", "PySide6.QtPositioning",
    "PySide6.QtLocation", "PySide6.QtSensors", "PySide6.QtSerialPort", "PySide6.QtSql",
    "PySide6.QtTest", "PySide6.QtDesigner", "PySide6.QtHelp", "PySide6.QtDataVisualization",
    "PySide6.QtGraphs", "PySide6.QtRemoteObjects", "PySide6.QtScxml", "PySide6.QtSpatialAudio",
    "PySide6.QtTextToSpeech", "PySide6.QtWebSockets", "PySide6.QtWebChannel",
    "PySide6.QtNfc", "PySide6.QtHttpServer", "PySide6.QtUiTools", "PySide6.QtSvgWidgets",
]


def analysis(script):
    return Analysis([str(ROOT / "packaging" / script)], pathex=[SOURCE], hiddenimports=HIDDEN,
                    excludes=EXCLUDES, noarchive=False,
                    datas=[(str(RESOURCES), "sniffer/ui/resources")])  # window icon


cli = analysis("sniffer_cli.py")
gui = analysis("sniffer_gui.py")

cli_exe = EXE(PYZ(cli.pure), cli.scripts, [], exclude_binaries=True, name="sniffer",
              console=True, upx=False, icon=ICON)
gui_exe = EXE(PYZ(gui.pure), gui.scripts, [], exclude_binaries=True, name="SnifferApp",
              console=False, upx=False, icon=ICON)

COLLECT(cli_exe, cli.binaries, cli.datas, gui_exe, gui.binaries, gui.datas,
        name="sniffer", upx=False)
