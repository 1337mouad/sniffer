"""Build the Windows app: dist\\sniffer\\ (SnifferApp.exe, sniffer.exe, plugins\\) and a zip.

    .venv\\Scripts\\python -m pip install -e ".[gui,crypto,build]"
    .venv\\Scripts\\python packaging\\build.py

Npcap isn't included (its license doesn't allow redistributing it): install it from
https://npcap.com, as for running from source.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
APP = DIST / "sniffer"


def main() -> int:
    sys.path.insert(0, str(ROOT / "src"))
    from sniffer import __version__

    command = [sys.executable, "-m", "PyInstaller", str(ROOT / "packaging" / "sniffer.spec"),
               "--noconfirm", "--clean", "--distpath", str(DIST),
               "--workpath", str(ROOT / "build" / "pyinstaller"), "--log-level", "WARN"]
    print("Running PyInstaller...")
    result = subprocess.run(command, cwd=ROOT)
    if result.returncode:
        return result.returncode

    plugins = APP / "plugins"
    plugins.mkdir(exist_ok=True)
    for source in (ROOT / "plugins").iterdir():
        if source.suffix in (".py", ".md"):
            shutil.copy2(source, plugins / source.name)
    shutil.copy2(ROOT / "README.md", APP / "README.md")

    archive = DIST / f"sniffer-{__version__}-windows-x64.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as out:
        for path in sorted(APP.rglob("*")):
            if path.is_file():
                out.write(path, Path("sniffer") / path.relative_to(APP))
    size = sum(p.stat().st_size for p in APP.rglob("*") if p.is_file())
    print(f"{APP}: {size / 1e6:.0f} MB")
    print(f"{archive}: {archive.stat().st_size / 1e6:.0f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
