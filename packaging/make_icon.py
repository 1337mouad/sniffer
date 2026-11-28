"""Make the app icon from a picture: a square crop, saved as the window icon (PNG) and as a
Windows .ico with every size Windows asks for (taskbar, title bar, Explorer, the .exe).

    .venv\\Scripts\\python packaging\\make_icon.py                 # packaging\\icon-source.jpg
    .venv\\Scripts\\python packaging\\make_icon.py my-picture.png  # or any picture

Without a crop given, it takes the biggest square around the middle of the picture, nudged by
--center (fractions of the width and height, e.g. --center 0.5 0.52) and shrunk by --zoom.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESOURCES = ROOT / "src" / "sniffer" / "ui" / "resources"
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def png_bytes(image) -> bytes:
    from PySide6.QtCore import QBuffer, QByteArray, QIODevice

    data = QByteArray()
    buffer = QBuffer(data)
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(data)


def write_ico(images: dict[int, bytes], path: Path) -> None:
    """An .ico holding PNG images (Windows Vista and later read these at every size)."""
    header = struct.pack("<HHH", 0, 1, len(images))
    entries, blobs = b"", b""
    offset = 6 + 16 * len(images)
    for size, blob in sorted(images.items()):
        side = 0 if size >= 256 else size  # 0 means 256
        entries += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(blob), offset)
        blobs += blob
        offset += len(blob)
    path.write_bytes(header + entries + blobs)


def main() -> int:
    parser = argparse.ArgumentParser(description="Make the app icon from a picture.")
    parser.add_argument("picture", nargs="?", default=str(ROOT / "packaging" / "icon-source.jpg"))
    parser.add_argument("--center", nargs=2, type=float, default=(0.5, 0.52),
                        metavar=("X", "Y"), help="crop center, as fractions (default 0.5 0.52)")
    parser.add_argument("--zoom", type=float, default=0.86,
                        help="crop side as a fraction of the biggest square (default 0.86)")
    args = parser.parse_args()

    from PySide6.QtCore import QRect, Qt
    from PySide6.QtGui import QGuiApplication, QImage

    app = QGuiApplication.instance() or QGuiApplication(sys.argv[:1])  # noqa: F841 - Qt needs one
    picture = QImage(args.picture)
    if picture.isNull():
        print(f"error: can't read {args.picture}", file=sys.stderr)
        return 1
    side = int(min(picture.width(), picture.height()) * args.zoom)
    cx, cy = picture.width() * args.center[0], picture.height() * args.center[1]
    left = int(min(max(cx - side / 2, 0), picture.width() - side))
    top = int(min(max(cy - side / 2, 0), picture.height() - side))
    square = picture.copy(QRect(left, top, side, side))

    RESOURCES.mkdir(parents=True, exist_ok=True)
    smooth = Qt.TransformationMode.SmoothTransformation
    big = square.scaled(256, 256, Qt.AspectRatioMode.IgnoreAspectRatio, smooth)
    big.save(str(RESOURCES / "icon.png"), "PNG")
    sizes = {size: png_bytes(square.scaled(size, size, Qt.AspectRatioMode.IgnoreAspectRatio,
                                           smooth)) for size in ICO_SIZES}
    write_ico(sizes, RESOURCES / "icon.ico")
    print(f"cropped {side}x{side} at ({left}, {top}) from {picture.width()}x{picture.height()}")
    print(f"wrote {RESOURCES / 'icon.png'} and {RESOURCES / 'icon.ico'} ({len(sizes)} sizes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
