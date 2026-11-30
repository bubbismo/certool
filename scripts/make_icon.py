"""Genera assets/icon.ico dal disegno in certool.ui.icon (per l'eseguibile).

Uso:  .\\.venv\\Scripts\\python scripts\\make_icon.py
Il file .ico contiene immagini PNG di più dimensioni (formato supportato da Windows Vista in poi).
"""

import struct
import sys
from pathlib import Path

from PySide6.QtCore import QBuffer, QByteArray, QIODevice
from PySide6.QtGui import QGuiApplication

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from certool.ui.icon import ICON_SIZES, draw_icon  # noqa: E402


def png_bytes(size: int) -> bytes:
    data = QByteArray()
    buffer = QBuffer(data)
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    draw_icon(size).save(buffer, "PNG")
    buffer.close()
    return bytes(data.data())


def main() -> None:
    _app = QGuiApplication(sys.argv)
    images = [(size, png_bytes(size)) for size in ICON_SIZES]
    header = struct.pack("<HHH", 0, 1, len(images))  # riservato, tipo 1 = icona, numero di immagini
    offset = 6 + 16 * len(images)
    entries = b""
    payload = b""
    for size, png in images:
        dimension = 0 if size >= 256 else size  # 0 significa 256
        entries += struct.pack("<BBBBHHII", dimension, dimension, 0, 0, 1, 32, len(png), offset)
        payload += png
        offset += len(png)
    target = Path(__file__).resolve().parent.parent / "assets" / "icon.ico"
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(header + entries + payload)
    print(f"Scritto {target} ({target.stat().st_size} byte)")


if __name__ == "__main__":
    main()
