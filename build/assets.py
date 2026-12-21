"""Generate build assets from code (single source of truth): assets/credwatch.ico and build/version_info.txt."""
from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QPointF, QRectF, Qt  # noqa: E402
from PySide6.QtGui import QColor, QGuiApplication, QImage, QPainter, QPainterPath, QPen, QPolygonF  # noqa: E402

from core import APP_NAME, VERSION  # noqa: E402

SIZES = (16, 24, 32, 48, 64, 128, 256)


def render(size: int) -> QImage:
    img = QImage(size, size, QImage.Format_ARGB32)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHints(QPainter.Antialiasing | QPainter.SmoothPixmapTransform)
    p.scale(size / 256, size / 256)
    p.setPen(QPen(QColor("#2b2e34"), 6))
    p.setBrush(QColor("#0b0b0d"))
    p.drawRoundedRect(QRectF(8, 8, 240, 240), 52, 52)
    sh = QPainterPath(QPointF(128, 46))
    sh.lineTo(196, 72); sh.lineTo(196, 128); sh.cubicTo(196, 168, 164, 196, 128, 212)
    sh.cubicTo(92, 196, 60, 168, 60, 128); sh.lineTo(60, 72); sh.closeSubpath()
    p.setPen(QPen(QColor("#ff7a1a"), 14, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    p.setBrush(QColor("#2a1706"))
    p.drawPath(sh)
    p.setPen(QPen(QColor("#3ddc84"), 14, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    p.drawPolyline(QPolygonF([QPointF(95, 130), QPointF(119, 154), QPointF(163, 102)]))
    p.end()
    return img


def png_bytes(img: QImage) -> bytes:
    ba = QByteArray(); buf = QBuffer(ba); buf.open(QIODevice.WriteOnly); img.save(buf, "PNG"); buf.close()
    return bytes(ba)


def make_ico(path: Path) -> None:
    images = [(s, png_bytes(render(s))) for s in SIZES]
    head = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries, blobs = b"", b""
    for s, data in images:
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(data), offset + len(blobs))
        blobs += data
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(head + entries + blobs)


def make_version_info(path: Path, exe_name: str = f"{APP_NAME}.exe", desc: str = "Windows credential exposure and security configuration auditor") -> None:
    v = tuple(int(x) for x in VERSION.split(".")) + (0,) * (4 - len(VERSION.split(".")))
    path.write_text(f"""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(filevers={v}, prodvers={v}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', '{APP_NAME} project'),
      StringStruct('FileDescription', '{APP_NAME} - {desc}'),
      StringStruct('FileVersion', '{VERSION}.0'),
      StringStruct('InternalName', '{APP_NAME}'),
      StringStruct('LegalCopyright', 'MIT License. For authorized security assessments.'),
      StringStruct('OriginalFilename', '{exe_name}'),
      StringStruct('ProductName', '{APP_NAME}'),
      StringStruct('ProductVersion', '{VERSION}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""", encoding="utf-8")


if __name__ == "__main__":
    app = QGuiApplication([])
    make_ico(ROOT / "assets" / "credwatch.ico")
    make_version_info(ROOT / "build" / "version_info.txt")
    make_version_info(ROOT / "build" / "version_info_cli.txt", f"{APP_NAME}-cli.exe", "console edition (command line, no GUI)")
    render(256).save(str(ROOT / "assets" / "credwatch_256.png"))
    print("assets generated:", (ROOT / "assets" / "credwatch.ico").stat().st_size, "bytes ico, version", VERSION)
