"""Vector icon set drawn with QPainter (consistent 24x24 line icons, 1.8px stroke). No external assets."""
from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap, QPolygonF


def _draw(name: str, p: QPainter) -> None:
    R, P = QRectF, QPointF
    if name == "dashboard":
        for x, y in ((3, 3), (13, 3), (3, 13), (13, 13)):
            p.drawRoundedRect(R(x, y, 8, 8), 2, 2)
    elif name == "system":
        p.drawRoundedRect(R(3, 4, 18, 12), 2, 2)
        p.drawLine(P(12, 16), P(12, 20)); p.drawLine(P(8, 20), P(16, 20))
    elif name == "credentials":
        p.drawEllipse(P(7.5, 12), 4.5, 4.5)
        p.drawLine(P(12, 12), P(21, 12)); p.drawLine(P(18, 12), P(18, 15.5)); p.drawLine(P(21, 12), P(21, 15.5))
    elif name == "auth":
        p.drawEllipse(P(12, 8), 3.6, 3.6)
        p.drawArc(R(5, 14, 14, 14), 0, 180 * 16)
    elif name == "password":
        p.drawRoundedRect(R(5.5, 11, 13, 9.5), 2, 2)
        p.drawArc(R(8, 3, 8, 16), 0, 180 * 16)
        p.drawPoint(P(12, 15.5))
    elif name == "exposure":
        p.drawPolygon(QPolygonF([P(12, 3.5), P(21.5, 20), P(2.5, 20)]))
        p.drawLine(P(12, 9.5), P(12, 14.5)); p.drawPoint(P(12, 17.3))
    elif name in ("shield", "security"):
        path = QPainterPath(P(12, 2.8))
        path.lineTo(20, 6); path.lineTo(20, 12); path.cubicTo(20, 17, 16, 20, 12, 21.5)
        path.cubicTo(8, 20, 4, 17, 4, 12); path.lineTo(4, 6); path.closeSubpath()
        p.drawPath(path)
        if name == "security":
            p.drawPolyline(QPolygonF([P(8.3, 12), P(11, 14.7), P(15.8, 9.3)]))
    elif name == "reports":
        p.drawRoundedRect(R(5, 3, 14, 18), 2, 2)
        for y in (8, 12, 16):
            p.drawLine(P(8.5, y), P(15.5, y))
    elif name == "settings":
        p.drawEllipse(P(12, 12), 3, 3); p.drawEllipse(P(12, 12), 6.2, 6.2)
        for k in range(8):
            a = k * math.pi / 4
            p.drawLine(P(12 + 6.2 * math.cos(a), 12 + 6.2 * math.sin(a)), P(12 + 9 * math.cos(a), 12 + 9 * math.sin(a)))
    elif name == "ad":
        for c in (P(12, 5), P(5.5, 18.5), P(18.5, 18.5)):
            p.drawEllipse(c, 2.6, 2.6)
        p.drawLine(P(12, 7.6), P(6.6, 16.2)); p.drawLine(P(12, 7.6), P(17.4, 16.2)); p.drawLine(P(8.1, 18.5), P(15.9, 18.5))
    elif name == "play":
        p.drawPolygon(QPolygonF([P(7, 4.5), P(19, 12), P(7, 19.5)]))
    elif name == "stop":
        p.drawRoundedRect(R(6, 6, 12, 12), 2, 2)
    elif name == "refresh":
        p.drawArc(R(4.5, 4.5, 15, 15), 40 * 16, 270 * 16)
        p.drawPolyline(QPolygonF([P(15.5, 3.5), P(19.2, 7.2), P(14.5, 8.6)]))
    elif name == "folder":
        p.drawPolyline(QPolygonF([P(3, 7), P(3, 19), P(21, 19), P(21, 8.5), P(11, 8.5), P(9, 5.5), P(3, 5.5), P(3, 7)]))
    elif name == "download":
        p.drawLine(P(12, 4), P(12, 15)); p.drawPolyline(QPolygonF([P(7.5, 11), P(12, 15.5), P(16.5, 11)]))
        p.drawLine(P(5, 20), P(19, 20))
    elif name == "trash":
        p.drawLine(P(4, 7), P(20, 7)); p.drawRoundedRect(R(6, 7, 12, 13), 1.5, 1.5); p.drawLine(P(9.5, 4), P(14.5, 4))
        p.drawLine(P(10, 11), P(10, 17)); p.drawLine(P(14, 11), P(14, 17))


def icon(name: str, color: str = "#8d929b", size: int = 22) -> QIcon:
    scale = 2
    pm = QPixmap(size * scale, size * scale)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHints(QPainter.Antialiasing | QPainter.SmoothPixmapTransform)
    p.scale(size * scale / 24, size * scale / 24)
    pen = QPen(QColor(color), 1.8, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    _draw(name, p)
    p.end()
    pm.setDevicePixelRatio(scale)
    return QIcon(pm)


def nav_icon(name: str, size: int = 20) -> QIcon:
    """Icon with distinct normal / checked colors for sidebar buttons."""
    ic = QIcon()
    ic.addPixmap(icon(name, "#8d929b", size).pixmap(size, size), QIcon.Normal, QIcon.Off)
    ic.addPixmap(icon(name, "#ff7a1a", size).pixmap(size, size), QIcon.Normal, QIcon.On)
    return ic
