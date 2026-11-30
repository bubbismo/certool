"""Icona dell'applicazione, disegnata nel codice (nessun file immagine da distribuire)."""

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QBrush,
    QColor,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QPolygonF,
)

ICON_SIZES = (16, 24, 32, 48, 64, 128, 256)


def draw_icon(size: int) -> QPixmap:
    """Un certificato (foglio con sigillo) su fondo blu, a `size` x `size` pixel."""
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    p = QPainter(pixmap)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    u = size / 100.0  # unità di disegno: il disegno è pensato su una griglia 100 x 100

    # sfondo: quadrato arrotondato con sfumatura blu
    background = QLinearGradient(0, 0, 0, size)
    background.setColorAt(0.0, QColor("#4285f4"))
    background.setColorAt(1.0, QColor("#174ea6"))
    p.setBrush(QBrush(background))
    p.setPen(Qt.PenStyle.NoPen)
    p.drawRoundedRect(QRectF(4 * u, 4 * u, 92 * u, 92 * u), 20 * u, 20 * u)

    # foglio bianco con angolo piegato
    sheet = QPainterPath()
    sheet.moveTo(26 * u, 18 * u)
    sheet.lineTo(60 * u, 18 * u)
    sheet.lineTo(76 * u, 34 * u)
    sheet.lineTo(76 * u, 82 * u)
    sheet.lineTo(26 * u, 82 * u)
    sheet.closeSubpath()
    p.setBrush(QColor("#ffffff"))
    p.drawPath(sheet)
    p.setBrush(QColor("#c6dafc"))
    p.drawPolygon(
        QPolygonF([QPointF(60 * u, 18 * u), QPointF(60 * u, 34 * u), QPointF(76 * u, 34 * u)])
    )

    # righe di testo
    pen = QPen(QColor("#9bb8ee"))
    pen.setWidthF(max(1.0, 4 * u))
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(pen)
    for y, end in ((46, 66), (56, 66), (66, 52)):
        p.drawLine(QPointF(34 * u, y * u), QPointF(end * u, y * u))

    # sigillo dorato con nastri, in basso a destra
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#d93025"))
    p.drawPolygon(
        QPolygonF(
            [
                QPointF(58 * u, 70 * u),
                QPointF(52 * u, 92 * u),
                QPointF(62 * u, 87 * u),
                QPointF(66 * u, 92 * u),
                QPointF(68 * u, 72 * u),
            ]
        )
    )
    seal = QLinearGradient(0, 56 * u, 0, 80 * u)
    seal.setColorAt(0.0, QColor("#fbbc04"))
    seal.setColorAt(1.0, QColor("#e37400"))
    p.setBrush(QBrush(seal))
    p.drawEllipse(QPointF(64 * u, 66 * u), 13 * u, 13 * u)
    check = QPen(QColor("#ffffff"))
    check.setWidthF(max(1.0, 4 * u))
    check.setCapStyle(Qt.PenCapStyle.RoundCap)
    check.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(check)
    p.drawPolyline(
        QPolygonF([QPointF(58 * u, 66 * u), QPointF(62.5 * u, 71 * u), QPointF(70 * u, 61 * u)])
    )
    p.end()
    return pixmap


def app_icon() -> QIcon:
    icon = QIcon()
    for size in ICON_SIZES:
        icon.addPixmap(draw_icon(size))
    return icon
