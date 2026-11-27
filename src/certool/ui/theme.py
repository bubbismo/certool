"""Tema chiaro/scuro basato su palette Qt."""

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication


def _dark_palette() -> QPalette:
    p = QPalette()
    p.setColor(QPalette.ColorRole.Window, QColor(32, 33, 36))
    p.setColor(QPalette.ColorRole.WindowText, QColor(232, 234, 237))
    p.setColor(QPalette.ColorRole.Base, QColor(41, 42, 45))
    p.setColor(QPalette.ColorRole.AlternateBase, QColor(48, 49, 52))
    p.setColor(QPalette.ColorRole.Text, QColor(232, 234, 237))
    p.setColor(QPalette.ColorRole.Button, QColor(48, 49, 52))
    p.setColor(QPalette.ColorRole.ButtonText, QColor(232, 234, 237))
    p.setColor(QPalette.ColorRole.Highlight, QColor(66, 133, 244))
    p.setColor(QPalette.ColorRole.HighlightedText, QColor(255, 255, 255))
    return p


def apply_theme(app: QApplication, dark: bool) -> None:
    app.setStyle("Fusion")
    app.setPalette(_dark_palette() if dark else app.style().standardPalette())
