"""Tema chiaro/scuro: palette Qt più un foglio di stile condiviso (colori in un solo posto)."""

from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class Colors:
    window: str
    card: str
    border: str
    text: str
    muted: str
    accent: str
    accent_text: str  # testo sopra il colore d'accento
    hover: str
    selection: str


LIGHT = Colors(
    window="#f3f4f6",
    card="#ffffff",
    border="#d9dce1",
    text="#202124",
    muted="#5f6368",
    accent="#1a73e8",
    accent_text="#ffffff",
    hover="#e8eefb",
    selection="#d2e3fc",
)
DARK = Colors(
    window="#202124",
    card="#292a2d",
    border="#44474c",
    text="#e8eaed",
    muted="#9aa0a6",
    accent="#8ab4f8",
    accent_text="#10223d",
    hover="#33363b",
    selection="#394a66",
)


def colors_for(dark: bool) -> Colors:
    return DARK if dark else LIGHT


def _palette(c: Colors) -> QPalette:
    p = QPalette()
    p.setColor(QPalette.ColorRole.Window, QColor(c.window))
    p.setColor(QPalette.ColorRole.WindowText, QColor(c.text))
    p.setColor(QPalette.ColorRole.Base, QColor(c.card))
    p.setColor(QPalette.ColorRole.AlternateBase, QColor(c.hover))
    p.setColor(QPalette.ColorRole.Text, QColor(c.text))
    p.setColor(QPalette.ColorRole.Button, QColor(c.card))
    p.setColor(QPalette.ColorRole.ButtonText, QColor(c.text))
    p.setColor(QPalette.ColorRole.ToolTipBase, QColor(c.card))
    p.setColor(QPalette.ColorRole.ToolTipText, QColor(c.text))
    p.setColor(QPalette.ColorRole.PlaceholderText, QColor(c.muted))
    p.setColor(QPalette.ColorRole.Highlight, QColor(c.accent))
    p.setColor(QPalette.ColorRole.HighlightedText, QColor(c.accent_text))
    p.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor(c.muted))
    p.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.WindowText, QColor(c.muted))
    p.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor(c.muted))
    return p


def stylesheet(c: Colors) -> str:
    return f"""
QMenuBar {{ background: {c.window}; padding: 2px 6px; }}
QMenuBar::item {{ padding: 5px 11px; border-radius: 5px; background: transparent; }}
QMenuBar::item:selected {{ background: {c.hover}; }}
QMenu {{ background: {c.card}; border: 1px solid {c.border}; padding: 5px; }}
QMenu::item {{ padding: 6px 30px 6px 14px; border-radius: 5px; }}
QMenu::item:selected {{ background: {c.selection}; color: {c.text}; }}
QMenu::item:disabled {{ color: {c.muted}; }}
QMenu::separator {{ height: 1px; background: {c.border}; margin: 5px 8px; }}

QTabWidget::pane {{ border: 1px solid {c.border}; border-radius: 8px; background: {c.card}; top: -1px; }}
QTabBar::tab {{ padding: 8px 16px; margin-right: 2px; color: {c.muted}; background: transparent;
    border: none; border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ color: {c.accent}; border-bottom: 2px solid {c.accent}; font-weight: 600; }}
QTabBar::tab:hover:!selected {{ color: {c.text}; background: {c.hover};
    border-top-left-radius: 5px; border-top-right-radius: 5px; }}

QListWidget, QTableWidget, QTreeWidget, QPlainTextEdit, QTextEdit {{
    background: {c.card}; border: 1px solid {c.border}; border-radius: 8px;
    selection-background-color: {c.selection}; selection-color: {c.text}; }}
QTabWidget QScrollArea, QTabWidget QPlainTextEdit, QTabWidget QTreeWidget, QTabWidget QTableWidget,
QTabWidget QTextEdit {{ border: none; border-radius: 0; background: {c.card}; }}
QScrollArea {{ border: none; background: transparent; }}
QScrollArea > QWidget > QWidget {{ background: {c.card}; }}
QListWidget {{ outline: 0; }}
QListWidget::item {{ padding: 8px 10px; margin: 1px 5px; border-radius: 6px; }}
QListWidget::item:selected {{ background: {c.selection}; color: {c.text}; }}
QListWidget::item:hover:!selected {{ background: {c.hover}; }}
QTreeWidget::item, QTableWidget::item {{ padding: 3px 4px; }}
QTreeWidget::item:selected, QTableWidget::item:selected {{ background: {c.selection};
    color: {c.text}; }}
QTableWidget {{ gridline-color: {c.border}; alternate-background-color: {c.hover}; }}
QHeaderView::section {{ background: {c.window}; color: {c.muted}; border: none;
    border-bottom: 1px solid {c.border}; padding: 7px 8px; font-weight: 600; }}

QPushButton {{ padding: 6px 16px; border: 1px solid {c.border}; border-radius: 7px;
    background: {c.card}; }}
QPushButton:hover {{ background: {c.hover}; border-color: {c.accent}; }}
QPushButton:pressed {{ background: {c.selection}; }}
QPushButton:default {{ background: {c.accent}; color: {c.accent_text}; border-color: {c.accent};
    font-weight: 600; }}
QPushButton:default:hover {{ background: {c.accent}; }}
QPushButton:disabled {{ color: {c.muted}; background: {c.window}; }}
QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox, QDateTimeEdit {{ border: 1px solid {c.border};
    border-radius: 6px; padding: 5px 8px; background: {c.card}; }}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus, QDateTimeEdit:focus {{
    border: 1px solid {c.accent}; }}
QCheckBox {{ spacing: 8px; }}
QGroupBox {{ border: 1px solid {c.border}; border-radius: 8px; margin-top: 10px;
    padding-top: 8px; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 4px; color: {c.muted}; }}

QScrollBar:vertical {{ width: 12px; background: transparent; margin: 2px; }}
QScrollBar:horizontal {{ height: 12px; background: transparent; margin: 2px; }}
QScrollBar::handle {{ background: {c.border}; border-radius: 4px; min-height: 30px;
    min-width: 30px; }}
QScrollBar::handle:hover {{ background: {c.muted}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

QToolTip {{ background: {c.card}; color: {c.text}; border: 1px solid {c.border}; padding: 5px; }}
QSplitter::handle {{ background: transparent; }}
QStatusBar {{ color: {c.muted}; border-top: 1px solid {c.border}; }}
QStatusBar::item {{ border: none; }}

#CertHeader {{ background: {c.card}; border-bottom: 1px solid {c.border}; }}
#headerTitle {{ font-size: 17pt; font-weight: 600; }}
#headerSubtitle {{ color: {c.muted}; font-size: 10.5pt; }}
#WelcomeTitle {{ font-size: 22pt; font-weight: 600; }}
#WelcomeSubtitle {{ color: {c.muted}; font-size: 11pt; }}
#DropZone {{ border: 2px dashed {c.border}; border-radius: 14px; background: {c.card}; }}
#DropZone QLabel {{ color: {c.muted}; }}
#PanelTitle {{ font-weight: 600; color: {c.muted}; padding: 2px 4px; }}
"""


def apply_theme(app: QApplication, dark: bool) -> None:
    colors = colors_for(dark)
    app.setStyle("Fusion")
    app.setPalette(_palette(colors))
    app.setFont(QFont("Segoe UI", 10))
    app.setStyleSheet(stylesheet(colors))


def status_icon(color: str, size: int = 14) -> QIcon:
    """Un pallino colorato (stato di un certificato nell'elenco), disegnato nel codice."""
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QColor(color))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawEllipse(2, 2, size - 4, size - 4)
    painter.end()
    icon = QIcon(pixmap)
    icon.addPixmap(pixmap, QIcon.Mode.Selected)  # il colore non cambia sulla riga selezionata
    return icon
