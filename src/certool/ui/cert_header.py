"""Intestazione a scheda del riepilogo: nome, emittente e indicatori. Solo presentazione."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget


def chip_style(color: str) -> str:
    """Stile di un indicatore: testo del colore dato su sfondo dello stesso colore, tenue."""
    c = QColor(color)
    return (
        f"color: {color}; background-color: rgba({c.red()}, {c.green()}, {c.blue()}, 38);"
        "border-radius: 9px; padding: 2px 10px; font-weight: 600;"
    )


class CertHeader(QFrame):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("CertHeader")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(4)
        self.title = QLabel()
        self.title.setObjectName("headerTitle")
        self.title.setWordWrap(True)
        self.title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.subtitle = QLabel()
        self.subtitle.setObjectName("headerSubtitle")
        self.subtitle.setWordWrap(True)
        layout.addWidget(self.title)
        layout.addWidget(self.subtitle)
        self._chips = QHBoxLayout()
        self._chips.setSpacing(8)
        self._chips.setContentsMargins(0, 6, 0, 0)
        layout.addLayout(self._chips)
        self.hide()

    def clear(self) -> None:
        while self._chips.count():
            item = self._chips.takeAt(0)
            widget = item.widget() if item is not None else None
            if widget is not None:
                widget.deleteLater()
        self.title.clear()
        self.subtitle.clear()
        self.hide()

    def show_card(self, title: str, subtitle: str, chips: list[tuple[str, str | None]]) -> None:
        """Mostra la scheda: `chips` sono (testo, colore); senza colore l'indicatore è neutro."""
        self.clear()
        self.title.setText(title)
        self.subtitle.setText(subtitle)
        self.subtitle.setVisible(bool(subtitle))
        for text, color in chips:
            chip = QLabel(text)
            chip.setStyleSheet(chip_style(color or self._neutral()))
            self._chips.addWidget(chip)
        self._chips.addStretch()
        self.show()

    def _neutral(self) -> str:
        """Il grigio del tema in uso (leggibile sia nel chiaro sia nello scuro)."""
        return str(self.palette().color(QPalette.ColorRole.PlaceholderText).name())

    def chip_texts(self) -> list[str]:
        texts = []
        for i in range(self._chips.count()):
            item = self._chips.itemAt(i)
            widget: QWidget | None = item.widget() if item is not None else None
            if isinstance(widget, QLabel):
                texts.append(widget.text())
        return texts
