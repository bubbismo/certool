"""Vista testuale dei campi di un certificato, con copia e salvataggio."""

from pathlib import Path

from PySide6.QtGui import QFontDatabase, QGuiApplication
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from certool.services.errors import CerToolError
from certool.services.models import DetailNode
from certool.services.textexport import render_text, save_text


class DetailTextView(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self._name = "certificato"
        layout = QVBoxLayout(self)
        bar = QHBoxLayout()
        copy_all = QPushButton("Copia tutto")
        copy_all.clicked.connect(self.copy_all)
        save = QPushButton("Salva come testo...")
        save.clicked.connect(self._save)
        bar.addWidget(copy_all)
        bar.addWidget(save)
        bar.addStretch()
        layout.addLayout(bar)

        self._text = QPlainTextEdit()
        self._text.setReadOnly(True)
        self._text.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._text.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        layout.addWidget(self._text)

    def set_nodes(self, nodes: tuple[DetailNode, ...], name: str) -> None:
        self._name = name
        self._text.setPlainText(render_text(nodes))

    def clear(self) -> None:
        self._text.clear()

    def text(self) -> str:
        return self._text.toPlainText()

    def copy_all(self) -> None:
        QGuiApplication.clipboard().setText(self._text.toPlainText())

    def _save(self) -> None:
        name, _ = QFileDialog.getSaveFileName(
            self, "Salva come testo", f"{self._name}.txt", "Testo (*.txt)"
        )
        if not name:
            return
        try:
            save_text(self._text.toPlainText(), Path(name))
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile salvare", str(exc))
