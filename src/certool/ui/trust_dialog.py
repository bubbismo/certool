"""Finestra delle ancore di fiducia importate dall'utente."""

from pathlib import Path

from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from certool.services.errors import CerToolError
from certool.services.pathvalidation import AnchorInfo, import_anchors, list_anchors, remove_anchor

_HEADERS = ["Soggetto", "Valido fino al", "Autofirmato", "CA", "SHA-256"]
_FILTER = "Certificati (*.cer *.crt *.pem *.der);;Tutti i file (*.*)"


class TrustDialog(QDialog):
    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setWindowTitle("Ancore di fiducia")
        self.resize(820, 380)
        self._anchors: tuple[AnchorInfo, ...] = ()
        layout = QVBoxLayout(self)
        intro = QLabel(
            "Le ancore sono i certificati di CA di cui <b>ti fidi tu</b>. L'app non usa "
            "l'archivio di Windows: un percorso è valido solo se arriva a una di queste ancore "
            "(o a un file di CA che scegli per una singola verifica). Si salva solo la parte "
            "pubblica dei certificati."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)
        self.table = QTableWidget(0, len(_HEADERS))
        self.table.setHorizontalHeaderLabels(_HEADERS)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column, width in ((1, 140), (2, 90), (3, 50)):
            self.table.setColumnWidth(column, width)
        layout.addWidget(self.table)
        row = QHBoxLayout()
        add = QPushButton("Importa da file...")
        add.clicked.connect(self._import)
        self.remove_button = QPushButton("Rimuovi la selezionata")
        self.remove_button.clicked.connect(self._remove)
        row.addWidget(add)
        row.addWidget(self.remove_button)
        row.addStretch()
        layout.addLayout(row)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.refresh()

    def refresh(self) -> None:
        self._anchors = list_anchors()
        self.table.setRowCount(len(self._anchors))
        for row, anchor in enumerate(self._anchors):
            values = [
                anchor.subject or "(soggetto vuoto)",
                f"{anchor.not_after:%d/%m/%Y}",
                "sì" if anchor.self_signed else "no",
                "sì" if anchor.is_ca else "no",
                anchor.sha256,
            ]
            for column, text in enumerate(values):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                self.table.setItem(row, column, item)

    def anchor_subjects(self) -> list[str]:
        return [a.subject for a in self._anchors]

    def _import(self) -> None:
        name, _ = QFileDialog.getOpenFileName(
            self, "Certificato della CA da importare", "", _FILTER
        )
        if not name:
            return
        try:
            added = import_anchors(Path(name))
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile importare", str(exc))
            return
        if not added:
            QMessageBox.information(self, "Ancore di fiducia", "Erano già tutte nell'archivio.")
        elif not all(a.is_ca for a in added):
            QMessageBox.information(
                self,
                "Ancore di fiducia",
                "Importato. Attenzione: almeno un certificato non è una CA (basicConstraints): "
                "come ancora varrà solo per sé stesso.",
            )
        self.refresh()

    def _remove(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        anchor = self._anchors[rows[0].row()]
        answer = QMessageBox.question(
            self,
            "Rimuovere l'ancora",
            f"Togliere «{anchor.subject}» dalle ancore di fiducia?",
        )
        if answer == QMessageBox.StandardButton.Yes:
            remove_anchor(anchor.sha256)
            self.refresh()
