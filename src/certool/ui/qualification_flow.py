"""Rapporto di qualificazione: opzioni, (eventuale) revoca con consenso, risultato e salvataggio."""

from pathlib import Path

from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QVBoxLayout,
    QWidget,
)

from certool.services.errors import CerToolError
from certool.services.inspection import InspectionResult
from certool.services.path_revocation import PathRevocationResult
from certool.services.pathvalidation import validate_certificate
from certool.services.qualification import (
    QualificationReport,
    assemble_qualification,
    render_text,
    save_qualification,
)
from certool.services.settings import load_settings
from certool.ui.path_flow import PathOptionsDialog
from certool.ui.path_revocation_flow import ask_path_revocation

_CONCLUSION_TINT = {
    "esito positivo": QColor(30, 142, 62, 60),
    "esito negativo": QColor(217, 48, 37, 70),
}


class QualificationResultDialog(QDialog):
    def __init__(self, parent: QWidget, report: QualificationReport) -> None:
        super().__init__(parent)
        self.report = report
        self.setWindowTitle("Rapporto di qualificazione")
        self.resize(820, 620)
        layout = QVBoxLayout(self)
        self.conclusion = QLabel(f"<b>Conclusione: {report.conclusion.value}</b>")
        tint = _CONCLUSION_TINT.get(report.conclusion.value, QColor(227, 148, 0, 60))
        self.conclusion.setAutoFillBackground(True)
        palette = self.conclusion.palette()
        palette.setBrush(self.conclusion.backgroundRole(), QBrush(tint))
        self.conclusion.setPalette(palette)
        layout.addWidget(self.conclusion)
        self.text = QPlainTextEdit(render_text(report))
        self.text.setReadOnly(True)
        layout.addWidget(self.text)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        self.save_button = buttons.addButton(
            "Salva (HTML o testo)...", QDialogButtonBox.ButtonRole.ActionRole
        )
        self.save_button.clicked.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _save(self) -> None:
        name, _ = QFileDialog.getSaveFileName(
            self,
            "Salva il rapporto",
            "rapporto-qualificazione.html",
            "HTML (*.html);;Testo (*.txt)",
        )
        if not name:
            return
        try:
            save_qualification(self.report, Path(name))
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile salvare", str(exc))


class QualificationOptionsDialog(PathOptionsDialog):
    """Stesse scelte della validazione del percorso, più la revoca facoltativa."""

    def __init__(self, parent: QWidget, result: InspectionResult, row: int, subject: str) -> None:
        super().__init__(parent, result, row, subject)
        self.setWindowTitle("Rapporto di qualificazione")
        self.run_button.setText("Genera il rapporto")
        self.check_revocation = QCheckBox(
            "Controlla anche la revoca (contatta la rete solo dopo la tua conferma)"
        )
        layout = self.layout()
        assert isinstance(layout, QVBoxLayout)
        layout.insertWidget(layout.count() - 1, self.check_revocation)
        self.last_qualification: QualificationReport | None = None

    def _run(self) -> None:
        result = self._result
        cert = result.cert_der[self._row]
        others = [d for i, d in enumerate(result.cert_der) if i != self._row]
        try:
            path = validate_certificate(
                cert,
                others,
                self.chosen_files(),
                self.validation_time(),
                use_store=self.use_store.isChecked(),
                use_trust_lists=self.use_lists.isChecked(),
                only_verified_lists=self.lists_verified_only.isChecked(),
            )
            revocation: PathRevocationResult | None = None
            if self.check_revocation.isChecked():
                answer = ask_path_revocation(self, path)
                if answer is None:
                    return  # consenso negato o errore: nessun rapporto parziale a sorpresa
                revocation = answer[0]
            report = assemble_qualification(cert, others, path, load_settings(), revocation)
        except (CerToolError, ValueError) as exc:
            QMessageBox.warning(self, "Rapporto non possibile", str(exc))
            return
        self.last_qualification = report
        QualificationResultDialog(self, report).exec()


def run_qualification(parent: QWidget, result: InspectionResult, row: int, subject: str) -> None:
    QualificationOptionsDialog(parent, result, row, subject).exec()
