"""Flusso «verifica la revoca di tutto il percorso»: un solo consenso, un esito per anello.

La rete parte solo dopo che l'utente ha letto l'elenco completo degli indirizzi (con il
metodo scelto) e ha confermato: il pulsante predefinito è «Annulla».
"""

from pathlib import Path

from PySide6.QtCore import QEventLoop, Qt, QThread
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QProgressDialog,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from certool.services.errors import CerToolError
from certool.services.models import RevocationStatus
from certool.services.path_revocation import (
    PathRevocationMode,
    PathRevocationPlan,
    PathRevocationResult,
    check_path_revocation,
    plan_path_revocation,
    save_revocation_text,
)
from certool.services.pathvalidation import PathReport
from certool.ui.revocation_flow import status_text

_HEADERS = ["Anello", "Stato", "Metodo", "Dettaglio"]
_TINTS = {
    RevocationStatus.REVOKED: QColor(217, 48, 37, 70),
    RevocationStatus.ON_HOLD: QColor(227, 148, 0, 70),
    RevocationStatus.UNKNOWN: QColor(227, 148, 0, 45),
    RevocationStatus.GOOD: QColor(30, 142, 62, 45),
}


def consent_text(plan: PathRevocationPlan) -> str:
    """L'elenco completo di ciò che verrebbe contattato, anello per anello."""
    lines: list[str] = []
    for link in plan.links:
        lines.append(f"Anello {link.position + 1}: {link.subject}")
        targets = link.targets(plan.mode)
        if link.skip_reason is not None:
            lines.append(f"   non controllato: {link.skip_reason}")
        for method, url in targets:
            lines.append(f"   • {method.value}: {url}")
        if link.unsupported_urls:
            lines.append(
                f"   non contattati (protocollo non supportato): {', '.join(link.unsupported_urls)}"
            )
        lines.append("")
    return "\n".join(lines)


class ConsentDialog(QDialog):
    """Mostra cosa verrà contattato e chiede il consenso. Senza «sì» non parte nulla."""

    def __init__(self, parent: QWidget, report: PathReport) -> None:
        super().__init__(parent)
        self._report = report
        self.setWindowTitle("Contattare la rete?")
        self.resize(700, 520)
        layout = QVBoxLayout(self)
        layout.addWidget(
            QLabel(
                "Verifica della revoca di tutti i certificati del percorso. Si contattano "
                "solo gli indirizzi scritti in ciascun certificato; l'ancora di fiducia non "
                "si controlla."
            )
        )
        self.mode = QComboBox()
        for mode in PathRevocationMode:
            self.mode.addItem(mode.value, mode)
        self.mode.currentIndexChanged.connect(self._refresh)
        layout.addWidget(self.mode)
        self.listing = QPlainTextEdit()
        self.listing.setReadOnly(True)
        layout.addWidget(self.listing)
        note = QLabel(
            "<b>Cosa viaggia.</b> Con la CRL si scarica un file con una normale richiesta web. "
            "Con l'OCSP la richiesta contiene l'identificativo del certificato (numero di "
            "serie e impronte del nome e della chiave dell'emittente): ogni server saprà "
            "QUALE certificato stai controllando. In nessun caso si inviano chiavi, password "
            "o altri dati. I server vedono il tuo indirizzo IP."
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        buttons = QDialogButtonBox()
        self.contact = buttons.addButton(
            "Contatta i server", QDialogButtonBox.ButtonRole.AcceptRole
        )
        self.cancel = buttons.addButton("Annulla", QDialogButtonBox.ButtonRole.RejectRole)
        self.cancel.setDefault(True)  # predefinito «Annulla»: un Invio distratto non contatta nulla
        self.cancel.setAutoDefault(True)
        self.contact.setAutoDefault(False)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._refresh()

    def plan(self) -> PathRevocationPlan:
        mode = self.mode.currentData()
        assert isinstance(mode, PathRevocationMode)
        return plan_path_revocation(self._report, mode)

    def _refresh(self) -> None:
        plan = self.plan()
        self.listing.setPlainText(consent_text(plan))
        self.contact.setEnabled(plan.can_check)


class _Worker(QThread):
    def __init__(self, report: PathReport, plan: PathRevocationPlan) -> None:
        super().__init__()
        self._report, self._plan = report, plan
        self.result: PathRevocationResult | None = None
        self.error: Exception | None = None

    def run(self) -> None:
        try:
            self.result = check_path_revocation(self._report, self._plan)
        except Exception as exc:  # noqa: BLE001 - riportata al thread principale
            self.error = exc


class ResultDialog(QDialog):
    def __init__(
        self, parent: QWidget, result: PathRevocationResult, mode: PathRevocationMode
    ) -> None:
        super().__init__(parent)
        self._result, self._mode = result, mode
        self.setWindowTitle("Revoca lungo il percorso")
        self.resize(900, 420)
        layout = QVBoxLayout(self)
        overall = result.overall
        color = status_text(overall)[1] if overall is not None else "#e37400"
        self.summary = QLabel(result.summary)
        self.summary.setWordWrap(True)
        self.summary.setStyleSheet(f"color: {color}; font-size: 13pt; font-weight: bold;")
        layout.addWidget(self.summary)
        self.table = QTableWidget(len(result.links), len(_HEADERS))
        self.table.setHorizontalHeaderLabels(_HEADERS)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 250)
        self.table.setColumnWidth(1, 160)
        self.table.setColumnWidth(2, 70)
        for row, link in enumerate(result.links):
            if link.skipped is not None:
                values = [
                    f"{link.position + 1}. {link.subject}",
                    "non controllato",
                    "",
                    link.skipped,
                ]
                tint = None
            else:
                state = (
                    status_text(link.status)[0] if link.status is not None else "nessuna risposta"
                )
                method = link.method.value if link.method is not None else ""
                values = [f"{link.position + 1}. {link.subject}", state, method, link.detail]
                tint = (
                    _TINTS.get(link.status)
                    if link.status is not None
                    else _TINTS[RevocationStatus.UNKNOWN]
                )
            for column, text in enumerate(values):
                item = QTableWidgetItem(text)
                tip = text + ("\n\n" + "\n".join(link.notes) if link.notes and column == 3 else "")
                item.setToolTip(tip)
                if tint is not None:
                    item.setBackground(QBrush(tint))
                self.table.setItem(row, column, item)
        layout.addWidget(self.table)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        save = buttons.addButton("Salva come testo...", QDialogButtonBox.ButtonRole.ActionRole)
        save.clicked.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _save(self) -> None:
        name, _ = QFileDialog.getSaveFileName(
            self, "Salva l'esito", "revoca-percorso.txt", "Testo (*.txt)"
        )
        if not name:
            return
        try:
            save_revocation_text(self._result, self._mode, Path(name))
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile salvare", str(exc))


def _run(
    parent: QWidget, report: PathReport, plan: PathRevocationPlan
) -> PathRevocationResult | None:
    worker = _Worker(report, plan)
    progress = QProgressDialog("Contatto i server delle CA...", "", 0, 0, parent)
    progress.setCancelButton(None)
    progress.setWindowTitle("Verifica di revoca")
    progress.setWindowModality(Qt.WindowModality.WindowModal)
    progress.setMinimumDuration(0)
    loop = QEventLoop()
    worker.finished.connect(loop.quit)
    worker.start()
    progress.show()
    loop.exec()
    worker.wait()
    progress.close()
    if worker.error is not None:
        if not isinstance(worker.error, CerToolError):
            raise worker.error  # errore imprevisto: lo gestisce il gestore globale
        QMessageBox.warning(parent, "Verifica non riuscita", str(worker.error))
        return None
    return worker.result


def ask_path_revocation(
    parent: QWidget, report: PathReport
) -> tuple[PathRevocationResult, PathRevocationMode] | None:
    """Chiede il consenso, poi controlla la revoca. None se l'utente annulla o c'è un errore."""
    consent = ConsentDialog(parent, report)
    if consent.exec() != QDialog.DialogCode.Accepted:
        return None
    plan = consent.plan()
    result = _run(parent, report, plan)
    if result is None:
        return None
    return result, plan.mode


def run_path_revocation(parent: QWidget, report: PathReport) -> None:
    answer = ask_path_revocation(parent, report)
    if answer is not None:
        ResultDialog(parent, answer[0], answer[1]).exec()
