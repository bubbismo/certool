"""Flusso «verifica lo stato di revoca»: piano, conferma dell'utente, richiesta, esito.

La rete parte solo dopo che l'utente ha letto e confermato l'elenco degli URL che verranno
contattati. Nessuna richiesta parte in altro modo.
"""

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QEventLoop, Qt, QThread
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QLabel,
    QMessageBox,
    QProgressDialog,
    QVBoxLayout,
    QWidget,
)

from certool.services.errors import CerToolError
from certool.services.models import Freshness, RevocationStatus
from certool.services.revocation import (
    CrlOutcome,
    RevocationPlan,
    check_crl,
    plan_revocation_check,
)

_STATUS_TEXT = {
    RevocationStatus.GOOD: ("Non risulta revocato ✔", "#1e8e3e"),
    RevocationStatus.REVOKED: ("REVOCATO ✘", "#d93025"),
    RevocationStatus.ON_HOLD: ("SOSPESO (certificateHold) ⏸", "#e37400"),
    RevocationStatus.UNKNOWN: ("NON DETERMINABILE ⚠", "#e37400"),
}


def _date(value: datetime | None) -> str:
    return value.strftime("%d/%m/%Y %H:%M:%S UTC") if value else "non indicato"


def status_text(status: RevocationStatus) -> tuple[str, str]:
    """(testo, colore) per lo stato di revoca."""
    return _STATUS_TEXT[status]


def crl_rows(outcome: CrlOutcome) -> list[tuple[str, str]]:
    """Le righe «campo, valore» da mostrare per l'esito di una verifica CRL."""
    check = outcome.check
    rows: list[tuple[str, str]] = []
    if check.entry is not None:
        rows.append(("Data di revoca", _date(check.entry.date)))
        rows.append(("Motivo", check.entry.reason or "non indicato"))
        if check.entry.invalidity_date is not None:
            rows.append(("Data di invalidità", _date(check.entry.invalidity_date)))
    rows += [
        ("CRL emessa da", check.crl_issuer),
        ("Emessa il", _date(check.this_update)),
        ("Prossimo aggiornamento", _date(check.next_update)),
        (
            "Numero della CRL",
            str(check.crl_number) if check.crl_number is not None else "non indicato",
        ),
        ("Tipo", "differenziale (delta)" if check.is_delta else "completa"),
        ("Firma della CRL", "valida ✔" if check.signature_valid else "NON valida ✘"),
        ("Scaricata da", outcome.url),
    ]
    return rows


def freshness_is_problem(freshness: Freshness) -> bool:
    return freshness in (Freshness.EXPIRED, Freshness.EXPIRING)


class _Worker(QThread):
    """Esegue la richiesta di rete fuori dal thread dell'interfaccia."""

    def __init__(
        self,
        plan: RevocationPlan,
        source: Path,
        password: str | None,
        index: int,
        issuer_files: tuple[Path, ...],
    ) -> None:
        super().__init__()
        self._args = (plan, source, password, index)
        self._issuer_files = issuer_files
        self.outcome: CrlOutcome | None = None
        self.error: Exception | None = None

    def run(self) -> None:
        try:
            self.outcome = check_crl(*self._args, extra_issuer_files=self._issuer_files)
        except Exception as exc:  # noqa: BLE001 - riportata al thread principale
            self.error = exc


def _confirm(parent: QWidget, plan: RevocationPlan) -> bool:
    """Mostra cosa verrà contattato e chiede il consenso. Senza «sì» non parte nulla."""
    urls = "\n".join(f"• {u}" for u in plan.crl_urls)
    text = (
        f"Verifica dello stato di revoca di «{plan.subject}».\n\n"
        "Verranno contattati questi indirizzi, scritti nel certificato "
        "(si ferma al primo che risponde):\n"
        f"{urls}\n\n"
        "Viene scaricata la CRL con una normale richiesta web. Non viene inviato nessun "
        "dato del certificato, né chiavi o password. Il server vedrà il tuo indirizzo IP "
        "e l'indirizzo richiesto."
    )
    if plan.unsupported_urls:
        skipped = ", ".join(plan.unsupported_urls)
        text += f"\n\nNon contattati (protocollo non supportato): {skipped}"
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Question)
    box.setWindowTitle("Contattare la rete?")
    box.setText(text)
    contact = box.addButton("Contatta il server", QMessageBox.ButtonRole.AcceptRole)
    cancel = box.addButton("Annulla", QMessageBox.ButtonRole.RejectRole)
    # predefinito «Annulla»: un Invio distratto non contatta nulla
    box.setDefaultButton(cancel)
    box.exec()
    return box.clickedButton() is contact


def _run_request(
    parent: QWidget,
    plan: RevocationPlan,
    source: Path,
    password: str | None,
    index: int,
    issuer_files: tuple[Path, ...],
) -> CrlOutcome | None:
    """Esegue la richiesta in un thread, mostrando un'attesa. Mostra gli errori all'utente."""
    worker = _Worker(plan, source, password, index, issuer_files)
    progress = QProgressDialog("Contatto il server della CA...", "", 0, 0, parent)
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
    return worker.outcome


class _ResultDialog(QDialog):
    def __init__(self, parent: QWidget, subject: str, outcome: CrlOutcome) -> None:
        super().__init__(parent)
        self.setWindowTitle("Stato di revoca (CRL)")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        text, color = status_text(outcome.check.status)
        layout.addWidget(QLabel(f"<b>{subject}</b>"))
        headline = QLabel(text)
        headline.setStyleSheet(f"color: {color}; font-size: 16pt; font-weight: bold;")
        layout.addWidget(headline)
        form = QFormLayout()
        for label, value in crl_rows(outcome):
            field = QLabel(value)
            field.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            field.setWordWrap(True)
            form.addRow(f"<b>{label}</b>", field)
        layout.addLayout(form)
        if outcome.check.warnings:
            warnings = QLabel("\n".join(f"⚠ {w}" for w in outcome.check.warnings))
            warnings.setWordWrap(True)
            warnings.setStyleSheet("color: #d93025; font-weight: bold;")
            layout.addWidget(warnings)
        if outcome.failed_attempts:
            skipped = "\n".join(f"• {a.url}: {a.error}" for a in outcome.failed_attempts)
            note = QLabel(f"Altri indirizzi provati senza successo:\n{skipped}")
            note.setWordWrap(True)
            layout.addWidget(note)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


def _show_outcome(parent: QWidget, subject: str, outcome: CrlOutcome) -> None:
    _ResultDialog(parent, subject, outcome).exec()


_CA_FILE_FILTER = "Certificati (*.cer *.crt *.pem *.der);;Tutti i file (*.*)"


def _ask_issuer_file(
    parent: QWidget, plan: RevocationPlan, retry_reason: str | None
) -> Path | None:
    """Chiede all'utente il file con il certificato della CA. None se rinuncia.

    Il file viene solo letto dal disco: serve a verificare la firma della CRL e non viene
    inviato da nessuna parte.
    """
    intro = (
        "Il certificato dell'emittente non è nel file aperto.\n\n"
        if retry_reason is None
        else f"{retry_reason}\n\n"
    )
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Question)
    box.setWindowTitle("Serve il certificato della CA")
    box.setText(
        f"{intro}Per verificare la CRL serve il certificato dell'emittente:\n"
        f"{plan.issuer_name}\n\n"
        "Vuoi scegliere il file della CA (.cer, .crt, .pem, .der) sul tuo computer? "
        "Il file viene solo letto, non viene inviato a nessuno."
    )
    choose = box.addButton("Scegli il file...", QMessageBox.ButtonRole.AcceptRole)
    box.addButton("Annulla", QMessageBox.ButtonRole.RejectRole)
    box.exec()
    if box.clickedButton() is not choose:
        return None
    name, _ = QFileDialog.getOpenFileName(
        parent, f"Certificato della CA: {plan.issuer_name}", "", _CA_FILE_FILTER
    )
    return Path(name) if name else None


def run_revocation_check(
    parent: QWidget, source: Path, password: str | None, cert_index: int
) -> None:
    issuer_files: list[Path] = []
    retry_reason: str | None = None
    while True:
        try:
            plan = plan_revocation_check(source, password, cert_index, issuer_files)
        except CerToolError as exc:
            if not issuer_files:
                QMessageBox.warning(parent, "Verifica non possibile", str(exc))
                return
            # l'ultimo file scelto non si può usare (illeggibile o non è un certificato)
            issuer_files.pop()
            retry_reason = f"Il file scelto non si può usare: {exc}"
            plan = plan_revocation_check(source, password, cert_index, issuer_files)
        if not plan.issuer_missing:
            break
        # manca l'emittente: invece di rinunciare, si chiede il file della CA
        if issuer_files:
            retry_reason = retry_reason or plan.problem
        chosen = _ask_issuer_file(parent, plan, retry_reason)
        if chosen is None:
            return
        issuer_files.append(chosen)
        retry_reason = None
    if not plan.can_check_crl:
        QMessageBox.information(
            parent, "Verifica non possibile", plan.problem or "Nessun URL da contattare."
        )
        return
    if not _confirm(parent, plan):
        return
    outcome = _run_request(parent, plan, source, password, cert_index, tuple(issuer_files))
    if outcome is not None:
        _show_outcome(parent, plan.subject, outcome)
