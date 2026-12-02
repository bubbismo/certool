"""Flusso «verifica lo stato di revoca» (CRL e OCSP): piano, conferma, richiesta, esito.

La rete parte solo dopo che l'utente ha letto e confermato l'elenco degli indirizzi che
verranno contattati. Nessuna richiesta parte in altro modo.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from urllib.parse import urlsplit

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

from certool.services.crl import save_crl_bytes
from certool.services.errors import CerToolError
from certool.services.models import Freshness, ResponderRole, RevocationStatus
from certool.services.revocation import (
    CrlOutcome,
    OcspOutcome,
    RevocationMethod,
    RevocationPlan,
    UrlAttempt,
    check_crl,
    check_ocsp,
    plan_revocation_check,
)

_STATUS_TEXT = {
    RevocationStatus.GOOD: ("Non risulta revocato ✔", "#1e8e3e"),
    RevocationStatus.REVOKED: ("REVOCATO ✘", "#d93025"),
    RevocationStatus.ON_HOLD: ("SOSPESO (certificateHold) ⏸", "#e37400"),
    RevocationStatus.UNKNOWN: ("NON DETERMINABILE ⚠", "#e37400"),
}
_ROLE_TEXT = {
    ResponderRole.ISSUER: "la CA emittente",
    ResponderRole.DELEGATED: "delegato dalla CA (certificato con uso «firma OCSP»)",
    ResponderRole.UNVERIFIED: "non verificato",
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


def ocsp_rows(outcome: OcspOutcome) -> list[tuple[str, str]]:
    """Le righe «campo, valore» da mostrare per l'esito di una verifica OCSP."""
    check = outcome.check
    rows: list[tuple[str, str]] = []
    if check.entry is not None:
        rows.append(("Data di revoca", _date(check.entry.date)))
        rows.append(("Motivo", check.entry.reason or "non indicato"))
    signature = "valida ✔" if check.signature_valid else "NON valida ✘"
    rows += [
        ("Risponditore", check.responder),
        ("Firmata da", _ROLE_TEXT[check.responder_role]),
        ("Risposta prodotta il", _date(check.produced_at)),
        ("Valida dal", _date(check.this_update)),
        ("Valida fino al", _date(check.next_update)),
        ("Firma della risposta", f"{signature} ({check.signature_algorithm})"),
        ("Interrogato", outcome.url),
    ]
    return rows


def freshness_is_problem(freshness: Freshness) -> bool:
    return freshness is Freshness.EXPIRED


@dataclass(frozen=True)
class _View:
    """Tutto ciò che serve per mostrare l'esito, per CRL e OCSP allo stesso modo."""

    title: str
    status: RevocationStatus
    rows: list[tuple[str, str]]
    warnings: tuple[str, ...]
    failed: tuple[UrlAttempt, ...] = field(default_factory=tuple)


def _view_for(outcome: CrlOutcome | OcspOutcome) -> _View:
    if isinstance(outcome, CrlOutcome):
        return _View(
            "Stato di revoca (CRL)",
            outcome.check.status,
            crl_rows(outcome),
            outcome.check.warnings,
            outcome.failed_attempts,
        )
    return _View(
        "Stato di revoca (OCSP)",
        outcome.check.status,
        ocsp_rows(outcome),
        outcome.check.warnings,
        outcome.failed_attempts,
    )


class _Worker(QThread):
    """Esegue la richiesta di rete fuori dal thread dell'interfaccia."""

    def __init__(
        self,
        method: RevocationMethod,
        plan: RevocationPlan,
        source: Path,
        password: str | None,
        index: int,
        issuer_files: tuple[Path, ...],
        use_trust_lists: bool = False,
    ) -> None:
        super().__init__()
        self._method = method
        self._args = (plan, source, password, index)
        self._issuer_files = issuer_files
        self._use_lists = use_trust_lists
        self.outcome: CrlOutcome | OcspOutcome | None = None
        self.error: Exception | None = None

    def run(self) -> None:
        try:
            if self._method is RevocationMethod.OCSP:
                self.outcome = check_ocsp(
                    *self._args,
                    extra_issuer_files=self._issuer_files,
                    use_trust_lists=self._use_lists,
                )
            else:
                self.outcome = check_crl(
                    *self._args,
                    extra_issuer_files=self._issuer_files,
                    use_trust_lists=self._use_lists,
                )
        except Exception as exc:  # noqa: BLE001 - riportata al thread principale
            self.error = exc


def _confirm(
    parent: QWidget, plan: RevocationPlan, method: RevocationMethod = RevocationMethod.CRL
) -> bool:
    """Mostra cosa verrà contattato e chiede il consenso. Senza «sì» non parte nulla."""
    urls = "\n".join(f"• {u}" for u in plan.urls_for(method))
    if method is RevocationMethod.CRL:
        text = (
            f"Verifica dello stato di revoca di «{plan.subject}» tramite CRL.\n\n"
            "Verranno contattati questi indirizzi, scritti nel certificato "
            "(si ferma al primo che risponde):\n"
            f"{urls}\n\n"
            "Viene scaricata la CRL con una normale richiesta web. Non viene inviato nessun "
            "dato del certificato, né chiavi o password. Il server vedrà il tuo indirizzo IP "
            "e l'indirizzo richiesto."
        )
    else:
        text = (
            f"Verifica dello stato di revoca di «{plan.subject}» tramite OCSP.\n\n"
            "Verranno interrogati questi server, indicati nel certificato "
            "(si ferma al primo che risponde):\n"
            f"{urls}\n\n"
            "La richiesta contiene l'identificativo del certificato (numero di serie e "
            "impronte del nome e della chiave dell'emittente): il server saprà QUALE "
            "certificato stai controllando. Non vengono inviati chiavi, password né altri "
            "dati del certificato. Il server vedrà anche il tuo indirizzo IP."
        )
    if plan.unsupported_urls:
        skipped = ", ".join(plan.unsupported_urls)
        text += f"\n\nNon contattati (protocollo non supportato): {skipped}"
    if plan.issuer_origin:
        text += f"\n\nCertificato della CA usato per verificare la firma: {plan.issuer_origin}."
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
    method: RevocationMethod = RevocationMethod.CRL,
    use_trust_lists: bool = False,
) -> CrlOutcome | OcspOutcome | None:
    """Esegue la richiesta in un thread, mostrando un'attesa. Mostra gli errori all'utente."""
    worker = _Worker(method, plan, source, password, index, issuer_files, use_trust_lists)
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
    def __init__(
        self,
        parent: QWidget,
        subject: str,
        outcome: CrlOutcome | OcspOutcome,
        can_analyze: bool = False,
    ) -> None:
        super().__init__(parent)
        self.analyze_requested = False
        view = _view_for(outcome)
        self.setWindowTitle(view.title)
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        text, color = status_text(view.status)
        layout.addWidget(QLabel(f"<b>{subject}</b>"))
        headline = QLabel(text)
        headline.setStyleSheet(f"color: {color}; font-size: 16pt; font-weight: bold;")
        layout.addWidget(headline)
        form = QFormLayout()
        for label, value in view.rows:
            value_label = QLabel(value)
            value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value_label.setWordWrap(True)
            form.addRow(f"<b>{label}</b>", value_label)
        layout.addLayout(form)
        if view.warnings:
            warnings = QLabel("\n".join(f"⚠ {w}" for w in view.warnings))
            warnings.setWordWrap(True)
            warnings.setStyleSheet("color: #d93025; font-weight: bold;")
            layout.addWidget(warnings)
        if view.failed:
            skipped = "\n".join(f"• {a.url}: {a.error}" for a in view.failed)
            note = QLabel(f"Altri indirizzi provati senza successo:\n{skipped}")
            note.setWordWrap(True)
            layout.addWidget(note)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        if outcome.data:
            is_crl = isinstance(outcome, CrlOutcome)
            noun = "la CRL" if is_crl else "la risposta OCSP"
            if can_analyze:
                analyze = buttons.addButton(
                    f"Analizza {noun}", QDialogButtonBox.ButtonRole.ActionRole
                )
                analyze.clicked.connect(self._analyze)
            save = buttons.addButton(f"Salva {noun}...", QDialogButtonBox.ButtonRole.ActionRole)
            save.clicked.connect(lambda: self._save(outcome))
        layout.addWidget(buttons)

    def _analyze(self) -> None:
        self.analyze_requested = True
        self.accept()

    def _save(self, outcome: CrlOutcome | OcspOutcome) -> None:
        if isinstance(outcome, CrlOutcome):
            title, default, kind = "Salva la CRL", "crl.crl", "CRL (*.crl)"
        else:
            title, default, kind = "Salva la risposta OCSP", "risposta.ocsp", "OCSP (*.ocsp *.der)"
        name, _ = QFileDialog.getSaveFileName(self, title, default, kind)
        if not name:
            return
        try:
            # stessi byte ricevuti dal server; la scrittura è identica per CRL e risposte
            save_crl_bytes(outcome.data, Path(name))
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile salvare", str(exc))


def _download_name(url: str, fallback: str) -> str:
    last = urlsplit(url).path.rsplit("/", 1)[-1]
    return last or fallback


def _crl_name(url: str) -> str:
    return _download_name(url, "CRL scaricata")


def _show_outcome(
    parent: QWidget,
    subject: str,
    outcome: CrlOutcome | OcspOutcome,
    on_analyze: Callable[[bytes, str], None] | None = None,
) -> None:
    dialog = _ResultDialog(parent, subject, outcome, can_analyze=on_analyze is not None)
    dialog.exec()
    if dialog.analyze_requested and on_analyze is not None:
        if isinstance(outcome, CrlOutcome):
            on_analyze(outcome.data, _crl_name(outcome.url))
        else:
            on_analyze(outcome.data, "risposta OCSP")


_CA_FILE_FILTER = "Certificati (*.cer *.crt *.pem *.der);;Tutti i file (*.*)"


def _ask_issuer_file(
    parent: QWidget, plan: RevocationPlan, retry_reason: str | None
) -> Path | None:
    """Chiede all'utente il file con il certificato della CA. None se rinuncia.

    Il file viene solo letto dal disco: serve a verificare la firma della CRL o della risposta
    OCSP e non viene inviato da nessuna parte.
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
        f"{intro}Per la verifica di revoca serve il certificato dell'emittente:\n"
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


class IssuerChoice(Enum):
    LISTS = "liste"
    FILE = "file"
    CANCEL = "annulla"


def _ask_issuer_from_lists(parent: QWidget, plan: RevocationPlan) -> IssuerChoice:
    """Il certificato della CA non è nel file ma c'è nelle liste UE importate: le si usa?"""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Question)
    box.setWindowTitle("Cercare la CA nelle liste UE?")
    box.setText(
        f"Il certificato dell'emittente non è nel file aperto:\n{plan.issuer_name}\n\n"
        f"L'ho trovato nelle {plan.issuer_origin}.\n\n"
        "Vuoi usarlo per verificare la firma della CRL o della risposta OCSP? La ricerca avviene "
        "sul tuo computer, nelle liste già importate: non usa la rete."
    )
    use = box.addButton("Usa le liste UE", QMessageBox.ButtonRole.AcceptRole)
    choose = box.addButton("Scegli il file...", QMessageBox.ButtonRole.ActionRole)
    cancel = box.addButton("Annulla", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(cancel)
    box.exec()
    if box.clickedButton() is use:
        return IssuerChoice.LISTS
    if box.clickedButton() is choose:
        return IssuerChoice.FILE
    return IssuerChoice.CANCEL


def run_revocation_check(
    parent: QWidget,
    source: Path,
    password: str | None,
    cert_index: int,
    method: RevocationMethod = RevocationMethod.CRL,
    on_analyze: Callable[[bytes, str], None] | None = None,
) -> None:
    issuer_files: list[Path] = []
    retry_reason: str | None = None
    use_lists = False
    lists_offered = False
    while True:
        try:
            plan = plan_revocation_check(source, password, cert_index, issuer_files, use_lists)
        except CerToolError as exc:
            if not issuer_files:
                QMessageBox.warning(parent, "Verifica non possibile", str(exc))
                return
            # l'ultimo file scelto non si può usare (illeggibile o non è un certificato)
            issuer_files.pop()
            retry_reason = f"Il file scelto non si può usare: {exc}"
            plan = plan_revocation_check(source, password, cert_index, issuer_files)
        no_urls = plan.no_urls_reason(method)
        if no_urls is not None:
            # inutile chiedere il file della CA se il metodo scelto non ha indirizzi da usare
            QMessageBox.information(parent, "Verifica non possibile", no_urls)
            return
        if not plan.issuer_missing:
            break
        if not lists_offered and not issuer_files:
            # prima si guarda nelle liste UE importate (in locale): se c'è, si chiede se usarla
            lists_offered = True
            found = plan_revocation_check(source, password, cert_index, issuer_files, True)
            if not found.issuer_missing and found.issuer_origin:
                choice = _ask_issuer_from_lists(parent, found)
                if choice is IssuerChoice.CANCEL:
                    return
                if choice is IssuerChoice.LISTS:
                    use_lists = True
                    plan = found
                    break
        # manca l'emittente: invece di rinunciare, si chiede il file della CA
        if issuer_files:
            retry_reason = retry_reason or plan.problem
        chosen = _ask_issuer_file(parent, plan, retry_reason)
        if chosen is None:
            return
        issuer_files.append(chosen)
        retry_reason = None
    if not plan.can_check(method):
        QMessageBox.information(
            parent,
            "Verifica non possibile",
            plan.unavailable_reason(method) or "Nessun indirizzo da contattare.",
        )
        return
    if not _confirm(parent, plan, method):
        return
    outcome = _run_request(
        parent, plan, source, password, cert_index, tuple(issuer_files), method, use_lists
    )
    if outcome is not None:
        _show_outcome(parent, plan.subject, outcome, on_analyze)


def show_outcome(parent: QWidget, subject: str, outcome: CrlOutcome | OcspOutcome) -> None:
    """Mostra l'esito di una verifica di revoca (per le altre finestre di verifica)."""
    _show_outcome(parent, subject, outcome)
