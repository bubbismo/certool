"""Finestra «verifica OCSP da CA e numero di serie»: senza avere il certificato.

La rete parte solo dopo il consenso, che mostra l'indirizzo scritto dall'utente e cosa viaggia.
"""

from datetime import UTC, datetime
from pathlib import Path

from PySide6.QtCore import QEventLoop, Qt, QThread
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressDialog,
    QPushButton,
    QRadioButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from certool.services.errors import CerToolError
from certool.services.ocsp_serial import (
    CaChoice,
    CaFromList,
    SerialFormat,
    SerialOcspPlan,
    ca_from_file,
    ca_from_list,
    check_ocsp_serial,
    listed_cas,
    parse_serial,
    plan_serial_check,
    serial_hex,
)
from certool.services.revocation import OcspOutcome
from certool.ui.revocation_flow import show_outcome

_FILE_FILTER = "Certificati (*.cer *.crt *.pem *.der);;Tutti i file (*.*)"
_COLUMNS = ("Paese", "Prestatore", "Servizio", "Soggetto della CA")


class _Worker(QThread):
    """Esegue la richiesta di rete fuori dal thread dell'interfaccia."""

    def __init__(self, plan: SerialOcspPlan, issuer: CaChoice) -> None:
        super().__init__()
        self._plan = plan
        self._issuer = issuer
        self.outcome: OcspOutcome | None = None
        self.error: Exception | None = None

    def run(self) -> None:
        try:
            self.outcome = check_ocsp_serial(self._plan, self._issuer.certificate)
        except Exception as exc:  # noqa: BLE001 - riportata al thread principale
            self.error = exc


def _confirm(parent: QWidget, plan: SerialOcspPlan) -> bool:
    """Mostra cosa verrà contattato e chiede il consenso. Senza «sì» non parte nulla."""
    text = (
        f"Verifica OCSP del {plan.subject}.\n\n"
        f"Verrà interrogato questo server, scritto da te:\n• {plan.url}\n\n"
        "La richiesta contiene il numero di serie "
        f"({plan.serial_hex}, decimale {plan.serial}) e le impronte del nome e della chiave "
        "della CA: il server saprà QUALE certificato stai controllando. Non viene inviato nient'"
        "altro: né chiavi, né password. Il server vedrà anche il tuo indirizzo IP."
    )
    if plan.issuer_origin:
        text += f"\n\nCertificato della CA usato: {plan.issuer_origin}."
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Question)
    box.setWindowTitle("Contattare la rete?")
    box.setText(text)
    contact = box.addButton("Contatta il server", QMessageBox.ButtonRole.AcceptRole)
    cancel = box.addButton("Annulla", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(cancel)  # un Invio distratto non contatta nulla
    box.exec()
    return box.clickedButton() is contact


class OcspSerialDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Verifica OCSP da CA e numero di serie")
        self.setMinimumWidth(760)
        self._file_ca: CaChoice | None = None
        self._cas: tuple[CaFromList, ...] = ()
        self._visible: list[CaFromList] = []
        layout = QVBoxLayout(self)
        intro = QLabel(
            "Controlla lo stato di un certificato di cui conosci solo il numero di serie. "
            "Servono la CA emittente e l'indirizzo del suo server OCSP. La rete parte solo "
            "dopo la tua conferma."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)
        layout.addWidget(self._build_ca_box())
        layout.addWidget(self._build_serial_box())
        layout.addWidget(self._build_server_box())
        row = QHBoxLayout()
        row.addStretch()
        self.verify_button = QPushButton("Verifica...")
        self.verify_button.setDefault(True)
        self.verify_button.clicked.connect(self._start)
        close = QPushButton("Chiudi")
        close.clicked.connect(self.reject)
        row.addWidget(self.verify_button)
        row.addWidget(close)
        layout.addLayout(row)
        self._load_lists()
        self._update_preview()

    # --- costruzione ---

    def _build_ca_box(self) -> QGroupBox:
        box = QGroupBox("1. Certificato della CA emittente")
        layout = QVBoxLayout(box)
        file_row = QHBoxLayout()
        self.file_radio = QRadioButton("Da file")
        self.file_radio.setChecked(True)
        self.file_label = QLabel("nessun file scelto")
        self.file_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.file_button = QPushButton("Scegli il file...")
        self.file_button.clicked.connect(self._choose_file)
        file_row.addWidget(self.file_radio)
        file_row.addWidget(self.file_label, 1)
        file_row.addWidget(self.file_button)
        layout.addLayout(file_row)
        self.list_radio = QRadioButton("Dalle liste di fiducia UE importate")
        layout.addWidget(self.list_radio)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filtra per Paese, prestatore, servizio o nome della CA...")
        self.filter.textChanged.connect(self._fill_table)
        layout.addWidget(self.filter)
        self.table = QTableWidget(0, len(_COLUMNS))
        self.table.setHorizontalHeaderLabels(list(_COLUMNS))
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setMinimumHeight(150)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        self.table.itemSelectionChanged.connect(lambda: self.list_radio.setChecked(True))
        layout.addWidget(self.table)
        self.lists_note = QLabel("")
        self.lists_note.setWordWrap(True)
        layout.addWidget(self.lists_note)
        return box

    def _build_serial_box(self) -> QGroupBox:
        box = QGroupBox("2. Numero di serie")
        form = QFormLayout(box)
        row = QHBoxLayout()
        self.serial_edit = QLineEdit()
        self.serial_edit.setPlaceholderText("per esempio 0A:BC:12 oppure 123456789")
        self.serial_edit.textChanged.connect(self._update_preview)
        self.format_box = QComboBox()
        for fmt in SerialFormat:
            self.format_box.addItem(fmt.value.capitalize(), fmt)
        self.format_box.currentIndexChanged.connect(self._update_preview)
        row.addWidget(self.serial_edit, 1)
        row.addWidget(QLabel("Formato:"))
        row.addWidget(self.format_box)
        form.addRow(row)
        self.preview = QLabel("")
        self.preview.setWordWrap(True)
        form.addRow(self.preview)
        return box

    def _build_server_box(self) -> QGroupBox:
        box = QGroupBox("3. Server OCSP")
        form = QFormLayout(box)
        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText("http://ocsp.esempio.it/...")
        form.addRow("Indirizzo:", self.url_edit)
        hint = QLabel(
            "Il certificato non c'è, quindi l'indirizzo non si può leggere da lì: lo scrivi tu "
            "e solo quello verrà contattato (solo http o https)."
        )
        hint.setWordWrap(True)
        form.addRow(hint)
        return box

    # --- liste UE ---

    def _load_lists(self) -> None:
        self._cas = listed_cas(datetime.now(UTC))
        has = bool(self._cas)
        for widget in (self.list_radio, self.filter, self.table):
            widget.setEnabled(has)
        if has:
            self.lists_note.setText(
                f"{len(self._cas)} certificati di CA nelle liste importate (servizi attivi oggi)."
            )
        else:
            self.lists_note.setText(
                "Nessuna lista importata: importala da Fiducia → Liste di fiducia UE per cercare "
                "la CA lì."
            )
        self._fill_table()

    def _fill_table(self) -> None:
        needle = self.filter.text().strip().lower()
        self._visible = [
            ca
            for ca in self._cas
            if not needle
            or needle
            in " ".join(
                (ca.territory, ca.provider, ca.service, ca.certificate.subject.rfc4514_string())
            ).lower()
        ]
        self.table.setRowCount(len(self._visible))
        for row, ca in enumerate(self._visible):
            values = (
                ca.territory,
                ca.provider,
                ca.service,
                ca.certificate.subject.rfc4514_string(),
            )
            for col, value in enumerate(values):
                self.table.setItem(row, col, QTableWidgetItem(value))

    # --- scelte dell'utente ---

    def _choose_file(self) -> None:
        name, _ = QFileDialog.getOpenFileName(self, "Certificato della CA", "", _FILE_FILTER)
        if not name:
            return
        try:
            choice = ca_from_file(Path(name))
        except CerToolError as exc:
            QMessageBox.warning(self, "File della CA", str(exc))
            return
        self._file_ca = choice
        self.file_label.setText(f"{Path(name).name}: {choice.subject}")
        self.file_radio.setChecked(True)

    def _selected_serial_format(self) -> SerialFormat:
        data = self.format_box.currentData()
        return data if isinstance(data, SerialFormat) else SerialFormat.AUTO

    def _update_preview(self) -> None:
        text = self.serial_edit.text()
        if not text.strip():
            self.preview.setText("")
            return
        try:
            value = parse_serial(text, self._selected_serial_format())
        except CerToolError as exc:
            self.preview.setText(f"⚠ {exc}")
            return
        self.preview.setText(f"Letto come: esadecimale {serial_hex(value)} = decimale {value}")

    def selected_ca(self) -> CaChoice | None:
        """La CA scelta e da dove viene, o None se non ne è stata scelta nessuna."""
        if self.list_radio.isChecked():
            rows = self.table.selectionModel().selectedRows()
            if not rows or rows[0].row() >= len(self._visible):
                return None
            return ca_from_list(self._visible[rows[0].row()])
        return self._file_ca

    # --- verifica ---

    def _start(self) -> None:
        ca = self.selected_ca()
        if ca is None:
            QMessageBox.information(
                self, "Verifica OCSP", "Scegli il certificato della CA (da file o dalle liste)."
            )
            return
        try:
            serial = parse_serial(self.serial_edit.text(), self._selected_serial_format())
            plan = plan_serial_check(ca.certificate, serial, self.url_edit.text(), ca.origin)
        except CerToolError as exc:
            QMessageBox.warning(self, "Verifica OCSP", str(exc))
            return
        if not _confirm(self, plan):
            return
        outcome = self._run(plan, ca)
        if outcome is not None:
            show_outcome(self, plan.subject, outcome)

    def _run(self, plan: SerialOcspPlan, issuer: CaChoice) -> OcspOutcome | None:
        worker = _Worker(plan, issuer)
        progress = QProgressDialog("Contatto il server OCSP...", "", 0, 0, self)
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
            QMessageBox.warning(self, "Verifica non riuscita", str(worker.error))
            return None
        return worker.outcome


def run_ocsp_serial(parent: QWidget) -> None:
    OcspSerialDialog(parent).exec()
