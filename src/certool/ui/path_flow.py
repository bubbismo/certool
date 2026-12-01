"""Flusso «valida il percorso di certificazione»: opzioni, esito per anello e salvataggio."""

from datetime import UTC, datetime
from pathlib import Path

from PySide6.QtCore import QDateTime
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QDateTimeEdit,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from certool.services.errors import CerToolError
from certool.services.inspection import InspectionResult
from certool.services.pathvalidation import (
    PathReport,
    State,
    list_anchors,
    save_path_report,
    validate_certificate,
)
from certool.services.trustlist import service_certificates
from certool.ui.path_revocation_flow import run_path_revocation
from certool.ui.trust_dialog import TrustDialog

_STATE_MARKS = {
    State.OK: ("✔", None),
    State.FAILED: ("✘", QColor(217, 48, 37, 70)),
    State.WARNING: ("⚠", QColor(227, 148, 0, 70)),
    State.INFO: ("ℹ", None),
}
_VERDICT_COLORS = {"percorso valido": "#1e8e3e", "percorso NON valido": "#d93025"}


class PathResultDialog(QDialog):
    """Il rapporto: esito complessivo, albero degli anelli con i controlli, note."""

    def __init__(self, parent: QWidget, report: PathReport, subject: str) -> None:
        super().__init__(parent)
        self.report = report
        self.setWindowTitle("Validazione del percorso di certificazione")
        self.resize(900, 600)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"<b>{subject}</b>"))
        color = _VERDICT_COLORS.get(report.status.value, "#e37400")
        self.verdict = QLabel(report.status.value[:1].upper() + report.status.value[1:])
        self.verdict.setStyleSheet(f"color: {color}; font-size: 16pt; font-weight: bold;")
        layout.addWidget(self.verdict)
        layout.addWidget(
            QLabel(f"Data della verifica: {report.validation_time:%d/%m/%Y %H:%M UTC}")
        )
        if report.problems:
            problems = QLabel("\n".join(f"• {p}" for p in report.problems))
            problems.setWordWrap(True)
            problems.setStyleSheet("color: #d93025;")
            layout.addWidget(problems)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Anello / controllo", "Esito", "Dettaglio"])
        header = self.tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.tree.setColumnWidth(0, 330)
        self.tree.setColumnWidth(1, 70)
        layout.addWidget(self.tree)
        for number, link in enumerate(report.links, start=1):
            top = QTreeWidgetItem([f"{number}. {link.role.value}: {link.subject}", "", link.issuer])
            font = top.font(0)
            font.setBold(True)
            top.setFont(0, font)
            top.setToolTip(
                2, f"Emittente: {link.issuer}\nSerie: {link.serial_hex}\nSHA-256: {link.sha256}"
            )
            self.tree.addTopLevelItem(top)
            for check in link.checks:
                mark, tint = _STATE_MARKS[check.state]
                item = QTreeWidgetItem([check.name, f"{mark} {check.state.value}", check.detail])
                item.setToolTip(2, check.detail)
                if tint is not None:
                    for column in range(3):
                        item.setBackground(column, QBrush(tint))
                top.addChild(item)
            top.setExpanded(True)
        notes = QLabel("<b>Non valutato</b><br>" + "<br>".join(f"• {n}" for n in report.notes))
        notes.setWordWrap(True)
        layout.addWidget(notes)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        revocation = buttons.addButton(
            "Verifica la revoca del percorso...", QDialogButtonBox.ButtonRole.ActionRole
        )
        revocation.setToolTip("Contatta la rete solo dopo la tua conferma")
        revocation.clicked.connect(lambda: run_path_revocation(self, self.report))
        save = buttons.addButton("Salva come testo...", QDialogButtonBox.ButtonRole.ActionRole)
        save.clicked.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _save(self) -> None:
        name, _ = QFileDialog.getSaveFileName(
            self, "Salva il rapporto", "percorso.txt", "Testo (*.txt)"
        )
        if not name:
            return
        try:
            save_path_report(self.report, Path(name))
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile salvare", str(exc))


class PathOptionsDialog(QDialog):
    def __init__(self, parent: QWidget, result: InspectionResult, row: int, subject: str) -> None:
        super().__init__(parent)
        self._result = result
        self._row = row
        self._subject = subject
        self.last_report: PathReport | None = None
        self.setWindowTitle("Valida il percorso di certificazione")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"Certificato: <b>{subject}</b>"))
        layout.addWidget(
            QLabel(
                "Il percorso si costruisce con i certificati del file aperto e si valida fino a "
                "un'ancora di fiducia scelta da te. Nessun dato lascia il computer."
            )
        )
        date_row = QHBoxLayout()
        date_row.addWidget(QLabel("Data e ora della verifica (UTC):"))
        self.when = QDateTimeEdit(QDateTime.currentDateTimeUtc())
        self.when.setDisplayFormat("dd/MM/yyyy HH:mm")
        self.when.setCalendarPopup(True)
        date_row.addWidget(self.when)
        date_row.addStretch()
        layout.addLayout(date_row)
        self.use_store = QCheckBox()
        self.use_store.setChecked(True)
        layout.addWidget(self.use_store)
        self.use_lists = QCheckBox()
        self.use_lists.setToolTip(
            "Usa come ancore i certificati dei servizi di emissione qualificati (CA/QC) con "
            "stato attivo alla data di verifica. La firma XML delle liste non è verificata: "
            "è una tua scelta fidarti del loro contenuto."
        )
        layout.addWidget(self.use_lists)
        self.lists_verified_only = QCheckBox("Solo le liste con firma XML verificata")
        self.lists_verified_only.setToolTip(
            "Esclude le liste la cui firma non è verificata (servono i firmatari fidati)"
        )
        layout.addWidget(self.lists_verified_only)
        manage = QPushButton("Gestisci le ancore di fiducia...")
        manage.clicked.connect(self._manage)
        layout.addWidget(manage)
        layout.addWidget(QLabel("File di CA da usare solo per questa verifica:"))
        self.files = QListWidget()
        self.files.setMaximumHeight(90)
        layout.addWidget(self.files)
        file_row = QHBoxLayout()
        add = QPushButton("Aggiungi file...")
        add.clicked.connect(self._add_file)
        remove = QPushButton("Togli")
        remove.clicked.connect(self._remove_file)
        file_row.addWidget(add)
        file_row.addWidget(remove)
        file_row.addStretch()
        layout.addLayout(file_row)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        self.run_button = buttons.addButton("Valida", QDialogButtonBox.ButtonRole.AcceptRole)
        self.run_button.clicked.connect(self._run)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._refresh_store_label()

    def _refresh_store_label(self) -> None:
        count = len(list_anchors())
        self.use_store.setText(f"Usa le ancore importate ({count})")
        listed = len(service_certificates(self.validation_time()))
        self.use_lists.setText(
            f"Cerca anche nelle liste di fiducia UE importate ({listed} certificati di CA "
            "qualificate)"
        )
        self.use_lists.setEnabled(listed > 0)
        self.lists_verified_only.setEnabled(listed > 0)

    def chosen_files(self) -> list[Path]:
        return [Path(self.files.item(i).text()) for i in range(self.files.count())]

    def _manage(self) -> None:
        TrustDialog(self).exec()
        self._refresh_store_label()

    def _add_file(self) -> None:
        name, _ = QFileDialog.getOpenFileName(
            self,
            "File di CA (radice o intermedia)",
            "",
            "Certificati (*.cer *.crt *.pem *.der);;Tutti i file (*.*)",
        )
        if name:
            self.files.addItem(name)

    def _remove_file(self) -> None:
        for item in self.files.selectedItems():
            self.files.takeItem(self.files.row(item))

    def validation_time(self) -> datetime:
        q = self.when.dateTime()
        date, time = q.date(), q.time()
        return datetime(
            date.year(), date.month(), date.day(), time.hour(), time.minute(), tzinfo=UTC
        )

    def _run(self) -> None:
        others = [d for i, d in enumerate(self._result.cert_der) if i != self._row]
        try:
            report = validate_certificate(
                self._result.cert_der[self._row],
                others,
                self.chosen_files(),
                self.validation_time(),
                use_store=self.use_store.isChecked(),
                use_trust_lists=self.use_lists.isChecked(),
                only_verified_lists=self.lists_verified_only.isChecked(),
            )
        except (CerToolError, ValueError) as exc:
            QMessageBox.warning(self, "Validazione non possibile", str(exc))
            return
        self.last_report = report
        PathResultDialog(self, report, self._subject).exec()


def run_path_validation(parent: QWidget, result: InspectionResult, row: int, subject: str) -> None:
    PathOptionsDialog(parent, result, row, subject).exec()
