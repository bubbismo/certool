"""Finestre delle liste di fiducia UE: elenco delle importate e risultato della ricerca."""

from pathlib import Path

from PySide6.QtCore import QEventLoop, Qt, QThread
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QProgressDialog,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from certool.services.errors import CerToolError
from certool.services.inspection import InspectionResult
from certool.services.trustlist import (
    IssuerReport,
    TrustListInfo,
    Verdict,
    import_trust_list,
    list_trust_lists,
    lookup_issuer,
    remove_trust_list,
    save_lookup_text,
)
from certool.services.trustlist_download import (
    DownloadPlan,
    DownloadResult,
    download_trust_lists,
    plan_download,
)

_RED, _AMBER = QColor(217, 48, 37, 70), QColor(227, 148, 0, 70)
_VERDICT_COLORS = {
    Verdict.QUALIFIED: "#1e8e3e",
    Verdict.QUALIFIED_STATUS_LOST: "#e37400",
    Verdict.NOT_QUALIFIED: "#e37400",
    Verdict.NOT_FOUND: "#d93025",
}
_HEADERS = [
    "Paese",
    "Gestore",
    "Emessa il",
    "Prossimo aggiornamento",
    "Prestatori",
    "CA/QC",
    "Firma XML",
]


def _date(value: object) -> str:
    return value.strftime("%d/%m/%Y") if value is not None else ""  # type: ignore[attr-defined]


class TrustListDialog(QDialog):
    """Le liste importate, con importazione da file e rimozione."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setWindowTitle("Liste di fiducia UE")
        self.resize(920, 420)
        self._infos: tuple[TrustListInfo, ...] = ()
        layout = QVBoxLayout(self)
        intro = QLabel(
            "Le liste di fiducia (ETSI TS 119 612) dicono quali prestatori di servizi fiduciari "
            "sono qualificati e da quando. Importale da file (una per Paese, dal sito della "
            "Commissione o dell'autorità nazionale). <b>La firma XML delle liste non viene "
            "ancora verificata</b>: il contenuto è quello del file che importi."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)
        self.table = QTableWidget(0, len(_HEADERS))
        self.table.setHorizontalHeaderLabels(_HEADERS)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for column, width in ((0, 60), (2, 90), (3, 160), (4, 80), (5, 70), (6, 110)):
            self.table.setColumnWidth(column, width)
        layout.addWidget(self.table)
        row = QHBoxLayout()
        add = QPushButton("Importa da file...")
        add.clicked.connect(self._import)
        self.download_button = QPushButton("Scarica dalla rete...")
        self.download_button.setToolTip("Contatta la rete solo dopo la tua conferma")
        self.download_button.clicked.connect(self._download)
        self.remove_button = QPushButton("Rimuovi la selezionata")
        self.remove_button.clicked.connect(self._remove)
        row.addWidget(add)
        row.addWidget(self.download_button)
        row.addWidget(self.remove_button)
        row.addStretch()
        layout.addLayout(row)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.refresh()

    def refresh(self) -> None:
        self._infos = list_trust_lists()
        self.table.setRowCount(len(self._infos))
        for row, info in enumerate(self._infos):
            kind = " (lista principale)" if info.is_list_of_lists else ""
            values = [
                info.territory,
                info.operator + kind,
                _date(info.issued),
                _date(info.next_update) + (" (scaduta)" if info.expired else ""),
                str(info.providers),
                str(info.qualified_cas),
                "presente, non verificata" if info.signed else "assente",
            ]
            for column, text in enumerate(values):
                item = QTableWidgetItem(text)
                item.setToolTip(f"SHA-256 del file: {info.sha256}")
                if info.expired:
                    item.setBackground(QBrush(_AMBER))
                if column == 6 and not info.signed:
                    item.setBackground(QBrush(_RED))
                self.table.setItem(row, column, item)

    def territories(self) -> list[str]:
        return [i.territory for i in self._infos]

    def _import(self) -> None:
        names, _ = QFileDialog.getOpenFileNames(
            self, "Liste di fiducia (XML)", "", "Liste di fiducia (*.xml);;Tutti i file (*.*)"
        )
        for name in names:
            try:
                info, replaced = import_trust_list(Path(name))
            except CerToolError as exc:
                QMessageBox.warning(self, "Impossibile importare", f"{Path(name).name}: {exc}")
                continue
            if replaced is not None:
                QMessageBox.information(
                    self,
                    "Liste di fiducia",
                    f"Lista di {info.territory} aggiornata: sostituita quella emessa il "
                    f"{_date(replaced.issued)}.",
                )
        self.refresh()

    def _download(self) -> None:
        plan = plan_download()
        chosen = _ask_download(self, plan)
        if chosen is None:
            return
        results = _run_download(self, chosen)
        if results is None:
            return
        DownloadResultDialog(self, results).exec()
        self.refresh()
        only_lotl = len(chosen.items) == 1 and chosen.items[0].is_lotl
        if only_lotl and results and results[0].ok:
            # la lista principale è appena arrivata: i Paesi si scaricano con un nuovo consenso
            follow = plan_download()
            if len(follow.items) > 1 and (picked := _ask_download(self, follow)) is not None:
                more = _run_download(self, picked)
                if more is not None:
                    DownloadResultDialog(self, more).exec()
                    self.refresh()

    def _remove(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        info = self._infos[rows[0].row()]
        answer = QMessageBox.question(
            self, "Rimuovere la lista", f"Togliere la lista di {info.territory} dall'archivio?"
        )
        if answer == QMessageBox.StandardButton.Yes:
            remove_trust_list(info.sha256)
            self.refresh()


class IssuerDialog(QDialog):
    """Il risultato della ricerca dell'emittente nelle liste."""

    def __init__(self, parent: QWidget, report: IssuerReport, subject: str) -> None:
        super().__init__(parent)
        self.report = report
        lookup = report.lookup
        self.setWindowTitle("Emittente nelle liste di fiducia UE")
        self.resize(980, 520)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"<b>{subject}</b>"))
        text = lookup.verdict.value[:1].upper() + lookup.verdict.value[1:]
        self.verdict = QLabel(text)
        self.verdict.setStyleSheet(
            f"color: {_VERDICT_COLORS[lookup.verdict]}; font-size: 16pt; font-weight: bold;"
        )
        layout.addWidget(self.verdict)
        layout.addWidget(
            QLabel(
                f"Stato valutato alla data {lookup.date:%d/%m/%Y} e all'emissione del certificato "
                f"({lookup.issuance:%d/%m/%Y}). Liste consultate: {lookup.lists_used}."
            )
        )
        headers = [
            "Prestatore",
            "Paese",
            "Servizio",
            "Riconosciuto per",
            "Stato alla data",
            "Stato all'emissione",
        ]
        self.table = QTableWidget(len(lookup.hits), len(headers))
        self.table.setHorizontalHeaderLabels(headers)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        for column, width in ((0, 220), (1, 60), (3, 190), (4, 200), (5, 200)):
            self.table.setColumnWidth(column, width)
        for row, hit in enumerate(lookup.hits):
            now = hit.status_at_date.label if hit.status_at_date else "non ancora presente"
            then = hit.status_at_issuance.label if hit.status_at_issuance else "non ancora presente"
            purposes = f" ({', '.join(hit.service.purposes())})" if hit.service.purposes() else ""
            values = [
                hit.provider.name,
                hit.list_territory,
                f"{hit.service.name} - {hit.service.type_label}{purposes}",
                hit.via.value,
                now,
                then,
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                if column in (4, 5):
                    status = hit.status_at_date if column == 4 else hit.status_at_issuance
                    if status is not None and not status.active:
                        item.setBackground(QBrush(_RED))
                self.table.setItem(row, column, item)
        layout.addWidget(self.table)
        if report.warnings:
            warnings = QLabel("\n".join(f"⚠ {w}" for w in report.warnings))
            warnings.setWordWrap(True)
            layout.addWidget(warnings)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        manage = buttons.addButton("Liste importate...", QDialogButtonBox.ButtonRole.ActionRole)
        manage.clicked.connect(lambda: TrustListDialog(self).exec())
        save = buttons.addButton("Salva come testo...", QDialogButtonBox.ButtonRole.ActionRole)
        save.clicked.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _save(self) -> None:
        name, _ = QFileDialog.getSaveFileName(
            self, "Salva l'esito", "emittente.txt", "Testo (*.txt)"
        )
        if not name:
            return
        try:
            save_lookup_text(self.report, Path(name))
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile salvare", str(exc))


def run_issuer_lookup(parent: QWidget, result: InspectionResult, row: int, subject: str) -> None:
    """Cerca l'emittente del certificato `row` nelle liste e mostra l'esito."""
    others = [d for i, d in enumerate(result.cert_der) if i != row]
    try:
        report = lookup_issuer(result.cert_der[row], others)
    except (CerToolError, ValueError) as exc:
        QMessageBox.warning(parent, "Ricerca non possibile", str(exc))
        return
    IssuerDialog(parent, report, subject).exec()


# --- scarico dalla rete (seconda eccezione di rete: solo su richiesta e con consenso) ---


class DownloadConsentDialog(QDialog):
    """Elenca gli indirizzi che verrebbero contattati e chiede il consenso. Predefinito: Annulla."""

    def __init__(self, parent: QWidget, plan: DownloadPlan) -> None:
        super().__init__(parent)
        self._plan = plan
        self.setWindowTitle("Contattare la rete?")
        self.resize(760, 520)
        layout = QVBoxLayout(self)
        intro = (
            "Verranno scaricate le liste di fiducia dagli indirizzi qui sotto: la lista "
            "principale europea e i puntatori che contiene. Togli la spunta agli indirizzi "
            "che non vuoi contattare."
            if plan.lotl_known
            else "Verrà scaricata la lista principale europea (LOTL). Poi potrai scaricare le "
            "liste dei Paesi che contiene, con una nuova conferma."
        )
        label = QLabel(intro)
        label.setWordWrap(True)
        layout.addWidget(label)
        self.listing = QListWidget()
        for item in plan.items:
            suffix = "" if item.encrypted else "  (NON cifrato: http)"
            entry = QListWidgetItem(f"{item.territory} - {item.operator}\n    {item.url}{suffix}")
            entry.setFlags(entry.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            entry.setCheckState(Qt.CheckState.Checked)
            entry.setData(Qt.ItemDataRole.UserRole, item.url)
            self.listing.addItem(entry)
        self.listing.itemChanged.connect(self._refresh)
        layout.addWidget(self.listing)
        note = QLabel(
            "<b>Cosa viaggia.</b> Una normale richiesta web per ciascun indirizzo: non viene "
            "inviato nulla dei tuoi certificati né altri dati, ma i server vedono il tuo "
            "indirizzo IP. <b>La firma XML delle liste scaricate non viene verificata</b>: "
            "contano solo se ti fidi dell'indirizzo da cui arrivano."
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        buttons = QDialogButtonBox()
        self.contact = buttons.addButton(
            "Contatta i server", QDialogButtonBox.ButtonRole.AcceptRole
        )
        self.cancel = buttons.addButton("Annulla", QDialogButtonBox.ButtonRole.RejectRole)
        self.cancel.setDefault(True)  # un Invio distratto non contatta nulla
        self.cancel.setAutoDefault(True)
        self.contact.setAutoDefault(False)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._refresh()

    def selected_urls(self) -> list[str]:
        return [
            str(self.listing.item(i).data(Qt.ItemDataRole.UserRole))
            for i in range(self.listing.count())
            if self.listing.item(i).checkState() == Qt.CheckState.Checked
        ]

    def chosen_plan(self) -> DownloadPlan:
        return self._plan.restricted_to(self.selected_urls())

    def _refresh(self) -> None:
        self.contact.setEnabled(bool(self.selected_urls()))


def _ask_download(parent: QWidget, plan: DownloadPlan) -> DownloadPlan | None:
    dialog = DownloadConsentDialog(parent, plan)
    if dialog.exec() != QDialog.DialogCode.Accepted:
        return None
    return dialog.chosen_plan()


class _DownloadWorker(QThread):
    def __init__(self, plan: DownloadPlan) -> None:
        super().__init__()
        self._plan = plan
        self.results: tuple[DownloadResult, ...] = ()
        self.error: Exception | None = None

    def run(self) -> None:
        try:
            self.results = download_trust_lists(self._plan)
        except Exception as exc:  # noqa: BLE001 - riportata al thread principale
            self.error = exc


def _run_download(parent: QWidget, plan: DownloadPlan) -> tuple[DownloadResult, ...] | None:
    worker = _DownloadWorker(plan)
    progress = QProgressDialog("Scarico le liste di fiducia...", "", 0, 0, parent)
    progress.setCancelButton(None)
    progress.setWindowTitle("Liste di fiducia UE")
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
        QMessageBox.warning(parent, "Scarico non riuscito", str(worker.error))
        return None
    return worker.results


class DownloadResultDialog(QDialog):
    def __init__(self, parent: QWidget, results: tuple[DownloadResult, ...]) -> None:
        super().__init__(parent)
        self.setWindowTitle("Liste scaricate")
        self.resize(820, 380)
        layout = QVBoxLayout(self)
        ok = sum(1 for r in results if r.ok)
        self.summary = QLabel(f"{ok} liste su {len(results)} scaricate e importate.")
        layout.addWidget(self.summary)
        self.table = QTableWidget(len(results), 3)
        self.table.setHorizontalHeaderLabels(["Paese", "Esito", "Dettaglio"])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 70)
        self.table.setColumnWidth(1, 90)
        for row, result in enumerate(results):
            values = [result.item.territory, "ok" if result.ok else "non riuscito", result.message]
            for column, text in enumerate(values):
                cell = QTableWidgetItem(text)
                cell.setToolTip(text)
                if not result.ok:
                    cell.setBackground(QBrush(_RED))
                self.table.setItem(row, column, cell)
        layout.addWidget(self.table)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
