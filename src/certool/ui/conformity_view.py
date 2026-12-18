"""Scheda «Conformità»: elenco dei controlli ETSI con esito, filtro e motivazione."""

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor, QFontDatabase, QPalette
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from certool.services.conformity import (
    GROUP_TITLES,
    ConformityReport,
    Finding,
    Group,
    Verdict,
    edition_description,
    save_report,
)
from certool.services.errors import CerToolError

_HEADERS = ["ID", "Esito", "Controllo", "Edizione", "Riscontro"]
_REF_HEADERS = ["ID", "Gruppo", "Controllo", "Norma", "Titolo della norma", "Requisito"]
_MARKS = {
    Verdict.PASS: "✔ conforme",
    Verdict.FAIL: "✘ non conforme",
    Verdict.WARN: "⚠ avviso",
    Verdict.INFO: "ℹ informazione",
    Verdict.NOT_ASSESSABLE: "○ non verificabile",
    Verdict.NOT_APPLICABLE: "– non applicabile",
}
# sfondi semitrasparenti: leggibili nel tema chiaro e in quello scuro
_TINTS = {
    Verdict.FAIL: QColor(217, 48, 37, 70),
    Verdict.WARN: QColor(227, 148, 0, 70),
    Verdict.PASS: QColor(30, 142, 62, 45),
}
_FILTERS: list[tuple[str, frozenset[Verdict]]] = [
    ("Tutti tranne i non applicabili", frozenset(Verdict) - {Verdict.NOT_APPLICABLE}),
    ("Solo problemi (non conformi e avvisi)", frozenset({Verdict.FAIL, Verdict.WARN})),
    ("Non conformi", frozenset({Verdict.FAIL})),
    ("Avvisi", frozenset({Verdict.WARN})),
    ("Non verificabili dal certificato", frozenset({Verdict.NOT_ASSESSABLE})),
    ("Conformi", frozenset({Verdict.PASS})),
    ("Informazioni", frozenset({Verdict.INFO})),
    ("Non applicabili", frozenset({Verdict.NOT_APPLICABLE})),
    ("Tutti", frozenset(Verdict)),
    (
        "Da verificare con evidenze esterne (sezione I)",
        frozenset(Verdict) - {Verdict.NOT_APPLICABLE},
    ),
]
EXTERNAL_FILTER = len(_FILTERS) - 1  # mostra solo i controlli del gruppo I


def finding_details(finding: Finding) -> str:
    """Il testo mostrato sotto la tabella per il controllo selezionato."""
    lines = [
        finding.rationale,
        "",
        f"Esito: {finding.verdict.value}",
        f"Base: {finding.basis.value}; peso: {finding.modal.value}; edizione: {finding.edition}",
    ]
    if finding.eidas:
        lines.append(f"Reg. (UE) 910/2014: {finding.eidas}")
    if finding.evidence:
        lines += ["", "Elementi del certificato:", *[f"  • {e}" for e in finding.evidence]]
    if finding.needs:
        lines += ["", "Per verificarlo servirebbe:", *[f"  • {n}" for n in finding.needs]]
    if finding.sources:
        lines += ["", "Fonti:"]
        for source in finding.sources:
            lines.append(f"  • {source.title}")
            lines.append(f"    requisito: {source.requirement}")
    return "\n".join(lines)


def id_tooltip(finding: Finding) -> str:
    """Cosa dice l'ID: gruppo, controllo e norme (le sigle da sole non dicono nulla)."""
    lines = [
        f"{finding.check_id} · {GROUP_TITLES[finding.group]}",
        finding.title,
    ]
    for source in finding.sources:
        lines.append(f"Norma: {source.short}")
    lines.append("Clic sull'ID: apre il riferimento normativo completo")
    return "\n".join(lines)


def reference_rows(findings: list[Finding]) -> list[tuple[str, str, str, str, str, str]]:
    """Le righe della tabella dei riferimenti: una per controllo e norma, senza doppioni."""
    rows: list[tuple[str, str, str, str, str, str]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for f in findings:
        group = f"{f.group.value} · {GROUP_TITLES[f.group]}"
        sources = f.sources or (None,)
        for source in sources:
            norm = f"{source.label} {source.edition}".strip() if source else "—"
            title = source.title if source else "—"
            requirement = source.requirement if source else "—"
            key = (f.check_id, norm, title, requirement)
            if key in seen:
                continue
            seen.add(key)
            rows.append((f.check_id, group, f.title, norm, title, requirement))
    return rows


class ConformityView(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self._report: ConformityReport | None = None
        self._shown: list[Finding] = []
        self._reference_row: dict[str, int] = {}  # ID -> prima riga della tabella dei riferimenti
        layout = QVBoxLayout(self)
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)

        bar = QHBoxLayout()
        self.filter = QComboBox()
        for label, _ in _FILTERS:
            self.filter.addItem(label)
        self.filter.currentIndexChanged.connect(self._fill)
        save = QPushButton("Salva il rapporto...")
        save.clicked.connect(self._save)
        bar.addWidget(QLabel("Mostra:"))
        bar.addWidget(self.filter)
        bar.addStretch()
        bar.addWidget(save)
        layout.addLayout(bar)

        self.table = QTableWidget(0, len(_HEADERS))
        self.table.setHorizontalHeaderLabels(_HEADERS)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        for column, width in enumerate((60, 140, 330, 90)):
            self.table.setColumnWidth(column, width)
        self.table.itemSelectionChanged.connect(self._show_selected)
        self.table.cellClicked.connect(self._id_clicked)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.references = QTableWidget(0, len(_REF_HEADERS))
        self.references.setHorizontalHeaderLabels(_REF_HEADERS)
        self.references.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.references.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.references.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.references.verticalHeader().setVisible(False)
        ref_header = self.references.horizontalHeader()
        ref_header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        ref_header.setStretchLastSection(True)
        for column, width in enumerate((60, 170, 300, 170, 320)):
            self.references.setColumnWidth(column, width)
        self.references.cellClicked.connect(self._reference_clicked)
        self.bottom_tabs = QTabWidget()
        self.bottom_tabs.addTab(self.details, "Dettaglio")
        self.bottom_tabs.addTab(self.references, "Riferimenti normativi")
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(self.bottom_tabs)
        splitter.setSizes([340, 260])
        layout.addWidget(splitter)

    # --- contenuto ---

    def show_report(self, report: ConformityReport) -> None:
        self._report = report
        profile = report.profile
        counts = " · ".join(
            f"{report.count(v)} {label}"
            for v, label in (
                (Verdict.FAIL, "non conformi"),
                (Verdict.WARN, "avvisi"),
                (Verdict.NOT_ASSESSABLE, "non verificabili"),
                (Verdict.PASS, "conformi"),
            )
        )
        origin = (
            "scelto dall'utente" if profile.overridden else f"affidabilità {profile.confidence}"
        )
        self.summary.setText(
            f"<b>{profile.kind.value}</b> · soggetto: <b>{profile.subject.value}</b> ({origin}) · "
            f"{'qualificato' if profile.qualified else 'non qualificato'}<br>"
            f"{counts}<br>Edizioni: {edition_description(report.config)} · "
            f"catalogo v{report.catalog_version}"
        )
        self._fill()

    def clear(self) -> None:
        self._report = None
        self._shown = []
        self.summary.clear()
        self.table.setRowCount(0)
        self.details.clear()
        self.references.setRowCount(0)
        self._reference_row = {}

    def _fill(self) -> None:
        self.table.setRowCount(0)
        self.details.clear()
        self._shown = []
        self._fill_references()
        if self._report is None:
            return
        wanted = _FILTERS[self.filter.currentIndex()][1]
        self._shown = [f for f in self._report.findings if f.verdict in wanted]
        if self.filter.currentIndex() == EXTERNAL_FILTER:
            self._shown = [f for f in self._shown if f.group is Group.EXTERNAL]
        self.table.setRowCount(len(self._shown))
        for row, f in enumerate(self._shown):
            values = [f.check_id, _MARKS[f.verdict], f.title, f.edition, f.found]
            tint = _TINTS.get(f.verdict)
            for column, text in enumerate(values):
                item = QTableWidgetItem(text)
                item.setToolTip(id_tooltip(f) if column == 0 else text)
                if column == 0:
                    self._style_as_link(item)
                if tint is not None:
                    item.setBackground(QBrush(tint))
                self.table.setItem(row, column, item)
        self._fill_references()

    def _style_as_link(self, item: QTableWidgetItem) -> None:
        font = item.font()
        font.setUnderline(True)
        item.setFont(font)
        item.setForeground(QBrush(self.palette().color(QPalette.ColorRole.Link)))

    def _fill_references(self) -> None:
        rows = reference_rows(self._shown)
        self.references.setRowCount(len(rows))
        self._reference_row = {}
        for row, values in enumerate(rows):
            self._reference_row.setdefault(values[0], row)
            for column, text in enumerate(values):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                if column == 0:
                    self._style_as_link(item)
                self.references.setItem(row, column, item)

    def _id_clicked(self, row: int, column: int) -> None:
        """Clic sull'ID: mostra il suo riferimento normativo nella tabella sotto."""
        if column != 0 or not 0 <= row < len(self._shown):
            return
        target = self._reference_row.get(self._shown[row].check_id)
        if target is None:
            return
        self.bottom_tabs.setCurrentWidget(self.references)
        self.references.selectRow(target)
        item = self.references.item(target, 0)
        if item is not None:
            self.references.scrollToItem(item, QTableWidget.ScrollHint.PositionAtTop)

    def _reference_clicked(self, row: int, column: int) -> None:
        """Clic sull'ID nei riferimenti: torna al controllo nella tabella principale."""
        item = self.references.item(row, 0)
        if column != 0 or item is None:
            return
        for index, f in enumerate(self._shown):
            if f.check_id == item.text():
                self.table.selectRow(index)
                self.bottom_tabs.setCurrentWidget(self.details)
                return

    def _show_selected(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if rows and 0 <= rows[0].row() < len(self._shown):
            self.details.setPlainText(finding_details(self._shown[rows[0].row()]))
        else:
            self.details.clear()

    def shown_ids(self) -> list[str]:
        return [f.check_id for f in self._shown]

    def _save(self) -> None:
        if self._report is None:
            return
        name, _ = QFileDialog.getSaveFileName(
            self, "Salva il rapporto di conformità", "conformita.txt", "Testo (*.txt)"
        )
        if not name:
            return
        only_problems = self.filter.currentIndex() == 1
        try:
            save_report(self._report, Path(name), only_problems=only_problems)
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile salvare", str(exc))
