"""Flusso «confronta due certificati»: scelta dei due certificati e vista delle differenze."""

from pathlib import Path

from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from certool.services.comparison import (
    CompareSource,
    Comparison,
    compare,
    comparison_text,
    load_source,
    save_comparison,
    source_from_inspection,
)
from certool.services.errors import CerToolError, Pkcs12PasswordError, Pkcs12PasswordRequiredError
from certool.services.inspection import InspectionResult
from certool.services.models import DiffNode, DiffStatus, filter_differences
from certool.ui.password_dialog import ask_password

# Sfondi semitrasparenti: leggibili sia nel tema chiaro che in quello scuro
_STATUS_COLORS = {
    DiffStatus.CHANGED: QColor(227, 148, 0, 70),
    DiffStatus.ONLY_A: QColor(217, 48, 37, 70),
    DiffStatus.ONLY_B: QColor(30, 142, 62, 70),
}


class _Slot(QGroupBox):
    """Uno dei due certificati da confrontare: un file e, se ne contiene più d'uno, la scelta."""

    def __init__(self, title: str, parent: QWidget) -> None:
        super().__init__(title, parent)
        self._source: CompareSource | None = None
        layout = QVBoxLayout(self)
        self._file_label = QLabel("Nessun file scelto")
        self._combo = QComboBox()
        self._choose = QPushButton("Scegli file...")
        layout.addWidget(self._file_label)
        layout.addWidget(self._combo)
        layout.addWidget(self._choose)

    @property
    def choose_button(self) -> QPushButton:
        return self._choose

    @property
    def combo(self) -> QComboBox:
        return self._combo

    def set_source(self, source: CompareSource, index: int = 0) -> None:
        self._source = source
        self._file_label.setText(f"<b>{source.file_name}</b>")
        self._combo.clear()
        for i, entry in enumerate(source.entries, start=1):
            self._combo.addItem(f"{i}. {entry.name}")
        self._combo.setCurrentIndex(min(index, len(source.entries) - 1))

    def is_ready(self) -> bool:
        return self._source is not None and self._combo.currentIndex() >= 0

    def selection(self) -> tuple[str, CompareSource, int] | None:
        """(nome da mostrare, file, posizione del certificato scelto)."""
        if self._source is None or self._combo.currentIndex() < 0:
            return None
        index = self._combo.currentIndex()
        entry = self._source.entries[index]
        return f"{entry.name} ({self._source.file_name})", self._source, index


class CompareDialog(QDialog):
    def __init__(
        self, parent: QWidget, open_source: CompareSource | None = None, selected: int = 0
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Confronta due certificati")
        self.resize(560, 360)
        layout = QVBoxLayout(self)
        layout.addWidget(
            QLabel(
                "Scegli i due certificati da confrontare. Possono stare in file diversi o nello "
                "stesso file (per esempio due certificati di una catena)."
            )
        )
        row = QHBoxLayout()
        self.slot_a = _Slot("Certificato A", self)
        self.slot_b = _Slot("Certificato B", self)
        row.addWidget(self.slot_a)
        row.addWidget(self.slot_b)
        layout.addLayout(row)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        self.compare_button = self.buttons.addButton(
            "Confronta", QDialogButtonBox.ButtonRole.AcceptRole
        )
        self.compare_button.setEnabled(False)
        self.buttons.accepted.connect(self._compare)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)
        self.slot_a.choose_button.clicked.connect(lambda: self._choose(self.slot_a))
        self.slot_b.choose_button.clicked.connect(lambda: self._choose(self.slot_b))
        for slot in (self.slot_a, self.slot_b):
            slot.combo.currentIndexChanged.connect(self._refresh)
        if open_source is not None:
            self.slot_a.set_source(open_source, selected)
            other = (selected + 1) % len(open_source.entries)
            self.slot_b.set_source(open_source, other)
        self._refresh()

    def _refresh(self) -> None:
        self.compare_button.setEnabled(self.slot_a.is_ready() and self.slot_b.is_ready())

    def _choose(self, slot: _Slot) -> None:
        name, _ = QFileDialog.getOpenFileName(self, "Scegli il file", "", "Tutti i file (*.*)")
        if not name:
            return
        source = _load_with_password(self, Path(name))
        if source is not None:
            slot.set_source(source)
            self._refresh()

    def _compare(self) -> None:
        a, b = self.slot_a.selection(), self.slot_b.selection()
        if a is None or b is None:
            return
        name_a, source_a, index_a = a
        name_b, source_b, index_b = b
        result = compare(
            name_a,
            source_a.entries[index_a].details,
            name_b,
            source_b.entries[index_b].details,
        )
        ComparisonView(self, result).exec()


def _load_with_password(parent: QWidget, path: Path) -> CompareSource | None:
    password: str | None = None
    error: str | None = None
    while True:
        try:
            return load_source(path, password)
        except Pkcs12PasswordRequiredError:
            pass
        except Pkcs12PasswordError as exc:
            error = str(exc)
        except CerToolError as exc:
            QMessageBox.warning(parent, "Impossibile aprire il file", str(exc))
            return None
        password = ask_password(parent, path.name, error)
        if password is None:
            return None


def _build_item(node: DiffNode) -> QTreeWidgetItem:
    label = node.label if node.label_b is None else f"{node.label} → {node.label_b}"
    status = node.status.value if node.status is not DiffStatus.SAME else ""
    item = QTreeWidgetItem([label, status, node.value_a or "", node.value_b or ""])
    for column in (2, 3):
        text = item.text(column)
        if text:
            item.setToolTip(column, text)
    color = _STATUS_COLORS.get(node.status)
    if color is not None:
        for column in range(4):
            item.setBackground(column, QBrush(color))
    for child in node.children:
        item.addChild(_build_item(child))
    return item


def _expand_differences(item: QTreeWidgetItem, node: DiffNode) -> None:
    if not node.has_differences:
        return
    item.setExpanded(True)
    for i, child in enumerate(node.children):
        child_item = item.child(i)
        if child_item is not None:
            _expand_differences(child_item, child)


class ComparisonView(QDialog):
    """Il risultato: albero a quattro colonne, con filtro «solo differenze» e salvataggio."""

    def __init__(self, parent: QWidget, comparison: Comparison) -> None:
        super().__init__(parent)
        self._comparison = comparison
        self.setWindowTitle("Confronto tra certificati")
        self.resize(1000, 640)
        layout = QVBoxLayout(self)
        counts = comparison.counts
        if comparison.identical:
            verdict = "I due certificati sono identici in tutti i campi."
        else:
            verdict = (
                f"Differenze: {counts.changed} campi diversi, {counts.only_a} solo in A, "
                f"{counts.only_b} solo in B ({counts.same} uguali)."
            )
        self.summary = QLabel(
            f"<b>A:</b> {comparison.name_a}<br><b>B:</b> {comparison.name_b}<br>{verdict}"
        )
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)
        self.only_differences = QCheckBox("Mostra solo le differenze")
        self.only_differences.toggled.connect(self._fill)
        layout.addWidget(self.only_differences)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Campo", "Esito", "Certificato A", "Certificato B"])
        header = self.tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.tree.setColumnWidth(0, 280)
        self.tree.setColumnWidth(1, 80)
        layout.addWidget(self.tree)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        save = buttons.addButton("Salva come testo...", QDialogButtonBox.ButtonRole.ActionRole)
        save.clicked.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._fill()

    def _fill(self) -> None:
        nodes = self._comparison.nodes
        if self.only_differences.isChecked():
            nodes = filter_differences(nodes)
        self.tree.clear()
        for node in nodes:
            item = _build_item(node)
            self.tree.addTopLevelItem(item)
            _expand_differences(item, node)

    def text(self) -> str:
        return comparison_text(self._comparison, only_differences=self.only_differences.isChecked())

    def _save(self) -> None:
        name, _ = QFileDialog.getSaveFileName(
            self, "Salva il confronto", "confronto.txt", "Testo (*.txt)"
        )
        if not name:
            return
        try:
            save_comparison(
                self._comparison,
                Path(name),
                only_differences=self.only_differences.isChecked(),
            )
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile salvare", str(exc))


def run_compare(parent: QWidget, result: InspectionResult | None, selected_row: int) -> None:
    """Apre la finestra di scelta; se c'è un file aperto, parte già con i suoi certificati."""
    source = source_from_inspection(result) if result is not None else None
    CompareDialog(parent, source, max(selected_row, 0)).exec()
