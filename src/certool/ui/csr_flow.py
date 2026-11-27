"""Flusso «genera chiave privata e CSR»."""

import re
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from certool.services.csr_generation import (
    EXTENDED_KEY_USAGES,
    KEY_USAGE_FLAGS,
    SUBJECT_FIELDS,
    CsrRequest,
    CustomAttribute,
    CustomExtension,
    KeyAlgorithm,
    SignatureHash,
    SubjectEntry,
    ValueEncoding,
    encode_extension_value,
    generate_key_and_csr,
    validate_request,
)
from certool.services.errors import CerToolError
from certool.ui.extract_flow import ask_key_password

# (descrizione, key usage, OID degli extended key usage)
_PRESETS: tuple[tuple[str, frozenset[str], tuple[str, ...]], ...] = (
    ("Nessuno (scelgo io)", frozenset(), ()),
    (
        "Firma (digitalSignature + nonRepudiation)",
        frozenset({"digital_signature", "content_commitment"}),
        (),
    ),
    (
        "Autenticazione client",
        frozenset({"digital_signature"}),
        ("1.3.6.1.5.5.7.3.2",),
    ),
    (
        "TLS server",
        frozenset({"digital_signature", "key_encipherment"}),
        ("1.3.6.1.5.5.7.3.1",),
    ),
    (
        "Email (S/MIME)",
        frozenset({"digital_signature", "content_commitment", "key_encipherment"}),
        ("1.3.6.1.5.5.7.3.4",),
    ),
)
_OID_LINE = re.compile(r"^\s*(\d+(?:\.\d+)+)\s*=\s*(.*?)\s*$")
_OID_ONLY = re.compile(r"^\s*(\d+(?:\.\d+)+)\s*$")


@dataclass(frozen=True)
class _Form:
    algorithm: KeyAlgorithm
    request: CsrRequest


class _GenerateDialog(QDialog):
    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setWindowTitle("Genera chiave privata e CSR")
        self.resize(680, 720)
        outer = QVBoxLayout(self)
        body = QWidget()
        layout = QVBoxLayout(body)  # il modulo è alto: sta in un'area scorrevole
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(body)
        outer.addWidget(scroll)

        top = QFormLayout()
        self._algorithm = QComboBox()
        for algorithm in KeyAlgorithm:
            self._algorithm.addItem(algorithm.value, algorithm)
        top.addRow("Chiave", self._algorithm)
        self._hash = QComboBox()
        for digest in SignatureHash:
            self._hash.addItem(digest.value, digest)
        top.addRow("Hash della firma", self._hash)
        layout.addLayout(top)

        subject_box = QGroupBox("Soggetto (i campi vuoti vengono omessi)")
        subject_form = QFormLayout(subject_box)
        self._subject: list[tuple[str, QLineEdit]] = []
        for short, description, oid in SUBJECT_FIELDS:
            line = QLineEdit()
            subject_form.addRow(f"{short} — {description}", line)
            self._subject.append((oid, line))
        self._extra_subject = QPlainTextEdit()
        self._extra_subject.setPlaceholderText("Altri attributi, uno per riga: OID=valore")
        self._extra_subject.setMaximumHeight(52)
        subject_form.addRow("Altri", self._extra_subject)
        layout.addWidget(subject_box)

        san_box = QGroupBox("Subject Alternative Name (uno per riga)")
        san_layout = QVBoxLayout(san_box)
        self._san = QPlainTextEdit()
        self._san.setPlaceholderText(
            "Esempi:  www.esempio.it   |   DNS:esempio.it   |   Email:nome@esempio.it\n"
            "URI:https://esempio.it   |   IP:10.0.0.1"
        )
        self._san.setMaximumHeight(72)
        san_layout.addWidget(self._san)
        layout.addWidget(san_box)

        usage_box = QGroupBox("Key usage ed Extended key usage")
        usage_layout = QVBoxLayout(usage_box)
        self._preset = QComboBox()
        for description, _, _ in _PRESETS:
            self._preset.addItem(description)
        self._preset.currentIndexChanged.connect(self._apply_preset)
        usage_layout.addWidget(self._preset)
        grid = QGridLayout()
        self._usage_checks: dict[str, QCheckBox] = {}
        for i, (name, label) in enumerate(KEY_USAGE_FLAGS):
            check = QCheckBox(label)
            self._usage_checks[name] = check
            grid.addWidget(check, i // 2, i % 2)
        usage_layout.addLayout(grid)
        self._critical = QCheckBox("Key usage critico (consigliato)")
        self._critical.setChecked(True)
        usage_layout.addWidget(self._critical)
        self._eku = QListWidget()
        self._eku.setMaximumHeight(110)
        for label, oid in EXTENDED_KEY_USAGES:
            item = QListWidgetItem(f"{label}  ({oid})")
            item.setData(Qt.ItemDataRole.UserRole, oid)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Unchecked)
            self._eku.addItem(item)
        usage_layout.addWidget(self._eku)
        self._extra_eku = QLineEdit()
        self._extra_eku.setPlaceholderText("Altri EKU: OID separati da virgola")
        usage_layout.addWidget(self._extra_eku)
        layout.addWidget(usage_box)

        policy_box = QGroupBox("Certificate policies (un OID per riga)")
        policy_layout = QVBoxLayout(policy_box)
        self._policies = QPlainTextEdit()
        self._policies.setPlaceholderText("Es. 0.4.0.194112.1.2")
        self._policies.setMaximumHeight(60)
        policy_layout.addWidget(self._policies)
        layout.addWidget(policy_box)

        custom_box = QGroupBox("Estensioni personalizzate")
        custom_layout = QVBoxLayout(custom_box)
        self._custom = QTableWidget(0, 4)
        self._custom.setHorizontalHeaderLabels(["OID", "Valore", "Codifica del valore", "Critica"])
        self._custom.horizontalHeader().setStretchLastSection(False)
        self._custom.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._custom.setColumnWidth(0, 170)
        self._custom.setColumnWidth(2, 210)
        self._custom.setMinimumHeight(120)
        custom_layout.addWidget(self._custom)
        custom_buttons = QHBoxLayout()
        add_row = QPushButton("Aggiungi estensione")
        add_row.clicked.connect(self.add_custom_row)
        remove_row = QPushButton("Rimuovi la riga selezionata")
        remove_row.clicked.connect(self._remove_custom_row)
        custom_buttons.addWidget(add_row)
        custom_buttons.addWidget(remove_row)
        custom_buttons.addStretch()
        custom_layout.addLayout(custom_buttons)
        layout.addWidget(custom_box)

        attributes_box = QGroupBox(
            "Attributi della CSR, non del soggetto (OID=valore, uno per riga)"
        )
        attributes_layout = QVBoxLayout(attributes_box)
        self._attributes = QPlainTextEdit()
        self._attributes.setPlaceholderText("Es. 1.2.840.113549.1.9.7=challengePassword")
        self._attributes.setMaximumHeight(60)
        attributes_layout.addWidget(self._attributes)
        layout.addWidget(attributes_box)

        self._error = QLabel()
        self._error.setWordWrap(True)
        self._error.setStyleSheet("color: #d93025;")
        outer.addWidget(self._error)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._validate)
        buttons.rejected.connect(self.reject)
        outer.addWidget(buttons)

    # --- lettura del modulo ---

    def _apply_preset(self, index: int) -> None:
        _, usages, ekus = _PRESETS[index]
        for name, check in self._usage_checks.items():
            check.setChecked(name in usages)
        for i in range(self._eku.count()):
            item = self._eku.item(i)
            checked = item.data(Qt.ItemDataRole.UserRole) in ekus
            item.setCheckState(Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked)

    def _subject_entries(self) -> tuple[SubjectEntry, ...]:
        entries = [SubjectEntry(oid, line.text()) for oid, line in self._subject]
        for number, raw in enumerate(self._extra_subject.toPlainText().splitlines(), start=1):
            if not raw.strip():
                continue
            match = _OID_LINE.match(raw)
            if match is None:
                raise ValueError(f"Altri attributi, riga {number}: usa il formato OID=valore.")
            entries.append(SubjectEntry(match.group(1), match.group(2)))
        return tuple(entries)

    def add_custom_row(self) -> None:
        row = self._custom.rowCount()
        self._custom.insertRow(row)
        self._custom.setItem(row, 0, QTableWidgetItem(""))
        self._custom.setItem(row, 1, QTableWidgetItem(""))
        encoding = QComboBox()
        for option in ValueEncoding:
            encoding.addItem(option.value, option)
        self._custom.setCellWidget(row, 2, encoding)
        critical = QTableWidgetItem()
        critical.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
        critical.setCheckState(Qt.CheckState.Unchecked)
        self._custom.setItem(row, 3, critical)

    def _remove_custom_row(self) -> None:
        row = self._custom.currentRow()
        if row >= 0:
            self._custom.removeRow(row)

    def _custom_extensions(self) -> tuple[CustomExtension, ...]:
        result = []
        for row in range(self._custom.rowCount()):
            oid_item, value_item = self._custom.item(row, 0), self._custom.item(row, 1)
            critical_item = self._custom.item(row, 3)
            combo = self._custom.cellWidget(row, 2)
            assert oid_item is not None and value_item is not None and critical_item is not None
            assert isinstance(combo, QComboBox)
            oid, text = oid_item.text().strip(), value_item.text()
            if not oid and not text.strip():
                continue  # riga vuota
            if _OID_ONLY.match(oid) is None:
                raise ValueError(f"Estensioni personalizzate, riga {row + 1}: l'OID non è valido.")
            encoding = combo.currentData()
            assert isinstance(encoding, ValueEncoding)
            try:
                value = encode_extension_value(encoding, text)
            except CerToolError as exc:
                raise ValueError(f"Estensioni personalizzate, riga {row + 1}: {exc}") from exc
            result.append(
                CustomExtension(oid, value, critical_item.checkState() == Qt.CheckState.Checked)
            )
        return tuple(result)

    def _csr_attributes(self) -> tuple[CustomAttribute, ...]:
        result = []
        for number, raw in enumerate(self._attributes.toPlainText().splitlines(), start=1):
            if not raw.strip():
                continue
            match = _OID_LINE.match(raw)
            if match is None:
                raise ValueError(f"Attributi della CSR, riga {number}: usa il formato OID=valore.")
            result.append(CustomAttribute(match.group(1), match.group(2)))
        return tuple(result)

    def _extended_usages(self) -> tuple[str, ...]:
        oids = [
            str(self._eku.item(i).data(Qt.ItemDataRole.UserRole))
            for i in range(self._eku.count())
            if self._eku.item(i).checkState() == Qt.CheckState.Checked
        ]
        for part in self._extra_eku.text().replace(";", ",").split(","):
            if part.strip():
                if _OID_ONLY.match(part) is None:
                    raise ValueError(f"Extended key usage: «{part.strip()}» non è un OID.")
                oids.append(part.strip())
        return tuple(oids)

    def form(self) -> _Form:
        algorithm = self._algorithm.currentData()
        digest = self._hash.currentData()
        assert isinstance(algorithm, KeyAlgorithm)
        assert isinstance(digest, SignatureHash)
        request = CsrRequest(
            subject=self._subject_entries(),
            san=tuple(self._san.toPlainText().splitlines()),
            key_usages=frozenset(n for n, c in self._usage_checks.items() if c.isChecked()),
            key_usage_critical=self._critical.isChecked(),
            extended_key_usages=self._extended_usages(),
            signature_hash=digest,
            certificate_policies=tuple(self._policies.toPlainText().split()),
            custom_extensions=self._custom_extensions(),
            attributes=self._csr_attributes(),
        )
        return _Form(algorithm, request)

    def _validate(self) -> None:
        try:
            validate_request(self.form().request)
        except (CerToolError, ValueError) as exc:
            self._error.setText(str(exc))
            return
        self.accept()


def _file_stem(request: CsrRequest) -> str:
    cn = next((e.value for e in request.subject if e.oid == "2.5.4.3" and e.value.strip()), "")
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", cn).strip("_")
    return stem or "richiesta"


def run_generate(parent: QWidget) -> Path | None:
    """Raccoglie i dati e genera chiave e CSR. Restituisce il file della CSR, o None."""
    dialog = _GenerateDialog(parent)
    if dialog.exec() != QDialog.DialogCode.Accepted:
        return None
    form = dialog.form()
    confirmed, key_password = ask_key_password(parent)
    if not confirmed:
        return None
    stem = _file_stem(form.request)
    key_name, _ = QFileDialog.getSaveFileName(
        parent, "Salva la chiave privata", f"{stem}-key.pem", "PEM (*.pem *.key)"
    )
    if not key_name:
        return None
    csr_name, _ = QFileDialog.getSaveFileName(
        parent, "Salva la CSR", f"{stem}.csr", "CSR (*.csr *.pem)"
    )
    if not csr_name:
        return None
    QApplication.setOverrideCursor(
        Qt.CursorShape.WaitCursor
    )  # una RSA 4096 richiede qualche secondo
    try:
        result = generate_key_and_csr(
            form.algorithm, form.request, key_password, Path(key_name), Path(csr_name)
        )
    except CerToolError as exc:
        QApplication.restoreOverrideCursor()
        QMessageBox.warning(parent, "Impossibile generare la CSR", str(exc))
        return None
    QApplication.restoreOverrideCursor()
    protection = "cifrata con password" if result.key_encrypted else "IN CHIARO, senza password"
    QMessageBox.information(
        parent,
        "Chiave e CSR generate",
        f"Chiave privata ({protection}):\n{result.key_path}\n\nCSR:\n{result.csr_path}\n\n"
        "Conserva la chiave privata: serve per installare il certificato che riceverai.",
    )
    return result.csr_path
