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
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from certool.services.csr_generation import (
    EXTENDED_KEY_USAGES,
    KEY_USAGE_FLAGS,
    SUBJECT_FIELDS,
    CsrRequest,
    KeyAlgorithm,
    SignatureHash,
    SubjectEntry,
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
