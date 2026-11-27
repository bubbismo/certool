"""Flusso «crea P12 da chiave privata, certificato e catena»."""

from dataclasses import dataclass, field
from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from certool.services.errors import (
    CerToolError,
    PrivateKeyPasswordError,
    PrivateKeyPasswordRequiredError,
)
from certool.services.models import Pkcs12Profile
from certool.services.pkcs12_create import CreationResult, create_pkcs12
from certool.ui.p12_flow import PROFILE_LABELS, protection_details

_ANY_FILE = "Tutti i file (*.*)"
_KEY_FILTER = "Chiavi private (*.pem *.key *.der);;" + _ANY_FILE
_CERT_FILTER = "Certificati (*.pem *.crt *.cer *.der);;" + _ANY_FILE


@dataclass
class _Inputs:
    """Valori del dialogo, conservati se la creazione fallisce e il dialogo si riapre."""

    key_path: str = ""
    key_password: str = ""
    cert_path: str = ""
    chain_paths: list[str] = field(default_factory=list)
    friendly_name: str = ""
    new_password: str = ""
    profile: Pkcs12Profile = Pkcs12Profile.MODERN


class _CreateDialog(QDialog):
    def __init__(self, parent: QWidget, inputs: _Inputs, error: str | None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Crea un P12")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self._key = QLineEdit(inputs.key_path)
        form.addRow("Chiave privata", self._with_browse(self._key, _KEY_FILTER))
        self._key_password = QLineEdit(inputs.key_password)
        self._key_password.setEchoMode(QLineEdit.EchoMode.Password)
        self._key_password.setPlaceholderText("solo se la chiave è cifrata")
        form.addRow("Password della chiave", self._key_password)

        self._cert = QLineEdit(inputs.cert_path)
        form.addRow("Certificato", self._with_browse(self._cert, _CERT_FILTER))

        self._chain = QListWidget()
        self._chain.setMaximumHeight(90)
        self._chain.addItems(inputs.chain_paths)
        add = QPushButton("Aggiungi...")
        add.clicked.connect(self._add_chain)
        remove = QPushButton("Rimuovi")
        remove.clicked.connect(self._remove_chain)
        buttons_col = QVBoxLayout()
        buttons_col.addWidget(add)
        buttons_col.addWidget(remove)
        buttons_col.addStretch()
        chain_row = QHBoxLayout()
        chain_row.addWidget(self._chain)
        chain_row.addLayout(buttons_col)
        form.addRow("Catena CA (facoltativa)", chain_row)

        self._name = QLineEdit(inputs.friendly_name)
        self._name.setPlaceholderText("predefinito: Common Name del certificato")
        form.addRow("Nome nel P12", self._name)
        self._password = QLineEdit(inputs.new_password)
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm = QLineEdit(inputs.new_password)
        self._confirm.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("Password del P12", self._password)
        form.addRow("Conferma", self._confirm)
        self._profile = QComboBox()
        for profile, label in PROFILE_LABELS.items():
            self._profile.addItem(label, profile)
        self._profile.setCurrentIndex(max(self._profile.findData(inputs.profile), 0))
        form.addRow("Cifratura", self._profile)
        layout.addLayout(form)

        self._error = QLabel(error or "")
        self._error.setWordWrap(True)
        self._error.setStyleSheet("color: #d93025;")
        layout.addWidget(self._error)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._validate)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _with_browse(self, line: QLineEdit, file_filter: str) -> QWidget:
        row = QWidget()
        box = QHBoxLayout(row)
        box.setContentsMargins(0, 0, 0, 0)
        button = QPushButton("Sfoglia...")
        button.clicked.connect(lambda: self._browse(line, file_filter))
        box.addWidget(line)
        box.addWidget(button)
        return row

    def _browse(self, line: QLineEdit, file_filter: str) -> None:
        name, _ = QFileDialog.getOpenFileName(self, "Scegli il file", line.text(), file_filter)
        if name:
            line.setText(name)

    def _add_chain(self) -> None:
        names, _ = QFileDialog.getOpenFileNames(self, "Scegli i certificati CA", "", _CERT_FILTER)
        self._chain.addItems([n for n in names if n not in self._chain_paths()])

    def _remove_chain(self) -> None:
        for item in self._chain.selectedItems():
            self._chain.takeItem(self._chain.row(item))

    def _chain_paths(self) -> list[str]:
        return [self._chain.item(i).text() for i in range(self._chain.count())]

    def _validate(self) -> None:
        if not self._key.text().strip() or not self._cert.text().strip():
            self._error.setText(
                "Indica almeno il file della chiave privata e quello del certificato."
            )
        elif not self._password.text():
            self._error.setText("Inserisci la password del nuovo P12.")
        elif self._password.text() != self._confirm.text():
            self._error.setText("Le due password non coincidono.")
        else:
            self.accept()

    def inputs(self) -> _Inputs:
        profile = self._profile.currentData()
        assert isinstance(profile, Pkcs12Profile)
        return _Inputs(
            key_path=self._key.text().strip(),
            key_password=self._key_password.text(),
            cert_path=self._cert.text().strip(),
            chain_paths=self._chain_paths(),
            friendly_name=self._name.text(),
            new_password=self._password.text(),
            profile=profile,
        )


def _summary(result: CreationResult) -> str:
    chain = (
        "catena completa fino alla radice ✔"
        if result.chain_complete
        else f"{result.chain_length} certificati CA, catena non completa fino alla radice ⚠"
    )
    return f"{result.main_subject}\n{chain}\n\n{protection_details(result.protection)}"


def run_create(parent: QWidget) -> tuple[Path, str] | None:
    """Raccoglie i file, crea il P12 e restituisce (file scritto, password), o None."""
    inputs = _Inputs()
    error: str | None = None
    while True:
        dialog = _CreateDialog(parent, inputs, error)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        inputs = dialog.inputs()
        name, _ = QFileDialog.getSaveFileName(
            parent, "Salva il P12", Path(inputs.cert_path).stem + ".p12", "P12 (*.p12 *.pfx)"
        )
        if not name:
            error = None
            continue
        destination = Path(name)
        try:
            result = create_pkcs12(
                Path(inputs.key_path),
                inputs.key_password or None,
                Path(inputs.cert_path),
                [Path(p) for p in inputs.chain_paths],
                inputs.new_password,
                inputs.profile,
                destination,
                inputs.friendly_name or None,
            )
        except PrivateKeyPasswordRequiredError:
            error = "La chiave privata è cifrata: inserisci la sua password."
        except PrivateKeyPasswordError as exc:
            error = str(exc)
        except CerToolError as exc:
            error = str(exc)
        else:
            QMessageBox.information(
                parent, "P12 creato", f"Salvato in:\n{destination}\n\n{_summary(result)}"
            )
            return destination, inputs.new_password
