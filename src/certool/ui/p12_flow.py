"""Flusso «cambia password / ricifra» di un P12 aperto."""

from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QVBoxLayout,
    QWidget,
)

from certool.services.errors import CerToolError
from certool.services.inspection import InspectionResult
from certool.services.models import Pkcs12Profile, Pkcs12Protection
from certool.services.pkcs12_edit import rewrite_pkcs12

_PROFILE_LABELS = {
    Pkcs12Profile.MODERN: "Moderno: AES-256, SHA-256 (consigliato)",
    Pkcs12Profile.COMPATIBLE: "Compatibile: 3DES, SHA-1 (solo per software datato)",
}


def protection_text(protection: Pkcs12Protection | None) -> str:
    """Riga di riepilogo sulla cifratura di un P12."""
    if protection is None:
        return "Cifratura: non determinabile"
    if protection.legacy:
        return "Cifratura: OBSOLETA ⚠ (RC2/3DES/SHA-1)"
    return "Cifratura: moderna ✔"


def protection_details(protection: Pkcs12Protection | None) -> str:
    if protection is None:
        return "La cifratura di questo file non è determinabile."
    lines = []
    if protection.key_encryption:
        lines.append(f"Chiave privata: {protection.key_encryption}")
    if protection.cert_encryption:
        lines.append(f"Certificati: {protection.cert_encryption}")
    if protection.mac:
        lines.append(f"Integrità (MAC): {protection.mac}")
    return "<br>".join(lines)


class _RewriteDialog(QDialog):
    def __init__(self, parent: QWidget, file_name: str, protection: Pkcs12Protection | None):
        super().__init__(parent)
        self.setWindowTitle("Cambia password o ricifra il P12")
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"<b>{file_name}</b><br>{protection_details(protection)}"))
        if protection is not None and protection.legacy:
            warn = QLabel("Questo file usa algoritmi obsoleti: conviene ricifrarlo.")
            warn.setStyleSheet("color: #e37400;")
            layout.addWidget(warn)
        form = QFormLayout()
        self._password = QLineEdit()
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm = QLineEdit()
        self._confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self._profile = QComboBox()
        for profile, label in _PROFILE_LABELS.items():
            self._profile.addItem(label, profile)
        form.addRow("Nuova password", self._password)
        form.addRow("Conferma", self._confirm)
        form.addRow("Cifratura", self._profile)
        layout.addLayout(form)
        note = QLabel("La password del P12 è verificabile offline: scegline una lunga e casuale.")
        note.setWordWrap(True)
        layout.addWidget(note)
        self._error = QLabel()
        self._error.setStyleSheet("color: #d93025;")
        layout.addWidget(self._error)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._validate)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _validate(self) -> None:
        if not self._password.text():
            self._error.setText("Inserisci la nuova password.")
        elif self._password.text() != self._confirm.text():
            self._error.setText("Le due password non coincidono.")
        else:
            self.accept()

    def new_password(self) -> str:
        return self._password.text()

    def profile(self) -> Pkcs12Profile:
        profile = self._profile.currentData()
        assert isinstance(profile, Pkcs12Profile)
        return profile


def run_rewrite(
    parent: QWidget, source: Path, source_password: str | None, result: InspectionResult
) -> tuple[Path, str] | None:
    """Chiede i dati e salva. Restituisce (file scritto, nuova password), o None se annullato."""
    dialog = _RewriteDialog(parent, source.name, result.protection)
    if dialog.exec() != QDialog.DialogCode.Accepted:
        return None
    new_password = dialog.new_password()
    name, _ = QFileDialog.getSaveFileName(
        parent,
        "Salva il P12 (scegli lo stesso nome per sostituire l'originale)",
        str(source.with_name(source.stem + "-nuovo.p12")),
        "P12 (*.p12 *.pfx)",
    )
    if not name:
        return None
    destination = Path(name)
    try:
        protection = rewrite_pkcs12(
            source, source_password, new_password, dialog.profile(), destination
        )
    except CerToolError as exc:
        QMessageBox.warning(parent, "Impossibile salvare il P12", str(exc))
        return None
    QMessageBox.information(
        parent,
        "P12 salvato",
        f"Salvato in:\n{destination}\n\n{protection_details(protection)}",
    )
    return destination, new_password
