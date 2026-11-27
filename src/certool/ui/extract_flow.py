"""Flusso di estrazione: scelta formato/file, protezione della chiave, salvataggio."""

from pathlib import Path

from PySide6.QtWidgets import (
    QCheckBox,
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
from certool.services.extraction import (
    ExtractItem,
    ExtractRequest,
    allowed_formats,
    extract_to_file,
    suggested_name,
)
from certool.services.inspection import InspectionResult
from certool.services.models import OutputFormat

_FILTERS = {
    OutputFormat.PEM: "PEM (*.pem)",
    OutputFormat.DER: "DER (*.der)",
}
_TITLES = {
    ExtractItem.CERTIFICATE: "Salva il certificato",
    ExtractItem.PUBLIC_KEY: "Salva la chiave pubblica",
    ExtractItem.PRIVATE_KEY: "Salva la chiave privata",
    ExtractItem.CHAIN: "Salva la catena CA",
}


class _KeyProtectionDialog(QDialog):
    """Chiede se e con quale password proteggere la chiave privata salvata."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setWindowTitle("Protezione della chiave privata")
        layout = QVBoxLayout(self)
        layout.addWidget(
            QLabel(
                "Stai per salvare la chiave privata su disco.<br>"
                "Consigliato: proteggerla con una password."
            )
        )
        form = QFormLayout()
        self._password = QLineEdit()
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm = QLineEdit()
        self._confirm.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("Password", self._password)
        form.addRow("Conferma", self._confirm)
        layout.addLayout(form)
        self._plain = QCheckBox("Salva senza password (sconsigliato)")
        self._plain.toggled.connect(self._toggle_plain)
        layout.addWidget(self._plain)
        self._error = QLabel()
        self._error.setStyleSheet("color: #d93025;")
        layout.addWidget(self._error)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._validate)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _toggle_plain(self, plain: bool) -> None:
        self._password.setEnabled(not plain)
        self._confirm.setEnabled(not plain)

    def _validate(self) -> None:
        if not self._plain.isChecked():
            if not self._password.text():
                self._error.setText("Inserisci una password, oppure scegli di salvare senza.")
                return
            if self._password.text() != self._confirm.text():
                self._error.setText("Le due password non coincidono.")
                return
        self.accept()

    def chosen_password(self) -> str | None:
        return None if self._plain.isChecked() else self._password.text()


def ask_key_password(parent: QWidget) -> tuple[bool, str | None]:
    """Restituisce (confermato, password). password None = chiave in chiaro."""
    dialog = _KeyProtectionDialog(parent)
    if dialog.exec() != QDialog.DialogCode.Accepted:
        return False, None
    return True, dialog.chosen_password()


def run_extract(
    parent: QWidget,
    source: Path,
    source_password: str | None,
    result: InspectionResult,
    item: ExtractItem,
    cert_index: int,
) -> None:
    formats = allowed_formats(item)
    filters = ";;".join(_FILTERS[f] for f in formats)
    default_fmt = formats[0]
    default_name = suggested_name(result, ExtractRequest(item, default_fmt, cert_index))
    name, selected = QFileDialog.getSaveFileName(parent, _TITLES[item], default_name, filters)
    if not name:
        return
    path = Path(name)
    by_suffix = {f.value.lower(): f for f in formats}
    fmt = by_suffix.get(path.suffix.lstrip(".").lower()) or next(
        (f for f in formats if _FILTERS[f] == selected), default_fmt
    )
    if not path.suffix:
        path = path.with_suffix("." + fmt.value.lower())
    key_password: str | None = None
    if item is ExtractItem.PRIVATE_KEY:
        confirmed, key_password = ask_key_password(parent)
        if not confirmed:
            return
    request = ExtractRequest(item, fmt, cert_index, key_password)
    try:
        extract_to_file(source, source_password, request, path)
    except CerToolError as exc:
        QMessageBox.warning(parent, "Impossibile salvare", str(exc))
        return
    QMessageBox.information(parent, "Salvataggio completato", f"Salvato in:\n{path}")
