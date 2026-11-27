"""Flusso di conversione di formato: scelta file, formato di uscita, salvataggio."""

from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QLabel,
    QMessageBox,
    QVBoxLayout,
    QWidget,
)

from certool.services.conversion import (
    Detection,
    convert_file,
    detect_file,
    suggested_name,
)
from certool.services.errors import CerToolError
from certool.services.models import ConvertFormat

_ALL_FILES = "Tutti i file (*.*)"
_FILTERS = {
    ConvertFormat.PEM: "PEM (*.pem)",
    ConvertFormat.DER: "DER (*.der)",
    ConvertFormat.BASE64: "Base64 (*.b64)",
}


class _ConvertDialog(QDialog):
    def __init__(self, parent: QWidget, file_name: str, detection: Detection) -> None:
        super().__init__(parent)
        self.setWindowTitle("Converti formato")
        layout = QVBoxLayout(self)
        contents = "<br>".join(f"• {c}" for c in detection.contents)
        layout.addWidget(
            QLabel(
                f"<b>{file_name}</b><br>"
                f"Formato rilevato: <b>{detection.source_format.value}</b><br>{contents}"
            )
        )
        if detection.has_private_key:
            warn = QLabel(
                "Il file contiene una chiave privata: il risultato avrà lo stesso livello di "
                "protezione dell'originale (cifrata resta cifrata, in chiaro resta in chiaro)."
            )
            warn.setWordWrap(True)
            warn.setStyleSheet("color: #e37400;")
            layout.addWidget(warn)
        layout.addWidget(QLabel("Converti in:"))
        self._combo = QComboBox()
        for fmt in detection.target_formats:
            self._combo.addItem(fmt.value, fmt)
        layout.addWidget(self._combo)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def chosen_format(self) -> ConvertFormat:
        fmt = self._combo.currentData()
        assert isinstance(fmt, ConvertFormat)
        return fmt


def run_convert(parent: QWidget) -> None:
    name, _ = QFileDialog.getOpenFileName(parent, "Scegli il file da convertire", "", _ALL_FILES)
    if not name:
        return
    source = Path(name)
    try:
        detection = detect_file(source)
    except CerToolError as exc:
        QMessageBox.warning(parent, "Impossibile leggere il file", str(exc))
        return
    if not detection.target_formats:
        QMessageBox.information(
            parent,
            "Conversione non disponibile",
            "I file P12/PFX non si convertono in PEM, DER o Base64.",
        )
        return
    dialog = _ConvertDialog(parent, source.name, detection)
    if dialog.exec() != QDialog.DialogCode.Accepted:
        return
    target = dialog.chosen_format()
    out_name, _ = QFileDialog.getSaveFileName(
        parent, "Salva il file convertito", suggested_name(source, target), _FILTERS[target]
    )
    if not out_name:
        return
    try:
        convert_file(source, target, Path(out_name))
    except CerToolError as exc:
        QMessageBox.warning(parent, "Conversione non riuscita", str(exc))
        return
    QMessageBox.information(parent, "Conversione completata", f"Salvato in:\n{out_name}")
