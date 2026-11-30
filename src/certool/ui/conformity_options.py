"""Finestra delle opzioni della verifica di conformità ETSI."""

from dataclasses import replace

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFormLayout,
    QLabel,
    QPlainTextEdit,
    QVBoxLayout,
    QWidget,
)

from certool.services.conformity import (
    ETSI_EDITIONS,
    ETSI_SUBJECTS,
    format_policy_map,
    parse_policy_map,
)
from certool.services.settings import Settings

_EDITION_LABELS = {
    "regolamento": "Edizioni richiamate dal Reg. di esecuzione (UE) 2025/1943",
    "ultima": "Ultima edizione ETSI (stato dell'arte)",
    "entrambe": "Entrambe, affiancate",
}
_SUBJECT_LABELS = {
    "auto": "Rilevamento automatico",
    "natural": "Persona fisica (firma)",
    "legal": "Persona giuridica (sigillo)",
}


class ConformityOptionsDialog(QDialog):
    def __init__(self, parent: QWidget, settings: Settings) -> None:
        super().__init__(parent)
        self.setWindowTitle("Opzioni di conformità ETSI")
        self.setMinimumWidth(520)
        self._settings = settings
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.edition = QComboBox()
        for key in ETSI_EDITIONS:
            self.edition.addItem(_EDITION_LABELS[key], key)
        self.edition.setCurrentIndex(ETSI_EDITIONS.index(settings.etsi_edition))
        form.addRow("Edizioni delle norme", self.edition)
        self.subject = QComboBox()
        for key in ETSI_SUBJECTS:
            self.subject.addItem(_SUBJECT_LABELS[key], key)
        self.subject.setCurrentIndex(ETSI_SUBJECTS.index(settings.etsi_subject))
        form.addRow("Tipo di soggetto", self.subject)
        self.qualified = QCheckBox(
            "Il certificato è atteso qualificato (controlla QCStatements e policy)"
        )
        self.qualified.setChecked(settings.etsi_expected_qualified)
        form.addRow(self.qualified)
        self.crl = QCheckBox(
            "La CA offre le CRL (il certificato deve avere i punti di distribuzione)"
        )
        self.crl.setChecked(settings.etsi_ca_crl)
        form.addRow(self.crl)
        self.ocsp = QCheckBox("La CA offre l'OCSP (il certificato deve avere l'indirizzo nell'AIA)")
        self.ocsp.setChecked(settings.etsi_ca_ocsp)
        form.addRow(self.ocsp)
        self.cps_delay = QDoubleSpinBox()
        self.cps_delay.setRange(0, 168)
        self.cps_delay.setDecimals(1)
        self.cps_delay.setSingleStep(0.5)
        self.cps_delay.setSuffix(" ore")
        self.cps_delay.setSpecialValueText("non indicato")
        self.cps_delay.setValue(settings.etsi_cps_delay_hours)
        form.addRow("Ritardo massimo di revoca del CPS", self.cps_delay)
        layout.addLayout(form)
        layout.addWidget(
            QLabel(
                "Policy del tuo TSP: per ricondurre un OID a una classe ETSI scrivi una riga "
                "per OID, "
                "per esempio «1.3.6.1.4.1.99999.1.1 = QCP-n-qscd». Classi: QCP-n, QCP-l, "
                "QCP-n-qscd, QCP-l-qscd."
            )
        )
        self.policy_map = QPlainTextEdit(format_policy_map(settings.etsi_policy_map))
        self.policy_map.setFixedHeight(90)
        layout.addWidget(self.policy_map)
        self.error = QLabel()
        self.error.setStyleSheet("color: #d93025;")
        self.error.setWordWrap(True)
        layout.addWidget(self.error)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def result_settings(self) -> Settings:
        return self._settings

    def _accept(self) -> None:
        try:
            mapping = parse_policy_map(self.policy_map.toPlainText())
        except ValueError as exc:
            self.error.setText(str(exc))
            return
        self._settings = replace(
            self._settings,
            etsi_edition=str(self.edition.currentData()),
            etsi_subject=str(self.subject.currentData()),
            etsi_expected_qualified=self.qualified.isChecked(),
            etsi_ca_crl=self.crl.isChecked(),
            etsi_ca_ocsp=self.ocsp.isChecked(),
            etsi_policy_map=mapping,
            etsi_cps_delay_hours=float(self.cps_delay.value()),
        )
        self.accept()
