"""Pannello con i dettagli di un certificato. Solo presentazione."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFormLayout, QLabel, QScrollArea, QWidget

from certool.services.models import CertInfo, NameAttribute


def _fmt_date(value: object) -> str:
    return value.strftime("%d/%m/%Y %H:%M:%S UTC")  # type: ignore[attr-defined, no-any-return]


def _fmt_name(attrs: tuple[NameAttribute, ...]) -> str:
    return "\n".join(f"{a.label} = {a.value}" for a in attrs)


class CertDetailView(QScrollArea):
    def __init__(self) -> None:
        super().__init__()
        self.setWidgetResizable(True)
        self._form = QFormLayout()
        body = QWidget()
        body.setLayout(self._form)
        self.setWidget(body)

    def clear(self) -> None:
        while self._form.rowCount():
            self._form.removeRow(0)

    def show_certificate(self, info: CertInfo) -> None:
        self.clear()
        key = info.public_key
        key_text = key.algorithm + (f" {key.size_bits} bit" if key.size_bits else "")
        if key.detail:
            key_text += f" ({key.detail})"
        rows = [
            ("Soggetto", _fmt_name(info.subject_attributes)),
            ("Emittente", _fmt_name(info.issuer_attributes)),
            ("Autofirmato", "Sì" if info.self_signed else "No"),
            ("Numero di serie", info.serial_number_hex),
            ("Versione", info.version),
            ("Valido dal", _fmt_date(info.not_before)),
            ("Valido fino al", _fmt_date(info.not_after)),
            ("Algoritmo di firma", f"{info.signature_algorithm} ({info.signature_algorithm_oid})"),
            ("Chiave pubblica", key_text),
            ("Impronta SHA-1", info.sha1),
            ("Impronta SHA-256", info.sha256),
        ]
        for label, value in rows:
            self.add_row(label, value)
        if info.extensions:
            self.add_section(f"Estensioni ({len(info.extensions)})")
        for ext in info.extensions:
            title = ext.name + (" [critica]" if ext.critical else "")
            if not ext.decoded:
                title += " [dato grezzo]"
            self.add_row(title, "\n".join(ext.values))

    def add_section(self, title: str) -> None:
        header = QLabel(f"<br><b style='font-size: 11pt'>{title}</b>")
        self._form.addRow(header)
        header.show()

    def add_row(self, label: str, value: str) -> None:
        name = QLabel(f"<b>{label}</b>")
        name.setAlignment(Qt.AlignmentFlag.AlignTop)
        text = QLabel(value)
        text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        text.setWordWrap(True)
        self._form.addRow(name, text)
        name.show()  # i widget aggiunti dopo la show() del genitore partono nascosti
        text.show()
