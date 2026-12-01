"""Pannello con i dettagli di un certificato. Solo presentazione."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFormLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from certool.services.models import (
    CertInfo,
    CrlInfo,
    CsrInfo,
    ExpiryInfo,
    ExpiryStatus,
    ExtensionInfo,
    Freshness,
    KeyInfo,
    NameAttribute,
    OcspInfo,
    TimestampInfo,
)
from certool.ui.cert_header import CertHeader


def _fmt_date(value: object) -> str:
    return value.strftime("%d/%m/%Y %H:%M:%S UTC")  # type: ignore[attr-defined, no-any-return]


STATUS_COLORS = {
    ExpiryStatus.VALID: "#1e8e3e",
    ExpiryStatus.EXPIRING: "#e37400",
    ExpiryStatus.EXPIRED: "#d93025",
    ExpiryStatus.NOT_YET_VALID: "#d93025",
}


def expiry_text(expiry: ExpiryInfo) -> str:
    days = expiry.days_remaining
    if expiry.status is ExpiryStatus.NOT_YET_VALID:
        return "Non ancora valido"
    if expiry.status is ExpiryStatus.EXPIRED:
        return "Scaduto da " + ("meno di un giorno" if days == -1 else f"{-days} giorni")
    if days == 0:
        return "Scade entro 24 ore"
    return f"Scade tra {days} giorni" if days != 1 else "Scade tra 1 giorno"


def expiry_color(expiry: ExpiryInfo) -> str:
    return STATUS_COLORS[expiry.status]


def _key_text(key: KeyInfo) -> str:
    text = key.algorithm + (f" {key.size_bits} bit" if key.size_bits else "")
    return text + (f" ({key.detail})" if key.detail else "")


def _common_name(attrs: tuple[NameAttribute, ...]) -> str | None:
    return next((a.value for a in attrs if a.label == "commonName"), None)


def _fmt_name(attrs: tuple[NameAttribute, ...]) -> str:
    return "\n".join(f"{a.label} = {a.value}" for a in attrs)


class CertDetailView(QScrollArea):
    def __init__(self) -> None:
        super().__init__()
        self.setWidgetResizable(True)
        self.header = CertHeader()
        self._form = QFormLayout()
        self._form.setContentsMargins(18, 8, 18, 12)
        self._form.setVerticalSpacing(7)
        self._form.setHorizontalSpacing(18)
        form_widget = QWidget()
        form_widget.setLayout(self._form)
        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.header)
        layout.addWidget(form_widget)
        layout.addStretch()
        self.setWidget(body)

    def clear(self) -> None:
        self.header.clear()
        while self._form.rowCount():
            self._form.removeRow(0)

    def show_certificate(
        self, info: CertInfo, expiry: ExpiryInfo, chain_text: str | None = None
    ) -> None:
        self.clear()
        key_text = _key_text(info.public_key)
        self.header.show_card(
            _common_name(info.subject_attributes) or info.subject,
            "Certificato autofirmato"
            if info.self_signed
            else "Emesso da " + (_common_name(info.issuer_attributes) or info.issuer),
            [
                (expiry_text(expiry), expiry_color(expiry)),
                (key_text, None),
            ],
        )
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
        self.add_row("Scadenza", expiry_text(expiry), color=expiry_color(expiry), bold=True)
        if chain_text:
            self.add_row("Catena", chain_text)
        self._add_extensions(info.extensions, "Estensioni")

    def show_csr(self, info: CsrInfo) -> None:
        self.clear()
        rows = [
            ("Soggetto", _fmt_name(info.subject_attributes)),
            ("Chiave pubblica", _key_text(info.public_key)),
            ("Algoritmo di firma", f"{info.signature_algorithm} ({info.signature_algorithm_oid})"),
            ("Impronta SHA-256", info.sha256),
        ]
        for label, value in rows:
            self.add_row(label, value)
        if info.signature_valid:
            self.add_row("Firma della richiesta", "Valida ✔", color="#1e8e3e", bold=True)
        else:
            self.add_row("Firma della richiesta", "NON valida ✘", color="#d93025", bold=True)
        for name, value in info.other_attributes:
            self.add_row(f"Attributo {name}", value)
        self._add_extensions(info.extensions, "Estensioni richieste")

    def show_crl(self, info: CrlInfo, signature_text: str, signature_color: str | None) -> None:
        self.clear()
        kind = "Differenziale (delta)" if info.is_delta else "Completa"
        if info.is_delta and info.base_crl_number is not None:
            kind += f", si appoggia alla CRL di base n. {info.base_crl_number}"
        rows = [
            ("Emittente", _fmt_name(info.issuer_attributes)),
            ("Tipo", kind),
            (
                "Numero della CRL",
                str(info.crl_number) if info.crl_number is not None else "non indicato",
            ),
            ("Versione", info.version),
            ("Data di emissione", _fmt_date(info.this_update)),
            (
                "Prossimo aggiornamento",
                _fmt_date(info.next_update) if info.next_update else "non indicato",
            ),
            ("Certificati revocati", str(info.revoked_count)),
            ("Algoritmo di firma", f"{info.signature_algorithm} ({info.signature_algorithm_oid})"),
            ("Impronta SHA-1", info.sha1),
            ("Impronta SHA-256", info.sha256),
        ]
        for label, value in rows:
            self.add_row(label, value)
        if info.freshness is Freshness.EXPIRED:
            self.add_row(
                "Validità",
                "SCADUTA: il prossimo aggiornamento è già passato",
                color="#d93025",
                bold=True,
            )
        elif info.freshness is Freshness.NO_NEXT_UPDATE:
            self.add_row("Validità", "senza data di scadenza (nessun «prossimo aggiornamento»)")
        else:
            self.add_row("Validità", "in corso", color="#1e8e3e", bold=True)
        self.add_row(
            "Firma della CRL", signature_text, color=signature_color, bold=bool(signature_color)
        )
        self._add_extensions(info.extensions, "Estensioni")

    def show_ocsp(self, info: OcspInfo, signature_text: str, signature_color: str | None) -> None:
        self.clear()
        self.add_row("Esito della richiesta", info.status_text)
        if not info.successful:
            self.add_row(
                "Nota",
                "Il server non ha dato una risposta sullo stato di un certificato: "
                "non c'è altro da mostrare.",
            )
            self.add_row("Impronta SHA-256", info.sha256)
            return
        if info.produced_at is not None:
            self.add_row("Prodotta il", _fmt_date(info.produced_at))
        self.add_row("Risponditore", info.responder)
        for number, single in enumerate(info.singles, start=1):
            title = f"Certificato {number}" if len(info.singles) > 1 else "Certificato"
            self.add_section(f"{title}: {single.serial_hex}")
            color = {"valido": "#1e8e3e", "revocato": "#d93025"}.get(single.status.value, "#e37400")
            self.add_row("Stato", single.status.value.upper(), color=color, bold=True)
            if single.revocation_time is not None:
                self.add_row("Revocato il", _fmt_date(single.revocation_time))
            if single.reason:
                self.add_row("Motivo", single.reason)
            self.add_row("Valida dal", _fmt_date(single.this_update))
            self.add_row(
                "Valida fino al",
                _fmt_date(single.next_update) if single.next_update else "non indicato",
            )
            self.add_row("Hash dell'emittente", f"{single.hash_algorithm}")
        if info.freshness is Freshness.EXPIRED:
            self.add_row(
                "Validità",
                "SCADUTA: il periodo di validità è terminato",
                color="#d93025",
                bold=True,
            )
        self.add_section("Risposta")
        self.add_row(
            "Algoritmo di firma", f"{info.signature_algorithm} ({info.signature_algorithm_oid})"
        )
        if info.nonce:
            self.add_row("Nonce", info.nonce)
        if info.certificates:
            self.add_row("Certificati inclusi", "\n".join(info.certificates))
        self.add_row("Impronta SHA-256", info.sha256)
        self.add_row(
            "Firma della risposta",
            signature_text,
            color=signature_color,
            bold=bool(signature_color),
        )
        self._add_extensions(info.extensions, "Estensioni")

    def show_timestamp(
        self, info: TimestampInfo, imprint_text: str, imprint_color: str | None
    ) -> None:
        self.clear()
        if info.is_response:
            granted = info.status in ("granted", "granted_with_mods")
            self.add_row(
                "Esito della richiesta",
                (info.status_text or "")[:1].upper() + (info.status_text or "")[1:],
                color="#1e8e3e" if granted else "#d93025",
                bold=True,
            )
            for message in info.status_messages:
                self.add_row("Messaggio della TSA", message)
            if info.fail_info:
                self.add_row("Motivo del rifiuto", ", ".join(info.fail_info))
        if not info.has_token:
            self.add_row("Nota", "La risposta non contiene una marca temporale.")
            self.add_row("Impronta SHA-256 del file", info.sha256)
            self._add_checks(info)
            return
        if info.gen_time is not None:
            self.add_row("Data e ora della marca", _fmt_date(info.gen_time), bold=True)
        if info.accuracy:
            self.add_row("Precisione", info.accuracy)
        rows = [
            ("Nome della TSA", info.tsa or "non indicato"),
            ("Certificato della TSA", info.signer or "non trovato nella marca"),
            ("Policy della TSA", info.policy),
            ("Numero di serie", info.serial_hex),
            ("Impronta marcata", f"{info.hash_algorithm}: {info.imprint}"),
            ("Algoritmo di firma", f"{info.signature_algorithm} con {info.digest_algorithm}"),
        ]
        for label, value in rows:
            self.add_row(label, value)
        if info.nonce:
            self.add_row("Nonce", info.nonce)
        self.add_row("Impronta SHA-256 del file", info.sha256)
        self._add_checks(info)
        self.add_section("Confronto con un file")
        self.add_row(
            "Impronta del file", imprint_text, color=imprint_color, bold=bool(imprint_color)
        )

    def _add_checks(self, info: TimestampInfo) -> None:
        if not info.checks:
            return
        self.add_section("Controlli")
        marks = {
            "ok": ("✔", "#1e8e3e"),
            "non riuscito": ("✘", "#d93025"),
            "avviso": ("⚠", "#e37400"),
            "non eseguito": ("○", None),
        }
        for check in info.checks:
            mark, color = marks[check.result.value]
            text = f"{mark} {check.detail}" if check.detail else mark
            self.add_row(check.name, text, color=color, bold=color is not None)

    def _add_extensions(self, extensions: tuple[ExtensionInfo, ...], heading: str) -> None:
        if extensions:
            self.add_section(f"{heading} ({len(extensions)})")
        for ext in extensions:
            title = ext.name + (" [critica]" if ext.critical else "")
            if not ext.decoded:
                title += " [sconosciuta]"
            self.add_row(title, "\n".join(ext.values))

    def add_section(self, title: str) -> None:
        header = QLabel(f"<br><b style='font-size: 11pt'>{title}</b>")
        self._form.addRow(header)
        header.show()

    def add_row(
        self, label: str, value: str, *, color: str | None = None, bold: bool = False
    ) -> None:
        name = QLabel(f"<b>{label}</b>")
        name.setAlignment(Qt.AlignmentFlag.AlignTop)
        text = QLabel(value)
        text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        text.setWordWrap(True)
        if color:
            text.setStyleSheet(f"color: {color}; font-weight: {'bold' if bold else 'normal'};")
        self._form.addRow(name, text)
        name.show()  # i widget aggiunti dopo la show() del genitore partono nascosti
        text.show()
