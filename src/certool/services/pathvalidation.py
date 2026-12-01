"""Caso d'uso: validare il percorso di certificazione di un certificato e gestire le ancore."""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from certool.core.certificate import load_certificates
from certool.core.errors import CerToolError, FormatNotRecognizedError
from certool.core.pathval import PathReport, State, validate_path
from certool.core.pkcs12 import looks_like_pkcs12
from certool.infrastructure import truststore
from certool.infrastructure.files import read_file, write_file
from certool.services.trustlist import lists_signature_note, service_certificates

__all__ = [
    "AnchorInfo",
    "PathReport",
    "State",
    "import_anchors",
    "list_anchors",
    "path_report_text",
    "remove_anchor",
    "save_path_report",
    "validate_certificate",
]


@dataclass(frozen=True)
class AnchorInfo:
    sha256: str  # con i due punti, maiuscolo
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    self_signed: bool
    is_ca: bool


def _sha256(cert: x509.Certificate) -> str:
    return ":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256()))


def _describe(cert: x509.Certificate) -> AnchorInfo:
    try:
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = basic.ca
    except (x509.ExtensionNotFound, ValueError):
        is_ca = False
    return AnchorInfo(
        sha256=_sha256(cert),
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        self_signed=cert.subject == cert.issuer,
        is_ca=is_ca,
    )


def _stored_certificates() -> list[x509.Certificate]:
    result = []
    for data in truststore.read_anchor_files():
        try:
            result.extend(load_certificates(data))
        except CerToolError:
            continue
    return result


def list_anchors() -> tuple[AnchorInfo, ...]:
    return tuple(_describe(c) for c in _stored_certificates())


def import_anchors(path: Path) -> tuple[AnchorInfo, ...]:
    """Importa nell'archivio i certificati del file (solo parte pubblica); restituisce i nuovi.

    Una scelta esplicita dell'utente: è l'unico modo in cui un certificato diventa ancora.
    I P12 non si importano (conterrebbero chiavi private): si usano i certificati in PEM o DER.
    """
    data = read_file(path)
    if looks_like_pkcs12(data):
        raise FormatNotRecognizedError(
            "Un P12 può contenere chiavi private: esporta il certificato della CA in PEM o DER."
        )
    certs = load_certificates(data)
    if not certs:
        raise FormatNotRecognizedError("Il file non contiene certificati.")
    existing = {a.sha256 for a in list_anchors()}
    added = []
    for cert in certs:
        info = _describe(cert)
        if info.sha256 in existing:
            continue
        truststore.store_anchor(info.sha256, cert.public_bytes(serialization.Encoding.PEM))
        existing.add(info.sha256)
        added.append(info)
    return tuple(added)


def remove_anchor(sha256: str) -> bool:
    return truststore.delete_anchor(sha256)


def validate_certificate(
    cert_der: bytes,
    other_der: Sequence[bytes] = (),
    anchor_files: Sequence[Path] = (),
    at: datetime | None = None,
    *,
    use_store: bool = True,
    use_trust_lists: bool = False,
    only_verified_lists: bool = False,
) -> PathReport:
    """Valida il percorso di `cert_der`.

    `other_der` sono gli altri certificati disponibili (di solito quelli del file aperto) e
    servono da possibili intermedie. Le ancore sono quelle dell'archivio (se `use_store`) più i
    certificati dei file `anchor_files`, scelti dall'utente per questa sola verifica.
    """
    target = x509.load_der_x509_certificate(cert_der)
    candidates = [x509.load_der_x509_certificate(d) for d in other_der]
    anchors = _stored_certificates() if use_store else []
    for path in anchor_files:
        anchors.extend(load_certificates(read_file(path)))
    from_lists: tuple[x509.Certificate, ...] = ()
    if use_trust_lists:
        from_lists = service_certificates(at, only_verified=only_verified_lists)
        anchors.extend(from_lists)
    report = validate_path(target, candidates, anchors, at)
    if from_lists:
        note = (
            f"Tra le ancore ci sono {len(from_lists)} certificati di servizi qualificati delle "
            f"liste di fiducia UE importate. {lists_signature_note()}"
        )
        return replace(report, notes=(note, *report.notes))
    return report


# --- rapporto in testo ---

_MARKS = {
    State.OK: "[ok]",
    State.FAILED: "[NON RIUSCITO]",
    State.WARNING: "[avviso]",
    State.INFO: "[info]",
}


def path_report_text(report: PathReport) -> str:
    lines = [
        "Validazione del percorso di certificazione",
        f"Esito: {report.status.value}",
        f"Data della verifica: {report.validation_time:%d/%m/%Y %H:%M UTC}",
        "",
    ]
    for number, link in enumerate(report.links, start=1):
        lines.append(f"{number}. {link.role.value}: {link.subject or '(soggetto vuoto)'}")
        lines.append(f"   Emittente: {link.issuer or '(vuoto)'}")
        lines.append(f"   Numero di serie: {link.serial_hex}; SHA-256: {link.sha256}")
        for check in link.checks:
            detail = f": {check.detail}" if check.detail else ""
            lines.append(f"   {_MARKS[check.state]} {check.name}{detail}")
        lines.append("")
    if report.problems:
        lines.append("Motivi dell'esito negativo:")
        lines += [f"  - {p}" for p in report.problems]
        lines.append("")
    lines.append("Non valutato:")
    lines += [f"  - {n}" for n in report.notes]
    return "\n".join(lines) + "\n"


def save_path_report(report: PathReport, destination: Path) -> None:
    """Salva il rapporto in testo UTF-8: contiene solo dati pubblici dei certificati."""
    write_file(destination, path_report_text(report).encode("utf-8"))
