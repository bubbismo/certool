"""Caso d'uso: rapporto di qualificazione (conformità ETSI + percorso + liste di fiducia + revoca).

Nessuna rete qui: l'eventuale risultato della revoca arriva già pronto da
`services/path_revocation.py`, che la usa solo dopo il consenso dell'utente.
"""

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509

from certool.core.pathval import PathReport
from certool.core.qualification import (
    QualificationReport,
    RevocationInput,
    build_report,
    render_html,
    render_text,
)
from certool.infrastructure.files import write_file
from certool.infrastructure.settings import Settings
from certool.services.conformity import config_from_settings, evaluate_certificate
from certool.services.path_revocation import PathRevocationResult
from certool.services.trustlist import lists_signature_note, lookup_issuer


def _subject_label(cert: x509.Certificate) -> str:
    return cert.subject.rfc4514_string() or "(soggetto vuoto)"


def _revocation_input(result: PathRevocationResult) -> RevocationInput:
    lines: list[str] = []
    for link in result.links:
        text = f"Non controllato: {link.skipped}" if link.skipped is not None else link.detail
        lines.append(f"Anello {link.position + 1} ({link.subject}): {text}")
    return RevocationInput(result.overall, result.summary, tuple(lines))


def assemble_qualification(
    cert_der: bytes,
    other_der: Sequence[bytes],
    path: PathReport,
    settings: Settings,
    revocation: PathRevocationResult | None = None,
    now: datetime | None = None,
) -> QualificationReport:
    """Mette insieme i controlli sul certificato `cert_der` (il percorso `path` è già calcolato)."""
    moment = now or datetime.now(UTC)
    conformity = evaluate_certificate(cert_der, config_from_settings(settings), moment)
    issuers = [link.der for link in path.links[1:] if link.der] or list(other_der)
    issuer_report = lookup_issuer(cert_der, issuers, moment)
    cert = x509.load_der_x509_certificate(cert_der)
    return build_report(
        _subject_label(cert),
        conformity,
        path,
        issuer_report.lookup,
        issuer_report.warnings,
        _revocation_input(revocation) if revocation is not None else None,
        moment,
        lists_signature_note(),
    )


def save_qualification(report: QualificationReport, destination: Path) -> None:
    """Salva il rapporto: HTML se l'estensione è .html/.htm, altrimenti testo UTF-8.

    Contiene solo dati pubblici dei certificati; nessun URL contattato né password.
    """
    html = destination.suffix.lower() in (".html", ".htm")
    text = render_html(report) if html else render_text(report)
    write_file(destination, text.encode("utf-8"))


__all__ = [
    "QualificationReport",
    "assemble_qualification",
    "render_text",
    "save_qualification",
]
