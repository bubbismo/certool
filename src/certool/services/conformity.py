"""Caso d'uso: verifica di conformità ETSI EN 319 412 di un certificato aperto."""

import re
from datetime import datetime
from pathlib import Path

from cryptography import x509

from certool.core.conformity import (
    ConformityConfig,
    ConformityReport,
    EditionBasis,
    SubjectKind,
    Verdict,
    evaluate,
)
from certool.core.conformity.model import GROUP_TITLES, POLICY_CLASSES, Finding, Group
from certool.infrastructure.files import write_file
from certool.infrastructure.settings import (
    ETSI_CLASSES,
    ETSI_EDITIONS,
    ETSI_SUBJECTS,
    Settings,
)

__all__ = [
    "GROUP_TITLES",
    "ETSI_EDITIONS",
    "ETSI_SUBJECTS",
    "ConformityConfig",
    "ConformityReport",
    "Finding",
    "Group",
    "Verdict",
    "config_from_settings",
    "edition_description",
    "evaluate_certificate",
    "format_policy_map",
    "parse_policy_map",
    "report_text",
    "save_report",
]

_EDITION = {
    "regolamento": EditionBasis.REGULATION,
    "ultima": EditionBasis.LATEST,
    "entrambe": EditionBasis.BOTH,
}
_SUBJECT = {"auto": None, "natural": SubjectKind.NATURAL, "legal": SubjectKind.LEGAL}
_OID = re.compile(r"\d+(\.\d+)+")


_EDITION_TEXT = {
    EditionBasis.REGULATION: "edizioni richiamate dal Reg. di esecuzione (UE) 2025/1943",
    EditionBasis.LATEST: "ultima edizione ETSI",
    EditionBasis.BOTH: "entrambe, affiancate",
}


def edition_description(config: ConformityConfig) -> str:
    """Come si chiamano, per l'utente, le edizioni scelte."""
    return _EDITION_TEXT[config.edition_basis]


def config_from_settings(settings: Settings) -> ConformityConfig:
    return ConformityConfig(
        edition_basis=_EDITION[settings.etsi_edition],
        expected_qualified=settings.etsi_expected_qualified,
        ca_supports_crl=settings.etsi_ca_crl,
        ca_supports_ocsp=settings.etsi_ca_ocsp,
        subject_override=_SUBJECT[settings.etsi_subject],
        policy_map=tuple(sorted(settings.etsi_policy_map.items())),
        cps_max_revocation_delay_hours=settings.etsi_cps_delay_hours or None,
    )


def evaluate_certificate(
    cert_der: bytes, config: ConformityConfig, now: datetime | None = None
) -> ConformityReport:
    return evaluate(x509.load_der_x509_certificate(cert_der), config, now)


def parse_policy_map(text: str) -> dict[str, str]:
    """Legge la mappa «OID = classe», una per riga. Solleva ValueError con un messaggio chiaro."""
    result: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        oid, sep, cls = (part.strip() for part in line.partition("="))
        if not sep or not _OID.fullmatch(oid):
            raise ValueError(
                f"Riga {number}: scrivi «OID = classe», per esempio 1.2.3.4 = QCP-n-qscd."
            )
        if cls not in ETSI_CLASSES:
            raise ValueError(
                f"Riga {number}: la classe deve essere una tra {', '.join(POLICY_CLASSES)}."
            )
        result[oid] = cls
    return result


def format_policy_map(mapping: dict[str, str]) -> str:
    return "\n".join(f"{oid} = {cls}" for oid, cls in sorted(mapping.items()))


def report_text(report: ConformityReport, *, only_problems: bool = False) -> str:
    """Il rapporto come testo: profilo, riepilogo e un blocco per ogni controllo."""
    profile = report.profile
    lines = [
        "Verifica di conformità ETSI EN 319 412",
        f"Catalogo dei controlli: versione {report.catalog_version}; valutazione del "
        f"{report.evaluated_at:%d/%m/%Y %H:%M UTC}",
        f"Edizioni: {edition_description(report.config)}",
        f"Certificato: {profile.kind.value}; soggetto: {profile.subject.value} "
        f"(affidabilità {profile.confidence}); qualificato: {'sì' if profile.qualified else 'no'}",
        "Esiti: " + ", ".join(f"{v.value} {report.count(v)}" for v in Verdict),
        "",
    ]
    shown = [
        f
        for f in report.findings
        if (f.verdict in (Verdict.FAIL, Verdict.WARN) if only_problems else True)
    ]
    for f in shown:
        lines.append(f"[{f.check_id}] {f.verdict.value.upper()} - {f.title}")
        lines.append(f"    {f.found}")
        lines.append(
            f"    Norma: {f.requirement} ({f.modal.value}; base: {f.basis.value}; "
            f"edizione: {f.edition})"
        )
        if f.eidas:
            lines.append(f"    eIDAS: {f.eidas}")
        for item in f.evidence:
            lines.append(f"    - {item}")
        for source in f.sources:
            lines.append(f"    Fonte: {source.title} ({source.requirement})")
        if f.needs:
            lines.append(f"    Servirebbe: {'; '.join(f.needs)}")
        lines.append("")
    return "\n".join(lines)


def save_report(
    report: ConformityReport, destination: Path, *, only_problems: bool = False
) -> None:
    """Salva il rapporto in testo UTF-8. Contiene solo dati pubblici del certificato."""
    write_file(destination, report_text(report, only_problems=only_problems).encode("utf-8"))
