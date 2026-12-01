"""Rapporto di qualificazione: mette insieme conformità ETSI, validazione del percorso, liste di
fiducia UE e (se richiesta) revoca in un'unica valutazione leggibile.

Funzioni pure, nessun I/O. Non è una certificazione: è un riepilogo di controlli automatici, con
i limiti dichiarati in fondo al rapporto.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from html import escape

from certool.core.conformity.model import ConformityReport, SubjectKind, Verdict
from certool.core.pathval import PathReport, PathStatus, State
from certool.core.revocation import RevocationStatus
from certool.core.trustlist import Lookup
from certool.core.trustlist import Verdict as TlVerdict

DISCLAIMER = (
    "Questo rapporto è uno strumento di supporto: riassume controlli automatici e non è una "
    "certificazione né una valutazione di conformità ai sensi del Regolamento (UE) 910/2014."
)

LIMITS = (
    "La validazione del percorso non elabora i criteri (policy) di certificazione e usa solo le "
    "ancore di fiducia scelte dall'utente.",
    "I controlli ETSI che richiedono dati esterni (politiche del prestatore, registri, "
    "dispositivi) restano «non verificabili».",
)


class Level(Enum):
    OK = "ok"
    WARNING = "avviso"
    PROBLEM = "problema"
    MISSING = "non eseguito"


class Conclusion(Enum):
    POSITIVE = "esito positivo"
    NEGATIVE = "esito negativo"
    INCOMPLETE = "esito non determinabile"


@dataclass(frozen=True)
class Section:
    title: str
    level: Level
    summary: str
    lines: tuple[str, ...] = ()


@dataclass(frozen=True)
class CrossCheck:
    name: str
    level: Level
    detail: str


@dataclass(frozen=True)
class RevocationInput:
    """Il risultato della verifica di revoca, già ridotto a ciò che serve al rapporto."""

    overall: RevocationStatus | None
    summary: str
    lines: tuple[str, ...] = ()


@dataclass(frozen=True)
class QualificationReport:
    subject: str
    generated_at: datetime
    validation_time: datetime
    sections: tuple[Section, ...]
    cross_checks: tuple[CrossCheck, ...]
    conclusion: Conclusion
    reasons: tuple[str, ...]
    limits: tuple[str, ...] = LIMITS


# --- sezioni ---


def _conformity_section(report: ConformityReport) -> Section:
    fails = report.count(Verdict.FAIL)
    warns = report.count(Verdict.WARN)
    summary = (
        f"{report.count(Verdict.PASS)} conformi, {fails} non conformi, {warns} avvisi, "
        f"{report.count(Verdict.NOT_ASSESSABLE)} non verificabili"
    )
    lines = tuple(
        f"{f.verdict.value.upper()}: {f.title} - {f.found} ({f.requirement})"
        for f in report.findings
        if f.verdict in (Verdict.FAIL, Verdict.WARN)
    )
    level = Level.PROBLEM if fails else Level.WARNING if warns else Level.OK
    return Section("Conformità ai profili ETSI EN 319 412", level, summary, lines)


def _path_section(report: PathReport) -> Section:
    lines: list[str] = []
    for number, link in enumerate(report.links, start=1):
        lines.append(f"{number}. {link.role.value}: {link.subject or '(soggetto vuoto)'}")
        lines += [
            f"   {check.name}: {check.detail}" if check.detail else f"   {check.name}"
            for check in link.checks
            if check.state in (State.FAILED, State.WARNING)
        ]
    lines += [f"Motivo: {p}" for p in report.problems]
    level = {
        PathStatus.VALID: Level.OK,
        PathStatus.INVALID: Level.PROBLEM,
        PathStatus.NO_ANCHOR: Level.WARNING,
    }[report.status]
    return Section("Percorso di certificazione", level, report.status.value, tuple(lines))


def _trust_section(lookup: Lookup | None, warnings: tuple[str, ...]) -> Section:
    title = "Liste di fiducia UE (Trusted List)"
    if lookup is None or lookup.lists_used == 0:
        return Section(title, Level.MISSING, "nessuna lista importata", warnings)
    lines: list[str] = []
    for hit in lookup.hits:
        now = hit.status_at_date.label if hit.status_at_date else "n/d"
        then = hit.status_at_issuance.label if hit.status_at_issuance else "n/d"
        lines.append(
            f"{hit.provider.name} ({hit.list_territory}) - {hit.service.type_label}; "
            f"riconosciuto per {hit.via.value}; stato oggi: {now}; all'emissione: {then}"
        )
    lines += warnings
    level = {
        TlVerdict.QUALIFIED: Level.OK,
        TlVerdict.QUALIFIED_STATUS_LOST: Level.PROBLEM,
        TlVerdict.NOT_QUALIFIED: Level.PROBLEM,
        TlVerdict.NOT_FOUND: Level.WARNING,
    }[lookup.verdict]
    return Section(title, level, lookup.verdict.value, tuple(lines))


def _revocation_section(revocation: RevocationInput | None) -> Section:
    title = "Revoca"
    if revocation is None:
        return Section(title, Level.MISSING, "non controllata (richiede la rete e il tuo consenso)")
    status = revocation.overall
    if status in (RevocationStatus.REVOKED, RevocationStatus.ON_HOLD):
        level = Level.PROBLEM
    elif status is RevocationStatus.GOOD:
        level = Level.OK
    else:
        level = Level.WARNING
    return Section(title, level, revocation.summary, revocation.lines)


# --- controlli incrociati ---

_PURPOSE = {SubjectKind.NATURAL: "firme", SubjectKind.LEGAL: "sigilli"}


def _cross_checks(conformity: ConformityReport, lookup: Lookup | None) -> tuple[CrossCheck, ...]:
    profile = conformity.profile
    found = lookup is not None and lookup.hits
    if lookup is None or lookup.lists_used == 0:
        return (
            CrossCheck(
                "Dichiarazione di qualificato e lista di fiducia",
                Level.MISSING,
                "Senza liste di fiducia non si può confrontare.",
            ),
        )
    checks: list[CrossCheck] = []
    qualified_then = any(h.qualified_at_issuance for h in lookup.hits)
    name = "Dichiarazione di qualificato e lista di fiducia"
    if profile.qualified and qualified_then:
        checks.append(
            CrossCheck(
                name,
                Level.OK,
                "Il certificato dichiara QcCompliance e l'emittente era un servizio "
                "qualificato alla data di emissione.",
            )
        )
    elif profile.qualified:
        checks.append(
            CrossCheck(
                name,
                Level.PROBLEM if found else Level.WARNING,
                "Il certificato dichiara QcCompliance ma l'emittente "
                + (
                    "non risulta servizio qualificato concesso alla data di emissione."
                    if found
                    else "non è nelle liste importate."
                ),
            )
        )
    elif qualified_then:
        checks.append(
            CrossCheck(
                name,
                Level.WARNING,
                "L'emittente era un servizio qualificato ma il certificato non dichiara "
                "QcCompliance: potrebbe non essere un certificato qualificato.",
            )
        )
    else:
        checks.append(CrossCheck(name, Level.OK, "Il certificato non si dichiara qualificato."))
    purpose = _PURPOSE.get(profile.subject)
    name = "Soggetto del certificato e scopo del servizio"
    if purpose is None or not found:
        checks.append(
            CrossCheck(name, Level.MISSING, "Soggetto non determinato o emittente non trovato.")
        )
    else:
        texts = [p for h in lookup.hits for p in h.service.purposes()]
        if not texts:
            checks.append(
                CrossCheck(name, Level.MISSING, "La lista non indica lo scopo del servizio.")
            )
        elif any(purpose in p for p in texts):
            checks.append(
                CrossCheck(
                    name,
                    Level.OK,
                    f"Il servizio copre {purpose} qualificat"
                    + ("e." if purpose == "firme" else "i."),
                )  # fmt: skip
            )
        else:
            checks.append(
                CrossCheck(
                    name,
                    Level.WARNING,
                    f"Soggetto: {profile.subject.value}; scopi del servizio: {'; '.join(texts)}.",
                )
            )
    return tuple(checks)


# --- conclusione ---


def _conclude(
    sections: tuple[Section, ...], cross: tuple[CrossCheck, ...]
) -> tuple[Conclusion, tuple[str, ...]]:
    problems = [f"{s.title}: {s.summary}" for s in sections if s.level is Level.PROBLEM]
    problems += [f"{c.name}: {c.detail}" for c in cross if c.level is Level.PROBLEM]
    if problems:
        return Conclusion.NEGATIVE, tuple(problems)
    open_points = [f"{s.title}: {s.summary}" for s in sections if s.level is Level.MISSING]
    open_points += [
        f"{s.title}: {s.summary}"
        for s in sections
        if s.level is Level.WARNING and s.title.startswith(("Percorso", "Liste", "Revoca"))
    ]
    if open_points:
        return Conclusion.INCOMPLETE, tuple(open_points)
    return Conclusion.POSITIVE, ()


def build_report(
    subject: str,
    conformity: ConformityReport,
    path: PathReport,
    lookup: Lookup | None,
    trust_warnings: tuple[str, ...],
    revocation: RevocationInput | None,
    generated_at: datetime,
    signature_note: str = "",
) -> QualificationReport:
    sections = (
        _conformity_section(conformity),
        _path_section(path),
        _trust_section(lookup, trust_warnings),
        _revocation_section(revocation),
    )
    cross = _cross_checks(conformity, lookup)
    conclusion, reasons = _conclude(sections, cross)
    return QualificationReport(
        subject,
        generated_at,
        path.validation_time,
        sections,
        cross,
        conclusion,
        reasons,
        (signature_note, *LIMITS) if signature_note else LIMITS,
    )


# --- rendering ---

_MARK = {
    Level.OK: "[ok]",
    Level.WARNING: "[avviso]",
    Level.PROBLEM: "[PROBLEMA]",
    Level.MISSING: "[non eseguito]",
}


def render_text(report: QualificationReport) -> str:
    lines = [
        "RAPPORTO DI QUALIFICAZIONE",
        f"Certificato: {report.subject}",
        f"Generato il {report.generated_at:%d/%m/%Y %H:%M UTC}; "
        f"data di validazione {report.validation_time:%d/%m/%Y %H:%M UTC}",
        "",
        f"CONCLUSIONE: {report.conclusion.value.upper()}",
    ]
    lines += [f"  - {r}" for r in report.reasons]
    lines.append("")
    for section in report.sections:
        lines.append(f"{_MARK[section.level]} {section.title}: {section.summary}")
        lines += [f"    {line}" for line in section.lines]
        lines.append("")
    lines.append("Controlli incrociati:")
    for check in report.cross_checks:
        lines.append(f"  {_MARK[check.level]} {check.name}: {check.detail}")
    lines += ["", "Limiti:"]
    lines += [f"  - {limit}" for limit in report.limits]
    lines += ["", DISCLAIMER, ""]
    return "\n".join(lines)


_CSS = (
    "body{font-family:Segoe UI,Arial,sans-serif;max-width:900px;margin:2em auto;color:#222}"
    ".ok{color:#1a7f37}.warning{color:#9a6700}.problem{color:#cf222e}.missing{color:#57606a}"
    "h1{font-size:1.5em}h2{font-size:1.1em;margin-bottom:.2em}ul{margin-top:.2em}"
    ".concl{padding:.6em 1em;border:2px solid;border-radius:6px}"
    ".disc{font-size:.85em;color:#57606a;margin-top:2em}"
)
_CLASS = {
    Level.OK: "ok",
    Level.WARNING: "warning",
    Level.PROBLEM: "problem",
    Level.MISSING: "missing",
}
_CONCL_CLASS = {
    Conclusion.POSITIVE: "ok",
    Conclusion.NEGATIVE: "problem",
    Conclusion.INCOMPLETE: "warning",
}


def render_html(report: QualificationReport) -> str:
    """HTML autonomo (nessuna risorsa esterna, nessuno script); ogni testo è protetto."""
    e = escape
    parts = [
        "<!DOCTYPE html><html lang='it'><head><meta charset='utf-8'>",
        "<title>Rapporto di qualificazione</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>Rapporto di qualificazione</h1>",
        f"<p><b>Certificato:</b> {e(report.subject)}<br>"
        f"Generato il {report.generated_at:%d/%m/%Y %H:%M UTC}; "
        f"data di validazione {report.validation_time:%d/%m/%Y %H:%M UTC}</p>",
        f"<div class='concl {_CONCL_CLASS[report.conclusion]}'><b>Conclusione: "
        f"{e(report.conclusion.value)}</b>",
    ]
    if report.reasons:
        parts.append("<ul>" + "".join(f"<li>{e(r)}</li>" for r in report.reasons) + "</ul>")
    parts.append("</div>")
    for section in report.sections:
        parts.append(
            f"<h2 class='{_CLASS[section.level]}'>{e(section.title)}: {e(section.summary)}</h2>"
        )
        if section.lines:
            parts.append("<ul>" + "".join(f"<li>{e(x)}</li>" for x in section.lines) + "</ul>")
    parts.append("<h2>Controlli incrociati</h2><ul>")
    for check in report.cross_checks:
        parts.append(f"<li class='{_CLASS[check.level]}'>{e(check.name)}: {e(check.detail)}</li>")
    parts.append("</ul><h2>Limiti</h2><ul>")
    parts += [f"<li>{e(limit)}</li>" for limit in report.limits]
    parts.append(f"</ul><p class='disc'>{e(DISCLAIMER)}</p></body></html>")
    return "".join(parts)


__all__ = [
    "DISCLAIMER",
    "Conclusion",
    "CrossCheck",
    "Level",
    "QualificationReport",
    "RevocationInput",
    "Section",
    "build_report",
    "render_html",
    "render_text",
]
