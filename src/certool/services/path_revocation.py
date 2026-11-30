"""Caso d'uso: verifica della revoca di tutti i certificati di un percorso, con un solo consenso.

Come per un singolo certificato (services/revocation.py), l'interfaccia costruisce prima un
*piano* con tutti gli indirizzi che verrebbero contattati, lo mostra e solo dopo la conferma
dell'utente chiama `check_path_revocation`. Per ogni anello si contattano solo gli indirizzi
scritti nel certificato di quell'anello. L'ancora di fiducia non si controlla.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography import x509

from certool.core.errors import CerToolError
from certool.core.pathval import PathReport, Role
from certool.core.revocation import RevocationStatus, revocation_urls
from certool.infrastructure.files import write_file
from certool.services.revocation import (
    CrlOutcome,
    OcspOutcome,
    RevocationMethod,
    allowed_urls,
    crl_for_certificate,
    ocsp_for_certificate,
)

__all__ = [
    "LinkPlan",
    "LinkRevocation",
    "PathRevocationMode",
    "PathRevocationPlan",
    "PathRevocationResult",
    "check_path_revocation",
    "plan_path_revocation",
    "revocation_text",
    "save_revocation_text",
]

_ANCHOR_SKIP = "Ancora di fiducia: ti fidi di essa per scelta, non se ne verifica la revoca."
_NO_ISSUER_SKIP = "Manca il certificato dell'emittente nel percorso: nessuna richiesta possibile."
_DEFINITIVE = (RevocationStatus.GOOD, RevocationStatus.REVOKED, RevocationStatus.ON_HOLD)


class PathRevocationMode(Enum):
    OCSP_THEN_CRL = "OCSP, e la CRL se l'OCSP non dà una risposta utilizzabile"
    OCSP_ONLY = "Solo OCSP"
    CRL_ONLY = "Solo CRL"


@dataclass(frozen=True)
class LinkPlan:
    """Cosa verrebbe contattato per un anello del percorso."""

    position: int  # 0 = certificato finale
    subject: str
    crl_urls: tuple[str, ...] = ()
    ocsp_urls: tuple[str, ...] = ()
    unsupported_urls: tuple[str, ...] = ()  # nel certificato ma non contattabili (es. ldap://)
    skip_reason: str | None = None  # perché questo anello non si controlla

    def targets(self, mode: PathRevocationMode) -> list[tuple[RevocationMethod, str]]:
        """Gli indirizzi che `mode` farebbe contattare, nell'ordine in cui si tentano."""
        result: list[tuple[RevocationMethod, str]] = []
        if self.skip_reason is not None:
            return result
        if mode is not PathRevocationMode.CRL_ONLY:
            result += [(RevocationMethod.OCSP, u) for u in self.ocsp_urls]
        if mode is not PathRevocationMode.OCSP_ONLY:
            result += [(RevocationMethod.CRL, u) for u in self.crl_urls]
        return result


@dataclass(frozen=True)
class PathRevocationPlan:
    mode: PathRevocationMode
    links: tuple[LinkPlan, ...]

    @property
    def targets(self) -> tuple[tuple[LinkPlan, RevocationMethod, str], ...]:
        return tuple((p, m, u) for p in self.links for m, u in p.targets(self.mode))

    @property
    def can_check(self) -> bool:
        return bool(self.targets)

    @property
    def distinct_urls(self) -> tuple[str, ...]:
        """Ogni indirizzo una sola volta, nell'ordine in cui compare."""
        return tuple(dict.fromkeys(u for _, _, u in self.targets))


@dataclass(frozen=True)
class LinkRevocation:
    position: int
    subject: str
    status: RevocationStatus | None  # None: non si è ottenuta nessuna risposta
    method: RevocationMethod | None = None
    url: str = ""
    detail: str = ""
    notes: tuple[str, ...] = ()
    skipped: str | None = None
    outcome: CrlOutcome | OcspOutcome | None = None


@dataclass(frozen=True)
class PathRevocationResult:
    links: tuple[LinkRevocation, ...]

    @property
    def checked(self) -> tuple[LinkRevocation, ...]:
        return tuple(link for link in self.links if link.skipped is None)

    @property
    def overall(self) -> RevocationStatus | None:
        """Lo stato peggiore: revocato, sospeso, non determinabile (None: niente controllato)."""
        checked = self.checked
        if not checked:
            return None
        statuses = [link.status for link in checked]
        for wanted in (RevocationStatus.REVOKED, RevocationStatus.ON_HOLD):
            if wanted in statuses:
                return wanted
        if any(s is None or s is RevocationStatus.UNKNOWN for s in statuses):
            return RevocationStatus.UNKNOWN
        return RevocationStatus.GOOD

    @property
    def summary(self) -> str:
        checked = self.checked
        skipped = len(self.links) - len(checked)
        overall = self.overall
        suffix = f" ({skipped} anelli non controllati)" if skipped else ""
        if overall is None:
            return "Nessun anello è stato controllato." + suffix
        if overall is RevocationStatus.REVOKED:
            return "Almeno un certificato del percorso è REVOCATO." + suffix
        if overall is RevocationStatus.ON_HOLD:
            return "Almeno un certificato del percorso è SOSPESO." + suffix
        if overall is RevocationStatus.UNKNOWN:
            undetermined = sum(
                1 for c in checked if c.status is None or c.status is RevocationStatus.UNKNOWN
            )
            return f"Stato non determinabile per {undetermined} anelli su {len(checked)}." + suffix
        return f"Nessuno dei {len(checked)} certificati controllati risulta revocato." + suffix


# --- piano (senza rete) ---


def _label(cert: x509.Certificate) -> str:
    names = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    return str(names[0].value) if names else cert.subject.rfc4514_string() or "(soggetto vuoto)"


def plan_path_revocation(report: PathReport, mode: PathRevocationMode) -> PathRevocationPlan:
    """Raccoglie gli indirizzi di ogni anello SENZA usare la rete."""
    links = report.links
    plans: list[LinkPlan] = []
    for position, link in enumerate(links):
        if link.role is Role.ANCHOR:
            plans.append(
                LinkPlan(
                    position,
                    link.subject,
                    skip_reason=_ANCHOR_SKIP,
                )
            )
            continue
        if position + 1 >= len(links) or not link.der:
            plans.append(
                LinkPlan(
                    position,
                    link.subject,
                    skip_reason=_NO_ISSUER_SKIP,
                )
            )
            continue
        cert = x509.load_der_x509_certificate(link.der)
        urls = revocation_urls(cert)
        plan = LinkPlan(position, _label(cert), urls.crl, urls.ocsp, urls.unsupported)
        if not plan.targets(mode):
            reason = (
                "Il certificato non indica indirizzi (http/https) utilizzabili per questo metodo."
            )
            plan = LinkPlan(position, plan.subject, urls.crl, urls.ocsp, urls.unsupported, reason)
        plans.append(plan)
    return PathRevocationPlan(mode, tuple(plans))


# --- esecuzione (con la rete) ---


def _date(value: datetime | None) -> str:
    return f"{value:%d/%m/%Y %H:%M} UTC" if value else "data non indicata"


def _describe(
    outcome: CrlOutcome | OcspOutcome, method: RevocationMethod
) -> tuple[RevocationStatus, str, tuple[str, ...]]:
    check = outcome.check
    status = check.status
    entry = check.entry
    how = "CRL" if method is RevocationMethod.CRL else "OCSP"
    if status is RevocationStatus.GOOD:
        issued = check.this_update if isinstance(outcome, CrlOutcome) else check.produced_at  # type: ignore[union-attr]
        detail = f"Non risulta revocato ({how}, dati del {_date(issued)})."
    elif status in (RevocationStatus.REVOKED, RevocationStatus.ON_HOLD):
        word = "REVOCATO" if status is RevocationStatus.REVOKED else "SOSPESO"
        when = f" il {_date(entry.date)}" if entry else ""
        why = f", motivo: {entry.reason}" if entry and entry.reason else ""
        detail = f"{word}{when}{why} ({how})."
    else:
        first = check.warnings[0] if check.warnings else "la risposta non permette di stabilirlo"
        detail = f"Non determinabile ({how}): {first}"
    return status, detail, tuple(check.warnings)


def _try(
    method: RevocationMethod,
    cert: x509.Certificate,
    issuer: x509.Certificate,
    planned: Sequence[str],
    kwargs: dict[str, Any],
) -> tuple[CrlOutcome | OcspOutcome | None, str | None, str]:
    """(esito, errore, URL usato). Solo gli URL scritti nel certificato."""
    urls = allowed_urls(cert, method, planned)
    if not urls:
        return None, None, ""
    try:
        if method is RevocationMethod.OCSP:
            outcome: CrlOutcome | OcspOutcome = ocsp_for_certificate(cert, issuer, urls, **kwargs)
        else:
            outcome = crl_for_certificate(cert, issuer, urls, **kwargs)
    except CerToolError as exc:
        return None, str(exc), ""
    return outcome, None, outcome.url


def _check_link(
    plan: LinkPlan,
    cert: x509.Certificate,
    issuer: x509.Certificate,
    mode: PathRevocationMode,
    kwargs: dict[str, Any],
) -> LinkRevocation:
    notes: list[str] = []
    order = []
    if mode is not PathRevocationMode.CRL_ONLY and plan.ocsp_urls:
        order.append((RevocationMethod.OCSP, plan.ocsp_urls))
    if mode is not PathRevocationMode.OCSP_ONLY and plan.crl_urls:
        order.append((RevocationMethod.CRL, plan.crl_urls))
    last: LinkRevocation | None = None
    for method, planned in order:
        outcome, error, url = _try(method, cert, issuer, planned, kwargs)
        how = method.value
        if outcome is None:
            notes.append(f"{how}: {error or 'nessun indirizzo utilizzabile'}")
            continue
        status, detail, warnings = _describe(outcome, method)
        result = LinkRevocation(
            plan.position,
            plan.subject,
            status,
            method,
            url,
            detail,
            (*notes, *warnings),
            None,
            outcome,
        )
        if status in _DEFINITIVE:
            return result
        notes.append(f"{how}: {detail}")
        last = result
    if last is not None:
        return LinkRevocation(
            plan.position, plan.subject, last.status, last.method, last.url, last.detail,
            tuple(notes), None, last.outcome,
        )  # fmt: skip
    first_error = notes[0] if notes else "nessuna risposta"
    return LinkRevocation(
        plan.position, plan.subject, None, None, "", f"Nessuna risposta. {first_error}",
        tuple(notes),
    )  # fmt: skip


def check_path_revocation(
    report: PathReport,
    plan: PathRevocationPlan,
    *,
    fetch: Any = None,
    now: datetime | None = None,
) -> PathRevocationResult:
    """Controlla la revoca di ogni anello del piano. USA LA RETE.

    Da chiamare solo dopo la conferma dell'utente sul `plan`. Per ogni anello contatta solo gli
    indirizzi del piano che sono davvero scritti nel suo certificato. Un errore su un anello
    non ferma gli altri.
    """
    kwargs: dict[str, Any] = {"now": now}
    if fetch is not None:
        kwargs["fetch"] = fetch
    results: list[LinkRevocation] = []
    for link_plan in plan.links:
        if link_plan.skip_reason is not None or not link_plan.targets(plan.mode):
            results.append(
                LinkRevocation(
                    link_plan.position,
                    link_plan.subject,
                    None,
                    skipped=link_plan.skip_reason or "Nessun indirizzo da contattare.",
                )
            )
            continue
        link = report.links[link_plan.position]
        cert = x509.load_der_x509_certificate(link.der)
        issuer = x509.load_der_x509_certificate(report.links[link_plan.position + 1].der)
        results.append(_check_link(link_plan, cert, issuer, plan.mode, kwargs))
    return PathRevocationResult(tuple(results))


def revocation_text(result: PathRevocationResult, mode: PathRevocationMode) -> str:
    """Il risultato come testo, un anello per blocco. Non contiene URL né dati privati."""
    lines = [
        "Verifica della revoca lungo il percorso di certificazione",
        f"Metodo: {mode.value}",
        result.summary,
        "",
    ]
    for link in result.links:
        lines.append(f"Anello {link.position + 1}: {link.subject}")
        if link.skipped is not None:
            lines.append(f"  Non controllato: {link.skipped}")
        else:
            lines.append(f"  {link.detail}")
            lines += [f"  - {note}" for note in link.notes]
        lines.append("")
    return "\n".join(lines)


def save_revocation_text(
    result: PathRevocationResult, mode: PathRevocationMode, destination: Path
) -> None:
    """Salva l'esito come testo UTF-8 (solo dati pubblici dei certificati)."""
    write_file(destination, revocation_text(result, mode).encode("utf-8"))
