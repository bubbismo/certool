"""Il motore: applica il catalogo a un certificato e produce il rapporto di conformità.

È puro (nessun I/O, nessuna rete): stessi dati in ingresso, stesso rapporto in uscita.
"""

import logging
from datetime import UTC, datetime

from cryptography import x509

from certool.core.conformity.catalog import CATALOG, CATALOG_VERSION
from certool.core.conformity.context import CertContext, build_context
from certool.core.conformity.model import (
    Applies,
    CertKind,
    ConformityConfig,
    ConformityReport,
    EditionBasis,
    Finding,
    Outcome,
    Rule,
    Verdict,
)
from certool.core.conformity.rules import REGISTRY

log = logging.getLogger("certool.core.conformity")


def _not_applicable_reason(rule: Rule, ctx: CertContext) -> str | None:
    if rule.applies is Applies.ALWAYS:
        return None
    if ctx.profile.kind is not CertKind.END_ENTITY:
        return (
            f"Non si applica a un {ctx.profile.kind.value}: la regola riguarda gli utenti finali."
        )
    if rule.applies is Applies.QUALIFIED and not (
        ctx.profile.qualified or ctx.config.expected_qualified
    ):
        return "Il certificato non è qualificato e non è atteso tale: controllo saltato."
    return None


def _outcome(rule: Rule, ctx: CertContext) -> Outcome:
    reason = _not_applicable_reason(rule, ctx)
    if reason is not None:
        return Outcome(Verdict.NOT_APPLICABLE, reason)
    try:
        return REGISTRY[rule.check_id](ctx)
    except Exception as exc:  # noqa: BLE001 - un controllo difettoso non deve fermare gli altri
        log.warning("Controllo %s non riuscito: %s", rule.check_id, type(exc).__name__)
        return Outcome(
            Verdict.NOT_ASSESSABLE,
            f"Il controllo non è riuscito ({type(exc).__name__}): il certificato ha una struttura imprevista.",
        )


def _editions(config: ConformityConfig) -> tuple[str, ...]:
    if config.edition_basis is EditionBasis.B04:
        return ("B04",)
    if config.edition_basis is EditionBasis.LATEST:
        return ("latest",)
    return ("B04", "latest")


_EDITION_LABEL = {"B04": "B04", "latest": "ultima"}


def _for_edition(rule: Rule, outcome: Outcome, edition: str) -> Outcome:
    """Adatta l'esito all'edizione: un requisito che esiste solo nell'ultima non pesa sulla B04."""
    present = rule.in_b04 if edition == "B04" else rule.in_latest
    if present:
        return outcome
    if outcome.verdict in (Verdict.FAIL, Verdict.WARN):
        return Outcome(
            Verdict.INFO,
            f"{outcome.found} (Rilevato, ma il requisito non esiste nell'edizione B04: non è una non conformità.)",
            outcome.evidence,
            outcome.needs,
            outcome.basis,
        )
    return Outcome(Verdict.NOT_APPLICABLE, "Requisito non presente nell'edizione B04.")


def _finding(rule: Rule, outcome: Outcome, edition_label: str, edition_key: str | None) -> Finding:
    basis = outcome.basis or rule.basis
    requirement = "; ".join(ref.text(edition_key) for ref in rule.refs)
    rationale = (
        f"[{rule.check_id}] {outcome.found} {requirement} ({rule.modal.value}): {rule.title}. "
        f"Base: {basis.value}."
    )
    if rule.b04_note:
        rationale += f" Edizione B04: {rule.b04_note}."
    if outcome.needs:
        rationale += f" Servirebbe: {'; '.join(outcome.needs)}."
    return Finding(
        check_id=rule.check_id,
        group=rule.group,
        title=rule.title,
        verdict=outcome.verdict,
        basis=basis,
        modal=rule.modal,
        requirement=requirement,
        edition=edition_label,
        found=outcome.found,
        rationale=rationale,
        eidas=rule.eidas,
        b04_note=rule.b04_note,
        evidence=outcome.evidence,
        needs=outcome.needs,
    )


def _findings_for(rule: Rule, outcome: Outcome, config: ConformityConfig) -> list[Finding]:
    adapted = [(e, _for_edition(rule, outcome, e)) for e in _editions(config)]
    if len(adapted) == 2 and adapted[0][1] == adapted[1][1]:
        return [_finding(rule, adapted[0][1], "B04 e ultima", None)]  # stesso esito: una riga sola
    return [_finding(rule, result, _EDITION_LABEL[e], e) for e, result in adapted]


def evaluate(
    cert: x509.Certificate,
    config: ConformityConfig | None = None,
    now: datetime | None = None,
) -> ConformityReport:
    """Valuta `cert` con tutti i controlli del catalogo."""
    config = config or ConformityConfig()
    now = now or datetime.now(UTC)
    ctx = build_context(cert, config, now)
    findings: list[Finding] = []
    for rule in CATALOG:
        findings.extend(_findings_for(rule, _outcome(rule, ctx), config))
    return ConformityReport(CATALOG_VERSION, now, config, ctx.profile, tuple(findings))
