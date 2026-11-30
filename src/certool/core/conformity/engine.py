"""Il motore: applica il catalogo a un certificato e produce il rapporto di conformità.

È puro (nessun I/O, nessuna rete): stessi dati in ingresso, stesso rapporto in uscita.
"""

import logging
from dataclasses import replace
from datetime import UTC, datetime

from cryptography import x509

from certool.core.conformity import (  # noqa: F401 - registrano i controlli
    rules,
    rules_crypto,
    rules_external,
    rules_names,
    rules_revocation,
    rules_semantics,
)
from certool.core.conformity.catalog import CATALOG, CATALOG_VERSION
from certool.core.conformity.common import REGISTRY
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
from certool.core.conformity.sources import cite, cite_text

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
    if config.edition_basis is EditionBasis.REGULATION:
        return ("reg",)
    if config.edition_basis is EditionBasis.LATEST:
        return ("latest",)
    return ("reg", "latest")


EDITION_LABEL = {"reg": "Reg. 2025/1943", "latest": "ultima ed. ETSI"}
BOTH_LABEL = "Reg. 2025/1943 e ultima ed."


def _for_edition(rule: Rule, outcome: Outcome, edition: str) -> Outcome:
    """Adatta l'esito all'edizione: un requisito solo dell'ultima non pesa sul Regolamento."""
    present = rule.in_reg if edition == "reg" else rule.in_latest
    if present:
        return outcome
    if outcome.verdict in (Verdict.FAIL, Verdict.WARN):
        return Outcome(
            Verdict.INFO,
            f"{outcome.found} (Rilevato, ma il requisito non esiste nell'edizione richiamata dal "
            "Regolamento di esecuzione (UE) 2025/1943: non è una non conformità.)",
            outcome.evidence,
            outcome.needs,
            outcome.basis,
        )
    return Outcome(
        Verdict.NOT_APPLICABLE,
        "Requisito non presente nell'edizione richiamata dal Regolamento di esecuzione (UE) 2025/1943.",
    )


def _finding(rule: Rule, outcome: Outcome, edition_label: str, basis_key: str | None) -> Finding:
    basis = outcome.basis or rule.basis
    requirement = "; ".join(cite_text(ref.standard, ref.ids, basis_key) for ref in rule.refs)
    citations = tuple(cite(ref.standard, ref.ids, basis_key or "latest") for ref in rule.refs)
    rationale = (
        f"[{rule.check_id}] {outcome.found} {requirement} ({rule.modal.value}): {rule.title}. "
        f"Base: {basis.value}."
    )
    if rule.reg_note:
        rationale += f" Edizione richiamata dal Regolamento: {rule.reg_note}."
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
        reg_note=rule.reg_note,
        sources=citations,
        evidence=outcome.evidence,
        needs=outcome.needs,
    )


def _findings_for(rule: Rule, ctx: CertContext, config: ConformityConfig) -> list[Finding]:
    editions = _editions(config)
    shared = None if rule.edition_aware else _outcome(rule, ctx)
    adapted = []
    for edition in editions:
        outcome = shared if shared is not None else _outcome(rule, replace(ctx, edition=edition))
        adapted.append((edition, _for_edition(rule, outcome, edition)))
    if len(adapted) == 2 and adapted[0][1] == adapted[1][1]:
        return [_finding(rule, adapted[0][1], BOTH_LABEL, None)]  # stesso esito: una riga sola
    return [_finding(rule, result, EDITION_LABEL[e], e) for e, result in adapted]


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
        findings.extend(_findings_for(rule, ctx, config))
    return ConformityReport(CATALOG_VERSION, now, config, ctx.profile, tuple(findings))
