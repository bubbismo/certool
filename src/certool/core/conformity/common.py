"""Registro dei controlli e scorciatoie per costruire gli esiti (condivisi dai moduli di regole)."""

from collections.abc import Callable

from certool.core.conformity.context import CertContext
from certool.core.conformity.model import Basis, Outcome, Verdict
from certool.core.oids import oid_text

Check = Callable[[CertContext], Outcome]
REGISTRY: dict[str, Check] = {}


def check(check_id: str) -> Callable[[Check], Check]:
    """Lega una funzione di controllo all'identificativo del catalogo."""

    def register(function: Check) -> Check:
        REGISTRY[check_id] = function
        return function

    return register


def passed(found: str, *evidence: str) -> Outcome:
    return Outcome(Verdict.PASS, found, evidence)


def failed(found: str, *evidence: str, basis: Basis | None = None) -> Outcome:
    return Outcome(Verdict.FAIL, found, evidence, basis=basis)


def warned(found: str, *evidence: str, basis: Basis | None = None) -> Outcome:
    return Outcome(Verdict.WARN, found, evidence, basis=basis)


def informed(found: str, *evidence: str) -> Outcome:
    return Outcome(Verdict.INFO, found, evidence)


def not_applicable(reason: str) -> Outcome:
    return Outcome(Verdict.NOT_APPLICABLE, reason)


def unassessable(found: str, *needs: str) -> Outcome:
    return Outcome(Verdict.NOT_ASSESSABLE, found, needs=needs)


def names(oids: list[str]) -> str:
    return ", ".join(oid_text(o) for o in oids)
