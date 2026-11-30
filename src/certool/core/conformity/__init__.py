"""Verifica di conformità ai profili ETSI EN 319 412 (vedi docs/controlli-etsi.md)."""

from certool.core.conformity.catalog import CATALOG, CATALOG_VERSION
from certool.core.conformity.engine import evaluate
from certool.core.conformity.model import (
    Basis,
    ConformityConfig,
    ConformityReport,
    EditionBasis,
    Finding,
    SubjectKind,
    Verdict,
)

__all__ = [
    "CATALOG",
    "CATALOG_VERSION",
    "Basis",
    "ConformityConfig",
    "ConformityReport",
    "EditionBasis",
    "Finding",
    "SubjectKind",
    "Verdict",
    "evaluate",
]
