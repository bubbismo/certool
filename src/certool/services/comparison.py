"""Caso d'uso: confrontare due certificati campo per campo."""

from dataclasses import dataclass
from pathlib import Path

from certool.core.diff import (
    DiffCounts,
    DiffNode,
    compare_trees,
    count_differences,
    render_diff_text,
)
from certool.core.models import DetailNode
from certool.infrastructure.files import write_file
from certool.services.inspection import InspectionResult, inspect_file


@dataclass(frozen=True)
class CompareEntry:
    """Un certificato tra quelli confrontabili: nome da mostrare e albero dei campi."""

    name: str
    details: tuple[DetailNode, ...]


@dataclass(frozen=True)
class CompareSource:
    """Un file con i suoi certificati. Non contiene mai chiavi private."""

    file_name: str
    entries: tuple[CompareEntry, ...]


@dataclass(frozen=True)
class Comparison:
    name_a: str
    name_b: str
    nodes: tuple[DiffNode, ...]
    counts: DiffCounts

    @property
    def identical(self) -> bool:
        return self.counts.differences == 0


def source_from_inspection(result: InspectionResult) -> CompareSource:
    entries = []
    for info, tree in zip(result.certificates, result.details, strict=True):
        cn = next((a.value for a in info.subject_attributes if a.label == "commonName"), None)
        entries.append(CompareEntry(cn or info.subject, tree))
    return CompareSource(result.file_name, tuple(entries))


def load_source(path: Path, password: str | None = None) -> CompareSource:
    """Apre un file con certificati. Per i P12 protetti vale quanto detto per `inspect_file`."""
    return source_from_inspection(inspect_file(path, password))


def compare(
    name_a: str, details_a: tuple[DetailNode, ...], name_b: str, details_b: tuple[DetailNode, ...]
) -> Comparison:
    nodes = compare_trees(details_a, details_b)
    return Comparison(name_a, name_b, nodes, count_differences(nodes))


def comparison_text(comparison: Comparison, *, only_differences: bool = False) -> str:
    return render_diff_text(
        comparison.nodes,
        comparison.name_a,
        comparison.name_b,
        only_differences=only_differences,
    )


def save_comparison(
    comparison: Comparison, destination: Path, *, only_differences: bool = False
) -> None:
    """Salva il confronto come testo UTF-8. Contiene solo dati pubblici dei certificati."""
    write_file(
        destination, comparison_text(comparison, only_differences=only_differences).encode("utf-8")
    )
