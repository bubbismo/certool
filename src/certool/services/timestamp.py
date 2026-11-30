"""Caso d'uso: aprire una marca temporale RFC 3161, controllarla e confrontarla con un file."""

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from certool.core.certificate import load_certificates
from certool.core.details import timestamp_asn1, timestamp_tree
from certool.core.errors import CerToolError, FormatNotRecognizedError
from certool.core.models import DetailNode
from certool.core.timestamp import (
    Check,
    CheckResult,
    ImprintCheck,
    TimestampInfo,
    compare_imprint,
    describe_timestamp,
    encoding_of,
    hash_algorithm_name,
    load_timestamp,
)
from certool.infrastructure.files import hash_file, read_file, write_file

__all__ = [
    "Check",
    "CheckResult",
    "ImprintCheck",
    "TimestampInspection",
    "check_timestamp_against_file",
    "inspect_timestamp_bytes",
    "inspect_timestamp_file",
    "recheck_with_certificates",
    "save_timestamp_bytes",
]


@dataclass(frozen=True)
class TimestampInspection:
    """Una marca temporale letta. Contiene solo dati pubblici."""

    file_name: str
    source_format: str  # "PEM", "DER" o "Base64"
    info: TimestampInfo
    details: tuple[DetailNode, ...]
    asn1: tuple[DetailNode, ...]
    data: bytes  # i byte originali


def inspect_timestamp_bytes(
    data: bytes, file_name: str, now: datetime | None = None
) -> TimestampInspection:
    parsed = load_timestamp(data)
    info = describe_timestamp(parsed, None, now)
    return TimestampInspection(
        file_name=file_name,
        source_format=encoding_of(data),
        info=info,
        details=timestamp_tree(parsed, info),
        asn1=timestamp_asn1(parsed),
        data=data,
    )


def inspect_timestamp_file(path: Path, now: datetime | None = None) -> TimestampInspection:
    return inspect_timestamp_bytes(read_file(path), path.name, now)


def recheck_with_certificates(
    inspection: TimestampInspection, certificates_path: Path, now: datetime | None = None
) -> TimestampInspection:
    """Ripete i controlli usando anche i certificati del file scelto (TSA e/o CA, sola lettura)."""
    candidates = load_certificates(read_file(certificates_path))
    parsed = load_timestamp(inspection.data)
    info = describe_timestamp(parsed, candidates, now)
    return TimestampInspection(
        inspection.file_name,
        inspection.source_format,
        info,
        timestamp_tree(parsed, info),
        inspection.asn1,
        inspection.data,
    )


def check_timestamp_against_file(inspection: TimestampInspection, data_path: Path) -> ImprintCheck:
    """Calcola l'impronta del file con l'algoritmo della marca e la confronta (sola lettura)."""
    parsed = load_timestamp(inspection.data)
    algorithm = hash_algorithm_name(parsed)
    if algorithm is None:
        raise FormatNotRecognizedError("Il file non contiene una marca temporale da confrontare.")
    try:
        digest = hash_file(data_path, algorithm)
    except ValueError as exc:
        raise CerToolError(f"Algoritmo di hash non supportato: {algorithm}.") from exc
    return compare_imprint(parsed, digest)


def save_timestamp_bytes(data: bytes, destination: Path) -> None:
    write_file(destination, data)
