"""Caso d'uso: aprire e analizzare una CRL (da file o scaricata), e verificarne la firma."""

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from certool.core import conversion
from certool.core.certificate import load_certificates
from certool.core.crl import (
    CrlInfo,
    CrlSignatureResult,
    RevokedItem,
    describe_crl,
    load_crl_any,
    revoked_items,
    search_revoked,
    verify_crl_signature,
)
from certool.core.details import crl_asn1, crl_tree
from certool.core.models import DetailNode
from certool.infrastructure.files import read_file, write_file


@dataclass(frozen=True)
class CrlInspection:
    """Una CRL letta. Contiene solo dati pubblici."""

    file_name: str
    source_format: str  # "PEM", "DER" o "Base64"
    info: CrlInfo
    details: tuple[DetailNode, ...]  # albero dei campi (le prime voci revocate)
    asn1: tuple[DetailNode, ...]
    revoked: tuple[RevokedItem, ...]  # tutte le voci, per la scheda dei revocati
    data: bytes  # i byte originali, per verificare la firma o salvare la CRL


def inspect_crl_bytes(data: bytes, file_name: str, now: datetime | None = None) -> CrlInspection:
    crl = load_crl_any(data)
    return CrlInspection(
        file_name=file_name,
        source_format=conversion.parse_input(data).fmt.value,
        info=describe_crl(crl, now),
        details=crl_tree(crl),
        asn1=crl_asn1(crl),
        revoked=revoked_items(crl),
        data=data,
    )


def inspect_crl_file(path: Path, now: datetime | None = None) -> CrlInspection:
    return inspect_crl_bytes(read_file(path), path.name, now)


def search_items(items: tuple[RevokedItem, ...], query: str) -> tuple[RevokedItem, ...]:
    """Cerca per numero di serie (esadecimale, con o senza due punti, o decimale)."""
    return search_revoked(items, query)


def verify_crl_with_ca_file(inspection: CrlInspection, ca_path: Path) -> CrlSignatureResult:
    """Verifica la firma della CRL con i certificati del file `ca_path` (solo lettura locale)."""
    candidates = load_certificates(read_file(ca_path))
    return verify_crl_signature(load_crl_any(inspection.data), candidates)


def save_crl_bytes(data: bytes, destination: Path) -> None:
    """Salva i byte di una CRL così come sono. Su richiesta esplicita dell'utente."""
    write_file(destination, data)


def save_crl(inspection: CrlInspection, destination: Path) -> None:
    """Salva la CRL così com'è (gli stessi byte). Su richiesta esplicita dell'utente."""
    write_file(destination, inspection.data)
