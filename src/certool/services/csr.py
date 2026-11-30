"""Caso d'uso: aprire e ispezionare una richiesta di certificato (CSR)."""

from dataclasses import dataclass
from pathlib import Path

from certool.core import conversion
from certool.core.csr import describe_csr, is_csr, load_csr
from certool.core.details import csr_asn1, csr_tree
from certool.core.models import CsrInfo, DetailNode
from certool.infrastructure.files import read_file


@dataclass(frozen=True)
class CsrInspection:
    file_name: str
    source_format: str  # "PEM", "DER" o "Base64"
    info: CsrInfo
    details: tuple[DetailNode, ...] = ()  # albero completo dei campi
    asn1: tuple[DetailNode, ...] = ()  # struttura ASN.1 completa


def is_csr_file(path: Path) -> bool:
    """True se il file è una CSR. Serve all'interfaccia per scegliere la vista giusta."""
    try:
        return is_csr(read_file(path))
    except Exception:  # noqa: BLE001 - file illeggibile: lo gestirà l'apertura normale
        return False


def inspect_csr_bytes(data: bytes, file_name: str) -> CsrInspection:
    csr = load_csr(data)
    return CsrInspection(
        file_name=file_name,
        source_format=conversion.parse_input(data).fmt.value,
        info=describe_csr(csr),
        details=csr_tree(csr),
        asn1=csr_asn1(csr),
    )


def inspect_csr_file(path: Path) -> CsrInspection:
    return inspect_csr_bytes(read_file(path), path.name)
