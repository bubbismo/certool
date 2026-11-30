"""Caso d'uso: aprire e analizzare una risposta OCSP (da file o scaricata) e verificarla."""

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from certool.core.certificate import load_certificates
from certool.core.details import ocsp_asn1, ocsp_tree
from certool.core.models import DetailNode
from certool.core.ocsp_info import OcspInfo, describe_ocsp, encoding_of, load_ocsp_any
from certool.core.ocsp_verify import OcspSignatureResult, verify_response_signature
from certool.infrastructure.files import read_file, write_file


@dataclass(frozen=True)
class OcspInspection:
    """Una risposta OCSP letta. Contiene solo dati pubblici."""

    file_name: str
    source_format: str  # "PEM", "DER" o "Base64"
    info: OcspInfo
    details: tuple[DetailNode, ...]
    asn1: tuple[DetailNode, ...]
    data: bytes  # i byte originali, per verificare la firma o salvare la risposta


def inspect_ocsp_bytes(data: bytes, file_name: str, now: datetime | None = None) -> OcspInspection:
    response = load_ocsp_any(data)
    return OcspInspection(
        file_name=file_name,
        source_format=encoding_of(data),
        info=describe_ocsp(response, now),
        details=ocsp_tree(response),
        asn1=ocsp_asn1(response),
        data=data,
    )


def inspect_ocsp_file(path: Path, now: datetime | None = None) -> OcspInspection:
    return inspect_ocsp_bytes(read_file(path), path.name, now)


def verify_ocsp_with_ca_file(
    inspection: OcspInspection, ca_path: Path, now: datetime | None = None
) -> OcspSignatureResult:
    """Verifica la firma con i certificati del file `ca_path` (solo lettura locale)."""
    candidates = load_certificates(read_file(ca_path))
    return verify_response_signature(load_ocsp_any(inspection.data), candidates, now)


def save_ocsp_bytes(data: bytes, destination: Path) -> None:
    """Salva i byte di una risposta OCSP così come sono. Su richiesta esplicita dell'utente."""
    write_file(destination, data)
