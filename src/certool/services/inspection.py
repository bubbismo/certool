"""Caso d'uso: aprire un file e ispezionarne i certificati."""

from dataclasses import dataclass
from pathlib import Path

from certool.core.certificate import describe_certificate, describe_key, load_certificates
from certool.core.models import CertInfo, KeyInfo
from certool.core.pkcs12 import load_pkcs12, looks_like_pkcs12
from certool.infrastructure.files import read_file


@dataclass(frozen=True)
class InspectionResult:
    """Risultato dell'ispezione. Non contiene mai la chiave privata, solo i suoi dati."""

    file_name: str
    source_format: str  # "PEM", "DER" o "P12"
    certificates: tuple[CertInfo, ...]  # nell'ordine del file; per i P12 prima il principale
    has_private_key: bool = False
    private_key_info: KeyInfo | None = None
    friendly_name: str | None = None


def inspect_file(path: Path, password: str | None = None) -> InspectionResult:
    """Apre `path`. Per i P12 protetti solleva Pkcs12PasswordRequiredError o Pkcs12PasswordError."""
    return inspect_bytes(read_file(path), path.name, password)


def inspect_bytes(data: bytes, file_name: str, password: str | None = None) -> InspectionResult:
    if looks_like_pkcs12(data):
        bundle = load_pkcs12(data, password.encode("utf-8") if password is not None else None)
        key = bundle.private_key
        return InspectionResult(
            file_name=file_name,
            source_format="P12",
            certificates=tuple(describe_certificate(c) for c in bundle.all_certificates()),
            has_private_key=key is not None,
            private_key_info=describe_key(key.public_key()) if key is not None else None,
            friendly_name=bundle.friendly_name,
        )
    certs = load_certificates(data)
    return InspectionResult(
        file_name=file_name,
        source_format="PEM" if b"-----BEGIN" in data else "DER",
        certificates=tuple(describe_certificate(c) for c in certs),
    )
