"""Caso d'uso: aprire un file e ispezionarne i certificati."""

import logging
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from certool.core.certificate import describe_certificate, describe_key, load_certificates
from certool.core.details import certificate_asn1, certificate_tree
from certool.core.detect import detect_format
from certool.core.models import CertInfo, ChainReport, DetailNode, ExpiryInfo, KeyInfo
from certool.core.pkcs12 import load_pkcs12, looks_like_pkcs12
from certool.core.pkcs12_info import Pkcs12Protection, analyze_protection
from certool.core.verification import (
    DEFAULT_WARNING_DAYS,
    check_expiry,
    key_matches_certificate,
    verify_chain,
)
from certool.infrastructure.files import read_file

log = logging.getLogger("certool.services.inspection")


@dataclass(frozen=True)
class InspectionResult:
    """Risultato dell'ispezione. Non contiene mai la chiave privata, solo i suoi dati.

    `expiry` ha un elemento per ogni certificato, nello stesso ordine di `certificates`.
    """

    file_name: str
    source_format: str  # "PEM", "DER", "Base64" o "P12"
    certificates: tuple[CertInfo, ...]  # nell'ordine del file; per i P12 prima il principale
    expiry: tuple[ExpiryInfo, ...]
    chain: ChainReport
    has_private_key: bool = False
    private_key_info: KeyInfo | None = None
    key_matches_certificate: bool | None = None  # None se non c'è chiave o certificato principale
    friendly_name: str | None = None
    protection: Pkcs12Protection | None = None  # solo P12: algoritmi di cifratura e MAC
    # albero completo dei campi, uno per certificato (stesso ordine di `certificates`)
    details: tuple[tuple[DetailNode, ...], ...] = ()
    # struttura ASN.1 completa, uno per certificato (stesso ordine di `certificates`)
    asn1: tuple[tuple[DetailNode, ...], ...] = ()
    # i certificati in DER (dati pubblici), per la verifica di conformità (stesso ordine)
    cert_der: tuple[bytes, ...] = ()


def inspect_file(
    path: Path,
    password: str | None = None,
    *,
    now: datetime | None = None,
    warning_days: int = DEFAULT_WARNING_DAYS,
) -> InspectionResult:
    """Apre `path`. Per i P12 protetti solleva Pkcs12PasswordRequiredError o Pkcs12PasswordError."""
    return inspect_bytes(read_file(path), path.name, password, now=now, warning_days=warning_days)


def inspect_bytes(
    data: bytes,
    file_name: str,
    password: str | None = None,
    *,
    now: datetime | None = None,
    warning_days: int = DEFAULT_WARNING_DAYS,
) -> InspectionResult:
    if looks_like_pkcs12(data):
        bundle = load_pkcs12(data, password.encode("utf-8") if password is not None else None)
        key = bundle.private_key
        certs = bundle.all_certificates()
        matches = None
        if key is not None and bundle.certificate is not None:
            matches = key_matches_certificate(key, bundle.certificate)
        return _build(
            file_name,
            "P12",
            certs,
            now,
            warning_days,
            has_private_key=key is not None,
            private_key_info=describe_key(key.public_key()) if key is not None else None,
            key_matches_certificate=matches,
            friendly_name=bundle.friendly_name,
            protection=analyze_protection(data),
        )
    certs = load_certificates(data)
    encoding = detect_format(data).encoding
    source_format = encoding.value if encoding is not None else "DER"
    return _build(file_name, source_format, certs, now, warning_days)


def _build(
    file_name: str,
    source_format: str,
    certs: list[x509.Certificate],
    now: datetime | None,
    warning_days: int,
    **extra: object,
) -> InspectionResult:
    infos = tuple(describe_certificate(c) for c in certs)
    log.info("Aperto un file %s con %d certificati", source_format, len(certs))
    return InspectionResult(
        file_name=file_name,
        source_format=source_format,
        certificates=infos,
        expiry=tuple(check_expiry(i.not_before, i.not_after, now, warning_days) for i in infos),
        chain=verify_chain(certs),
        details=tuple(certificate_tree(c) for c in certs),
        asn1=tuple(certificate_asn1(c) for c in certs),
        cert_der=tuple(c.public_bytes(serialization.Encoding.DER) for c in certs),
        **extra,  # type: ignore[arg-type]
    )
