"""Caso d'uso: convertire un file tra PEM, DER e Base64."""

import logging
from dataclasses import dataclass
from pathlib import Path

from certool.core.conversion import ConversionError, ConvertFormat, parse_input, render
from certool.infrastructure.files import read_file, write_file

log = logging.getLogger("certool.services.conversion")

_LABEL_NAMES = {
    "CERTIFICATE": "Certificato",
    "CERTIFICATE REQUEST": "Richiesta di certificato (CSR)",
    "X509 CRL": "Lista di revoca (CRL)",
    "PUBLIC KEY": "Chiave pubblica",
    "RSA PUBLIC KEY": "Chiave pubblica RSA (PKCS#1)",
    "PRIVATE KEY": "Chiave privata (PKCS#8)",
    "ENCRYPTED PRIVATE KEY": "Chiave privata cifrata (PKCS#8)",
    "RSA PRIVATE KEY": "Chiave privata RSA (PKCS#1)",
    "EC PRIVATE KEY": "Chiave privata EC (SEC1)",
    "DSA PRIVATE KEY": "Chiave privata DSA",
    "PKCS7": "PKCS#7",
    "PKCS12": "P12/PFX",
}


@dataclass(frozen=True)
class Detection:
    """Cosa contiene un file, prima di convertirlo."""

    source_format: ConvertFormat
    contents: tuple[str, ...]  # descrizioni leggibili, una per oggetto
    has_private_key: bool
    target_formats: tuple[ConvertFormat, ...]  # formati in cui si può convertire


def _describe(label: str) -> str:
    return _LABEL_NAMES.get(label, label.title())


def detect_file(path: Path) -> Detection:
    parsed = parse_input(read_file(path))
    labels = [o.label for o in parsed.objects]
    # DER e Base64 contengono un solo oggetto; i P12 hanno le loro funzioni dedicate
    targets = tuple(ConvertFormat) if len(labels) == 1 else (ConvertFormat.PEM,)
    if "PKCS12" in labels:
        targets = ()
    return Detection(
        source_format=parsed.fmt,
        contents=tuple(_describe(label) for label in labels),
        has_private_key=any("PRIVATE KEY" in label for label in labels),
        target_formats=targets,
    )


def convert_file(source: Path, target: ConvertFormat, destination: Path) -> None:
    """Converte `source` in `target` e scrive `destination`. Non modifica mai il sorgente."""
    if destination.resolve() == source.resolve():
        raise ConversionError("Scegli un nome diverso da quello del file originale.")
    parsed = parse_input(read_file(source))
    write_file(destination, render(parsed.objects, target))
    log.info("Convertito un file da %s a %s", parsed.fmt.value, target.value)


def suggested_name(source: Path, target: ConvertFormat) -> str:
    ext = {ConvertFormat.PEM: ".pem", ConvertFormat.DER: ".der", ConvertFormat.BASE64: ".b64"}
    return source.stem + ext[target]
