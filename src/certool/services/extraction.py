"""Caso d'uso: estrarre certificato, chiavi e catena da un file aperto.

La chiave privata non viene mai conservata tra una chiamata e l'altra: il file
sorgente viene riletto al momento dell'estrazione e la chiave vive solo durante
la chiamata. Viene scritta solo se l'utente lo chiede esplicitamente.
"""

import logging
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

from certool.core.certificate import load_certificates
from certool.core.errors import CerToolError
from certool.core.export import (
    OutputFormat,
    serialize_certificate,
    serialize_chain,
    serialize_private_key,
    serialize_public_key,
)
from certool.core.pkcs12 import load_pkcs12, looks_like_pkcs12
from certool.infrastructure.files import read_file, write_file
from certool.services.inspection import InspectionResult

log = logging.getLogger("certool.services.extraction")


class ExtractItem(Enum):
    CERTIFICATE = "certificate"
    PUBLIC_KEY = "public_key"
    PRIVATE_KEY = "private_key"
    CHAIN = "chain"


class NothingToExtractError(CerToolError):
    """L'elemento richiesto non è presente nel file."""


@dataclass(frozen=True)
class ExtractRequest:
    item: ExtractItem
    fmt: OutputFormat
    cert_index: int = 0  # certificato (o chiave pubblica) scelto, per CERTIFICATE e PUBLIC_KEY
    key_password: str | None = None  # solo per PRIVATE_KEY: se presente la chiave viene cifrata


def available_items(result: InspectionResult) -> set[ExtractItem]:
    """Elementi estraibili dal file descritto da `result`."""
    items = {ExtractItem.CERTIFICATE, ExtractItem.PUBLIC_KEY}
    if result.has_private_key:
        items.add(ExtractItem.PRIVATE_KEY)
    if len(result.certificates) > 1:
        items.add(ExtractItem.CHAIN)
    return items


def unavailable_reason(item: ExtractItem, result: InspectionResult | None) -> str | None:
    """Perché `item` non si può estrarre (testo per l'utente), o None se è disponibile.

    `result` è None quando non c'è alcun file aperto.
    """
    if result is None:
        return "Apri prima un file"
    if item in available_items(result):
        return None
    if item is ExtractItem.PRIVATE_KEY:
        if result.source_format != "P12":
            return "Solo i file P12 possono contenere una chiave privata"
        return "Questo P12 non contiene una chiave privata"
    return "Il file contiene un solo certificato: non c'è una catena da estrarre"


def allowed_formats(item: ExtractItem) -> tuple[OutputFormat, ...]:
    if item is ExtractItem.CHAIN:
        return (OutputFormat.PEM,)
    return (OutputFormat.PEM, OutputFormat.DER)


def suggested_name(result: InspectionResult, request: ExtractRequest) -> str:
    stem = Path(result.file_name).stem
    ext = request.fmt.value.lower()
    suffix = {
        ExtractItem.CERTIFICATE: "cert",
        ExtractItem.PUBLIC_KEY: "pubkey",
        ExtractItem.PRIVATE_KEY: "key",
        ExtractItem.CHAIN: "chain",
    }[request.item]
    return f"{stem}-{suffix}.{ext}"


def extract_to_file(
    source: Path, source_password: str | None, request: ExtractRequest, destination: Path
) -> None:
    """Rilegge `source` ed estrae l'elemento richiesto in `destination`."""
    data = read_file(source)
    key: PrivateKeyTypes | None = None
    if looks_like_pkcs12(data):
        bundle = load_pkcs12(data, source_password.encode("utf-8") if source_password else None)
        certs, key, ca_certs = bundle.all_certificates(), bundle.private_key, bundle.chain
    else:
        certs = load_certificates(data)
        ca_certs = certs[1:]
    write_file(destination, _render(request, certs, ca_certs, key))
    log.info(
        "Estratto %s in %s%s",
        request.item.value,
        request.fmt.value,
        " (chiave cifrata)"
        if request.item is ExtractItem.PRIVATE_KEY and request.key_password
        else "",
    )


def _render(
    request: ExtractRequest,
    certs: list[x509.Certificate],
    ca_certs: list[x509.Certificate],
    key: PrivateKeyTypes | None,
) -> bytes:
    item = request.item
    if item is ExtractItem.PRIVATE_KEY:
        if key is None:
            raise NothingToExtractError("Il file non contiene una chiave privata.")
        password = request.key_password.encode("utf-8") if request.key_password else None
        return serialize_private_key(key, request.fmt, password)
    if item is ExtractItem.CHAIN:
        if not ca_certs:
            raise NothingToExtractError("Il file non contiene certificati CA oltre al principale.")
        return serialize_chain(ca_certs, request.fmt)
    if not 0 <= request.cert_index < len(certs):
        raise NothingToExtractError("Il certificato richiesto non è presente nel file.")
    cert = certs[request.cert_index]
    if item is ExtractItem.CERTIFICATE:
        return serialize_certificate(cert, request.fmt)
    return serialize_public_key(cert.public_key(), request.fmt)
