"""Caso d'uso: generare una nuova chiave privata e la relativa CSR."""

import logging
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from certool.core.csr import describe_csr
from certool.core.csr_builder import (
    EXTENDED_KEY_USAGES,
    KEY_USAGE_FLAGS,
    SUBJECT_FIELDS,
    CsrBuildError,
    CsrRequest,
    CustomAttribute,
    CustomExtension,
    KeyAlgorithm,
    SignatureHash,
    SubjectEntry,
    ValueEncoding,
    build_csr,
    encode_extension_value,
    generate_key,
)
from certool.core.errors import CerToolError
from certool.core.export import OutputFormat, serialize_private_key
from certool.core.models import CsrInfo
from certool.infrastructure.files import write_file

log = logging.getLogger("certool.services.csr")

__all__ = [
    "EXTENDED_KEY_USAGES",
    "KEY_USAGE_FLAGS",
    "SUBJECT_FIELDS",
    "CsrBuildError",
    "CsrRequest",
    "CustomAttribute",
    "CustomExtension",
    "GenerationResult",
    "KeyAlgorithm",
    "SignatureHash",
    "SubjectEntry",
    "ValueEncoding",
    "encode_extension_value",
    "generate_key_and_csr",
    "validate_request",
]


@dataclass(frozen=True)
class GenerationResult:
    key_path: Path
    csr_path: Path
    key_encrypted: bool
    csr_info: CsrInfo


def validate_request(request: CsrRequest) -> None:
    """Controlla i dati senza scrivere nulla (usa una chiave EC di prova, veloce).

    Solleva CsrBuildError con un messaggio comprensibile se qualcosa non va.
    """
    build_csr(generate_key(KeyAlgorithm.EC_P256), request)


def generate_key_and_csr(
    algorithm: KeyAlgorithm,
    request: CsrRequest,
    key_password: str | None,
    key_path: Path,
    csr_path: Path,
    csr_format: OutputFormat = OutputFormat.PEM,
) -> GenerationResult:
    """Genera la chiave, costruisce la CSR e salva entrambe.

    La chiave viene scritta (in PKCS#8 PEM, cifrata se c'è `key_password`) solo qui, su
    richiesta esplicita dell'utente: senza di essa la CSR sarebbe inutilizzabile.
    Se un dato non è valido non viene scritto nulla; se la scrittura della CSR fallisce
    la chiave appena creata viene rimossa (a meno che il file esistesse già).
    """
    if key_path.resolve() == csr_path.resolve():
        raise CerToolError("La chiave e la CSR devono essere salvate in file diversi.")
    key = generate_key(algorithm)
    csr = build_csr(key, request)  # solleva CsrBuildError prima di scrivere qualsiasi cosa
    key_bytes = serialize_private_key(
        key, OutputFormat.PEM, key_password.encode("utf-8") if key_password else None
    )
    csr_bytes = csr.public_bytes(
        serialization.Encoding.PEM if csr_format is OutputFormat.PEM else serialization.Encoding.DER
    )
    key_existed = key_path.exists()
    write_file(key_path, key_bytes)
    try:
        write_file(csr_path, csr_bytes)
    except CerToolError:
        if not key_existed:
            key_path.unlink(missing_ok=True)
        raise
    log.info(
        "Generata una chiave %s e la CSR (chiave %s)",
        algorithm.value,
        "cifrata" if key_password else "in chiaro",
    )
    return GenerationResult(
        key_path=key_path,
        csr_path=csr_path,
        key_encrypted=bool(key_password),
        csr_info=describe_csr(csr),
    )
