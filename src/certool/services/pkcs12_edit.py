"""Caso d'uso: salvare una copia di un P12 con nuova password e/o algoritmi moderni."""

import logging
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from certool.core.errors import CerToolError, FormatNotRecognizedError
from certool.core.pkcs12 import (
    Pkcs12Bundle,
    Pkcs12Profile,
    load_pkcs12,
    looks_like_pkcs12,
    serialize_pkcs12,
)
from certool.core.pkcs12_info import Pkcs12Protection, analyze_protection
from certool.infrastructure.files import read_file, write_file

log = logging.getLogger("certool.services.pkcs12")


class Pkcs12VerificationError(CerToolError):
    """Il P12 appena prodotto non contiene gli stessi dati dell'originale (non viene scritto)."""


def _fingerprint(bundle: Pkcs12Bundle) -> tuple[object, ...]:
    key_der = (
        bundle.private_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        if bundle.private_key is not None
        else None
    )
    certs = tuple(c.public_bytes(serialization.Encoding.DER) for c in bundle.all_certificates())
    return key_der, certs, bundle.friendly_name


def rewrite_pkcs12(
    source: Path,
    source_password: str | None,
    new_password: str,
    profile: Pkcs12Profile,
    destination: Path,
) -> Pkcs12Protection | None:
    """Rilegge `source`, lo cifra con `new_password` e scrive `destination`.

    Prima di scrivere riapre il risultato e confronta chiave, certificati e nome con
    l'originale: se qualcosa non torna non scrive nulla (così si può sovrascrivere
    l'originale senza rischi). Restituisce la protezione del nuovo file.
    """
    data = read_file(source)
    if not looks_like_pkcs12(data):
        raise FormatNotRecognizedError("Il file non è un P12/PFX.")
    password = source_password.encode("utf-8") if source_password else None
    return save_bundle(load_pkcs12(data, password), new_password, profile, destination)


def save_bundle(
    bundle: Pkcs12Bundle, new_password: str, profile: Pkcs12Profile, destination: Path
) -> Pkcs12Protection | None:
    """Cifra `bundle`, verifica il risultato riaprendolo e solo allora scrive `destination`."""
    password = new_password.encode("utf-8")
    new_bytes = serialize_pkcs12(bundle, password, profile)
    reloaded = load_pkcs12(new_bytes, password)
    if _fingerprint(bundle) != _fingerprint(reloaded):
        raise Pkcs12VerificationError(
            "Verifica fallita: il nuovo P12 non coincide con i dati di partenza. "
            "Nessun file scritto."
        )
    write_file(destination, new_bytes)
    protection = analyze_protection(new_bytes)
    log.info(
        "Scritto un P12 (cifratura %s)",
        "obsoleta" if protection is None or protection.legacy else "moderna",
    )
    return protection
