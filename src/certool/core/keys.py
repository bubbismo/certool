"""Lettura di chiavi private in PEM (PKCS#8, PKCS#1, SEC1), DER o Base64."""

from collections.abc import Callable
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from certool.core import conversion
from certool.core.errors import (
    CerToolError,
    FormatNotRecognizedError,
    PrivateKeyPasswordError,
    PrivateKeyPasswordRequiredError,
)

_PEM_MARKER = b"-----BEGIN"
_P12_KEY_TYPES = (
    rsa.RSAPrivateKey,
    dsa.DSAPrivateKey,
    ec.EllipticCurvePrivateKey,
    ed25519.Ed25519PrivateKey,
    ed448.Ed448PrivateKey,
)


def load_private_key(data: bytes, password: bytes | None = None) -> pkcs12.PKCS12PrivateKeyTypes:
    """Legge una chiave privata, cifrata o no.

    Se la chiave è cifrata e manca la password solleva PrivateKeyPasswordRequiredError;
    se la password è sbagliata, PrivateKeyPasswordError. Una password data per una chiave
    non cifrata viene ignorata.
    """
    loader: Callable[[bytes, bytes | None], Any]
    if _PEM_MARKER in data:
        # Se nel file ci sono anche certificati, la libreria cerca solo il blocco della chiave
        raw, loader = data, serialization.load_pem_private_key
    else:
        try:
            raw = conversion.parse_input(data).objects[0].der
        except CerToolError as exc:
            raise FormatNotRecognizedError("Il file non contiene una chiave privata.") from exc
        loader = serialization.load_der_private_key
    try:
        try:
            key = loader(raw, password or None)
        except TypeError as exc:
            if "not given" in str(exc):
                raise PrivateKeyPasswordRequiredError(
                    "La chiave privata è protetta da password."
                ) from exc
            key = loader(raw, None)  # password data ma chiave in chiaro: si ignora
    except ValueError as exc:
        if "Incorrect password" in str(exc):
            raise PrivateKeyPasswordError("Password della chiave privata errata.") from exc
        raise FormatNotRecognizedError("Il file non contiene una chiave privata valida.") from exc
    except UnsupportedAlgorithm as exc:
        raise FormatNotRecognizedError(
            "La chiave usa un algoritmo di cifratura o un tipo di chiave non supportato."
        ) from exc
    if not isinstance(key, _P12_KEY_TYPES):
        raise FormatNotRecognizedError(
            "Questo tipo di chiave non può stare in un P12 (ammesse: RSA, EC, DSA, Ed25519, Ed448)."
        )
    return key
