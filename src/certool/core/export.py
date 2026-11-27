"""Serializzazione di certificati e chiavi nei formati di uscita."""

from enum import Enum

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes, PublicKeyTypes

from certool.core.errors import CerToolError


class OutputFormat(Enum):
    PEM = "PEM"
    DER = "DER"


class UnsupportedFormatError(CerToolError):
    """Il formato richiesto non è disponibile per questo elemento."""


def _encoding(fmt: OutputFormat) -> serialization.Encoding:
    return serialization.Encoding.PEM if fmt is OutputFormat.PEM else serialization.Encoding.DER


def serialize_certificate(cert: x509.Certificate, fmt: OutputFormat) -> bytes:
    return cert.public_bytes(_encoding(fmt))


def serialize_public_key(key: PublicKeyTypes, fmt: OutputFormat) -> bytes:
    """Chiave pubblica in formato SubjectPublicKeyInfo."""
    return key.public_bytes(_encoding(fmt), serialization.PublicFormat.SubjectPublicKeyInfo)


def serialize_private_key(
    key: PrivateKeyTypes, fmt: OutputFormat, password: bytes | None = None
) -> bytes:
    """Chiave privata in PKCS#8, cifrata se viene data una password."""
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    return key.private_bytes(_encoding(fmt), serialization.PrivateFormat.PKCS8, encryption)


def serialize_chain(certs: list[x509.Certificate], fmt: OutputFormat) -> bytes:
    """Catena di certificati. Solo PEM: il DER non può contenere più certificati."""
    if fmt is not OutputFormat.PEM:
        raise UnsupportedFormatError(
            "La catena può essere salvata solo in PEM (il DER contiene un solo certificato)."
        )
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)
