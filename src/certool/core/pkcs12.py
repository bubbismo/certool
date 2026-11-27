"""Lettura di file PKCS#12 (.p12/.pfx), anche con algoritmi vecchi (RC2, 3DES)."""

from dataclasses import dataclass, field
from enum import Enum
from typing import cast

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from certool.core.errors import (
    FormatNotRecognizedError,
    Pkcs12PasswordError,
    Pkcs12PasswordRequiredError,
)


@dataclass
class Pkcs12Bundle:
    """Contenuto di un P12. Contiene la chiave privata: tenerlo in memoria il minimo."""

    private_key: pkcs12.PKCS12PrivateKeyTypes | None
    certificate: x509.Certificate | None
    chain: list[x509.Certificate] = field(default_factory=list)
    friendly_name: str | None = None
    chain_names: list[str | None] = field(default_factory=list)  # in parallelo a `chain`

    def all_certificates(self) -> list[x509.Certificate]:
        """Certificato principale (se presente) seguito dalla catena."""
        return ([self.certificate] if self.certificate else []) + self.chain


def looks_like_pkcs12(data: bytes) -> bool:
    """Controllo rapido sulla struttura DER: SEQUENCE { INTEGER 3, ... }."""
    if len(data) < 6 or data[0] != 0x30:
        return False
    length_byte = data[1]
    offset = 2 if length_byte < 0x80 else 2 + (length_byte & 0x7F)
    return data[offset : offset + 3] == b"\x02\x01\x03"


def load_pkcs12(data: bytes, password: bytes | None = None) -> Pkcs12Bundle:
    """Apre un P12.

    `password` None significa "nessuna password data dall'utente": si prova senza
    password e con password vuota, e se non basta si chiede la password.
    """
    if not looks_like_pkcs12(data):
        raise FormatNotRecognizedError("Il file non è un P12/PFX valido.")
    candidates = [password] if password is not None else [None, b""]
    for candidate in candidates:
        try:
            parsed = pkcs12.load_pkcs12(data, candidate)
        except ValueError:
            continue
        return Pkcs12Bundle(
            private_key=cast(pkcs12.PKCS12PrivateKeyTypes | None, parsed.key),
            certificate=parsed.cert.certificate if parsed.cert else None,
            chain=[c.certificate for c in parsed.additional_certs],
            friendly_name=_friendly_name(parsed),
            chain_names=[_decode_name(c.friendly_name) for c in parsed.additional_certs],
        )
    if password is None:
        raise Pkcs12PasswordRequiredError("Il P12 è protetto: serve la password.")
    raise Pkcs12PasswordError("Password errata, oppure il file P12 è danneggiato.")


def _decode_name(name: bytes | None) -> str | None:
    return name.decode("utf-8", errors="replace") if name else None


def _friendly_name(parsed: pkcs12.PKCS12KeyAndCertificates) -> str | None:
    return _decode_name(parsed.cert.friendly_name) if parsed.cert else None


class Pkcs12Profile(Enum):
    MODERN = "modern"  # AES-256, PBKDF2-HMAC-SHA256, MAC SHA-256
    COMPATIBLE = "compatible"  # 3DES, SHA-1: per software e sistemi datati


MODERN_ITERATIONS = 600_000  # raccomandazione OWASP per PBKDF2-HMAC-SHA256
COMPATIBLE_ITERATIONS = 2048


def _encryption(
    password: bytes, profile: Pkcs12Profile
) -> serialization.KeySerializationEncryption:
    builder = serialization.PrivateFormat.PKCS12.encryption_builder()
    if profile is Pkcs12Profile.MODERN:
        builder = (
            builder.kdf_rounds(MODERN_ITERATIONS)
            .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
            .hmac_hash(hashes.SHA256())
        )
    else:
        builder = (
            builder.kdf_rounds(COMPATIBLE_ITERATIONS)
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())  # noqa: S303 - richiesto dalla compatibilità
        )
    return builder.build(password)


def serialize_pkcs12(bundle: Pkcs12Bundle, password: bytes, profile: Pkcs12Profile) -> bytes:
    """Scrive il P12 cifrato con `password`. Conserva nomi e catena."""
    if not password:
        raise Pkcs12PasswordError("La nuova password non può essere vuota.")
    names = bundle.chain_names + [None] * (len(bundle.chain) - len(bundle.chain_names))
    cas = [
        pkcs12.PKCS12Certificate(cert, name.encode("utf-8") if name else None)
        for cert, name in zip(bundle.chain, names, strict=False)
    ]
    friendly = bundle.friendly_name.encode("utf-8") if bundle.friendly_name else None
    return pkcs12.serialize_key_and_certificates(
        friendly,
        bundle.private_key,
        bundle.certificate,
        cas or None,
        _encryption(password, profile),
    )
