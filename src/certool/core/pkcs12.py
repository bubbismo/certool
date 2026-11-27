"""Lettura di file PKCS#12 (.p12/.pfx), anche con algoritmi vecchi (RC2, 3DES)."""

from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.hazmat.primitives.serialization import pkcs12

from certool.core.errors import (
    FormatNotRecognizedError,
    Pkcs12PasswordError,
    Pkcs12PasswordRequiredError,
)


@dataclass
class Pkcs12Bundle:
    """Contenuto di un P12. Contiene la chiave privata: tenerlo in memoria il minimo."""

    private_key: PrivateKeyTypes | None
    certificate: x509.Certificate | None
    chain: list[x509.Certificate] = field(default_factory=list)
    friendly_name: str | None = None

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
            private_key=parsed.key,
            certificate=parsed.cert.certificate if parsed.cert else None,
            chain=[c.certificate for c in parsed.additional_certs],
            friendly_name=_friendly_name(parsed),
        )
    if password is None:
        raise Pkcs12PasswordRequiredError("Il P12 è protetto: serve la password.")
    raise Pkcs12PasswordError("Password errata, oppure il file P12 è danneggiato.")


def _friendly_name(parsed: pkcs12.PKCS12KeyAndCertificates) -> str | None:
    if parsed.cert and parsed.cert.friendly_name:
        return parsed.cert.friendly_name.decode("utf-8", errors="replace")
    return None
