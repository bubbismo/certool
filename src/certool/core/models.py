"""Modelli dati del core: sola lettura, nessuna dipendenza dalla GUI."""

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class NameAttribute:
    """Un attributo di un nome X.509, es. CN=Mario Rossi."""

    oid: str
    label: str
    value: str


@dataclass(frozen=True)
class KeyInfo:
    algorithm: str  # es. "RSA", "EC", "Ed25519"
    size_bits: int | None
    detail: str | None = None  # es. nome della curva


@dataclass(frozen=True)
class ExtensionInfo:
    """Un'estensione X.509 già resa in forma leggibile."""

    oid: str
    name: str
    critical: bool
    values: tuple[str, ...]  # una riga per valore; per estensioni non decodificate, l'hex DER
    decoded: bool = True  # False se mostrata solo in forma grezza


@dataclass(frozen=True)
class CertInfo:
    subject: str
    subject_attributes: tuple[NameAttribute, ...]
    issuer: str
    issuer_attributes: tuple[NameAttribute, ...]
    serial_number_hex: str
    version: str
    not_before: datetime
    not_after: datetime
    signature_algorithm: str
    signature_algorithm_oid: str
    public_key: KeyInfo
    sha1: str
    sha256: str
    self_signed: bool
    extensions: tuple[ExtensionInfo, ...] = ()
