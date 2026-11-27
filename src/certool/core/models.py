"""Modelli dati del core: sola lettura, nessuna dipendenza dalla GUI."""

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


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
class DetailNode:
    """Un nodo di un albero di dettagli: etichetta, valore e sotto-nodi."""

    label: str
    value: str = ""
    children: tuple["DetailNode", ...] = ()

    def text(self) -> str:
        return f"{self.label}: {self.value}" if self.value else self.label


def flatten_nodes(nodes: tuple[DetailNode, ...], indent: int = 0) -> list[str]:
    """Appiattisce un albero in righe di testo, con due spazi per livello."""
    lines: list[str] = []
    for node in nodes:
        lines.append("  " * indent + node.text())
        lines.extend(flatten_nodes(node.children, indent + 1))
    return lines


@dataclass(frozen=True)
class ExtensionInfo:
    """Un'estensione X.509 già resa in forma leggibile."""

    oid: str
    name: str
    critical: bool
    values: tuple[str, ...]  # una riga per valore; per estensioni non decodificate, l'hex DER
    decoded: bool = (
        True  # False se la struttura non è nota: contenuto decodificato in modo generico
    )
    nodes: tuple[DetailNode, ...] = ()  # stessa informazione di `values`, ad albero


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


class ExpiryStatus(Enum):
    VALID = "valid"
    EXPIRING = "expiring"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"


@dataclass(frozen=True)
class ExpiryInfo:
    status: ExpiryStatus
    days_remaining: int  # negativo se scaduto; giorni alla scadenza (arrotondati per difetto)


class LinkStatus(Enum):
    SELF_SIGNED_OK = "self_signed_ok"  # radice autofirmata con firma valida
    SIGNATURE_OK = "signature_ok"  # emittente presente nel file e firma valida
    ISSUER_MISSING = "issuer_missing"  # emittente non presente nel file
    SIGNATURE_INVALID = "signature_invalid"  # emittente presente ma la firma non torna


@dataclass(frozen=True)
class ChainLink:
    index: int  # posizione del certificato nell'elenco
    issuer_index: int | None  # posizione dell'emittente, se presente
    status: LinkStatus


@dataclass(frozen=True)
class ChainReport:
    links: tuple[ChainLink, ...]

    @property
    def complete(self) -> bool:
        """Tutti i certificati risalgono a una radice autofirmata valida, nel file."""
        return all(
            link.status in (LinkStatus.SELF_SIGNED_OK, LinkStatus.SIGNATURE_OK)
            for link in self.links
        ) and any(link.status is LinkStatus.SELF_SIGNED_OK for link in self.links)


@dataclass(frozen=True)
class CsrInfo:
    """Contenuto di una richiesta di certificato (CSR)."""

    subject: str
    subject_attributes: tuple[NameAttribute, ...]
    public_key: KeyInfo
    signature_algorithm: str
    signature_algorithm_oid: str
    signature_valid: bool  # la CSR è firmata correttamente con la chiave che contiene
    sha256: str  # impronta del DER della richiesta
    extensions: tuple[ExtensionInfo, ...]  # quelle richieste (extensionRequest)
    other_attributes: tuple[tuple[str, str], ...]  # (nome, valore) di altri attributi
