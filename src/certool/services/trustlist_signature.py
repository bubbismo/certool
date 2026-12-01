"""Caso d'uso: firma XML delle liste di fiducia UE e firmatari fidati.

La verifica matematica della firma (core/xmldsig.py) non basta: chi firma deve essere
riconosciuto. Il punto di partenza lo sceglie l'utente (i certificati con cui è firmata la lista
principale, pubblicati nella Gazzetta ufficiale dell'UE: li importa lui, non sono scritti nel
programma). Da lì:

- la lista principale è «verificata» se è firmata da uno di quei certificati;
- le liste dei Paesi sono «verificate» se sono firmate da un certificato fidato oppure da uno
  indicato per quel Paese nei puntatori di una lista principale già verificata.

Nessuna rete, nessun dato inviato.
"""

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from certool.core.certificate import load_certificates
from certool.core.errors import CerToolError, FormatNotRecognizedError
from certool.core.pkcs12 import looks_like_pkcs12
from certool.core.trustlist import TrustList
from certool.core.xmldsig import Outcome, SignatureCheck, public_key_der, verify_enveloped_signature
from certool.infrastructure import signerstore, trustlist_store
from certool.infrastructure.files import read_file

log = logging.getLogger("certool.services.trustlist_signature")


class SignatureStatus(Enum):
    VERIFIED = "firma verificata"
    UNTRUSTED_SIGNER = "firma corretta, firmatario non riconosciuto"
    INVALID = "firma NON valida"
    UNSIGNED = "non firmata"
    UNVERIFIABLE = "non verificabile"


@dataclass(frozen=True)
class ListSignature:
    status: SignatureStatus
    detail: str
    signer: str = ""  # nome del certificato che ha firmato
    signer_not_after: datetime | None = None

    @property
    def verified(self) -> bool:
        return self.status is SignatureStatus.VERIFIED


@dataclass(frozen=True)
class SignerInfo:
    sha256: str  # con i due punti, maiuscolo
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime


# --- firmatari fidati scelti dall'utente ---


def _sha256(cert: x509.Certificate) -> str:
    return ":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256()))


def _describe(cert: x509.Certificate) -> SignerInfo:
    return SignerInfo(
        _sha256(cert),
        cert.subject.rfc4514_string(),
        cert.issuer.rfc4514_string(),
        cert.not_valid_before_utc,
        cert.not_valid_after_utc,
    )


def _stored_signers() -> list[x509.Certificate]:
    result = []
    for data in signerstore.read_signer_files():
        try:
            result.extend(load_certificates(data))
        except CerToolError:
            continue
    return result


def list_signers() -> tuple[SignerInfo, ...]:
    return tuple(_describe(c) for c in _stored_signers())


def import_signers(path: Path) -> tuple[SignerInfo, ...]:
    """Importa i certificati del file come firmatari fidati; restituisce i nuovi.

    Una scelta esplicita dell'utente. I P12 non si importano (potrebbero avere chiavi private).
    """
    data = read_file(path)
    if looks_like_pkcs12(data):
        raise FormatNotRecognizedError(
            "Un P12 può contenere chiavi private: usa il solo certificato in PEM o DER."
        )
    certs = load_certificates(data)
    if not certs:
        raise FormatNotRecognizedError("Il file non contiene certificati.")
    existing = {s.sha256 for s in list_signers()}
    added = []
    for cert in certs:
        info = _describe(cert)
        if info.sha256 in existing:
            continue
        signerstore.store_signer(info.sha256, cert.public_bytes(serialization.Encoding.PEM))
        existing.add(info.sha256)
        added.append(info)
    return tuple(added)


def list_signer(sha256: str) -> SignerInfo | None:
    """Il certificato che ha firmato correttamente la lista (SHA-256 del file), se c'è."""
    check = _check(sha256)
    if check is None or check.outcome is not Outcome.VALID or check.signer is None:
        return None
    try:
        return _describe(x509.load_der_x509_certificate(check.signer))
    except ValueError:
        return None


def trust_list_signer(sha256: str) -> SignerInfo:
    """Rende fidato il firmatario di una lista già importata (scelta esplicita dell'utente).

    Vale per tutte le liste firmate da quel certificato. Richiede che la firma sia corretta.
    """
    check = _check(sha256)
    if check is None or check.outcome is not Outcome.VALID or check.signer is None:
        raise CerToolError("La firma di questa lista non è corretta: non si può fidarsi.")
    cert = x509.load_der_x509_certificate(check.signer)
    info = _describe(cert)
    if info.sha256 not in {s.sha256 for s in list_signers()}:
        signerstore.store_signer(info.sha256, cert.public_bytes(serialization.Encoding.PEM))
    return info


def adopt_first_signer(data: bytes) -> str:
    """Fiducia al primo uso: memorizza il firmatario della lista principale appena scaricata.

    Da chiamare SOLO per la lista principale scaricata dall'indirizzo fisso del programma, in
    https (lo controlla il chiamante). L'autenticità poggia su quel collegamento. Si memorizza
    solo se la firma è corretta e se non c'è già un firmatario fidato: un firmatario diverso da
    quelli già fidati non viene mai accettato da solo (può essere un rinnovo, ma anche un
    inganno) e va importato dall'utente. Restituisce la frase da mostrare all'utente.
    """
    check = verify_enveloped_signature(data)
    if check.outcome is not Outcome.VALID or check.signer is None:
        return "Firma della lista non valida: nessun firmatario memorizzato."
    try:
        cert = x509.load_der_x509_certificate(check.signer)
    except ValueError:
        return "Certificato di firma non leggibile: nessun firmatario memorizzato."
    info = _describe(cert)
    key = public_key_der(check.signer)
    existing = _stored_signers()
    known = {public_key_der(c.public_bytes(serialization.Encoding.DER)) for c in existing}
    if key in known:
        return "Firma verificata con un firmatario già fidato."
    if existing:
        return (
            "Il firmatario di questa lista è diverso da quelli già fidati: non lo memorizzo. "
            f"Se è un rinnovo, verifica l'impronta SHA-256 ({info.sha256}) e importalo da "
            "«Firmatari fidati»."
        )
    signerstore.store_signer(info.sha256, cert.public_bytes(serialization.Encoding.PEM))
    log.info("Firmatario della lista principale memorizzato al primo uso")
    return (
        f"Firmatario memorizzato al primo uso (SHA-256 {info.sha256}): l'autenticità poggia "
        "sul collegamento https con il server dell'UE."
    )


def remove_signer(sha256: str) -> bool:
    return signerstore.delete_signer(sha256)


# --- valutazione ---

_CHECKS: dict[str, SignatureCheck] = {}  # sha256 della lista -> controllo matematico


def _check(sha256: str) -> SignatureCheck | None:
    if sha256 in _CHECKS:
        return _CHECKS[sha256]
    data = trustlist_store.read_stored(trustlist_store.store_directory() / f"{sha256}.xml")
    if data is None:
        return None
    result = verify_enveloped_signature(data)
    _CHECKS[sha256] = result
    return result


def _name_of(der: bytes | None) -> tuple[str, datetime | None]:
    if der is None:
        return "", None
    try:
        cert = x509.load_der_x509_certificate(der)
        return cert.subject.rfc4514_string(), cert.not_valid_after_utc
    except ValueError:
        return "", None


def _status(check: SignatureCheck | None, allowed: set[bytes], pinned: bool) -> ListSignature:
    if check is None:
        return ListSignature(SignatureStatus.UNVERIFIABLE, "File della lista non leggibile.")
    if check.outcome is Outcome.ABSENT:
        return ListSignature(SignatureStatus.UNSIGNED, check.detail)
    if check.outcome is Outcome.INVALID:
        return ListSignature(SignatureStatus.INVALID, check.detail)
    if check.outcome is Outcome.UNSUPPORTED:
        return ListSignature(SignatureStatus.UNVERIFIABLE, check.detail)
    name, not_after = _name_of(check.signer)
    key = public_key_der(check.signer) if check.signer is not None else None
    if key is not None and key in allowed:
        return ListSignature(SignatureStatus.VERIFIED, check.detail, name, not_after)
    why = (
        "il certificato di firma non è tra quelli fidati"
        if pinned
        else "non ci sono firmatari fidati: scarica la lista principale (Fiducia → Liste di "
        "fiducia UE) o usa «Fidati del firmatario...»"
    )
    return ListSignature(
        SignatureStatus.UNTRUSTED_SIGNER, f"{check.detail} Ma {why}.", name, not_after
    )


def evaluate_signatures(lists: Sequence[TrustList]) -> dict[str, ListSignature]:
    """Lo stato della firma di ogni lista (chiave: SHA-256 del file)."""
    pinned: set[bytes] = set()
    for cert in _stored_signers():
        key = public_key_der(cert.public_bytes(serialization.Encoding.DER))
        if key is not None:
            pinned.add(key)
    result: dict[str, ListSignature] = {}
    by_territory: dict[str, set[bytes]] = {}
    for trust_list in lists:
        if not trust_list.is_list_of_lists:
            continue
        status = _status(_check(trust_list.sha256), pinned, bool(pinned))
        result[trust_list.sha256] = status
        if status.verified:  # solo da una lista principale verificata si ereditano i firmatari
            for pointer in trust_list.pointers:
                for der in pointer.certificates:
                    if (key := public_key_der(der)) is not None:
                        by_territory.setdefault(pointer.territory, set()).add(key)
    for trust_list in lists:
        if trust_list.is_list_of_lists:
            continue
        allowed = pinned | by_territory.get(trust_list.territory, set())
        result[trust_list.sha256] = _status(_check(trust_list.sha256), allowed, bool(allowed))
    return result


def _territories(codes: list[str], limit: int = 6) -> str:
    codes = sorted(codes)
    if len(codes) <= limit:
        return ", ".join(codes)
    return ", ".join(codes[:limit]) + f" e altre {len(codes) - limit}"


def signature_note(lists: Sequence[TrustList], statuses: dict[str, ListSignature]) -> str:
    """Una frase sullo stato della firma delle liste in cui si è cercato (per i rapporti)."""
    searched = [t for t in lists if not t.is_list_of_lists]
    if not searched:
        return ""
    groups: dict[SignatureStatus, list[str]] = {}
    for t in searched:
        status = statuses.get(t.sha256)
        if status is not None and not status.verified:
            groups.setdefault(status.status, []).append(t.territory)
    if not groups:
        return (
            f"La firma XML di tutte le liste di fiducia usate ({len(searched)}) è verificata "
            "rispetto ai firmatari che hai scelto di fidarti."
        )
    parts = [f"{_territories(c)} ({s.value})" for s, c in groups.items()]
    note = (
        f"La firma XML non è verificata per {sum(len(c) for c in groups.values())} liste "
        f"su {len(searched)}: " + "; ".join(parts) + ". Di quelle liste conta il contenuto del "
        "file importato, non ne è provata l'autenticità."
    )
    if SignatureStatus.UNTRUSTED_SIGNER in groups and not any(t.is_list_of_lists for t in lists):
        note += (
            " Manca la lista principale dell'UE: scaricala da Fiducia → Liste di fiducia UE → "
            "«Scarica dalla rete...» (oppure usa «Fidati del firmatario...»)."
        )
    return note


__all__ = [
    "ListSignature",
    "SignatureStatus",
    "SignerInfo",
    "adopt_first_signer",
    "list_signer",
    "trust_list_signer",
    "evaluate_signatures",
    "import_signers",
    "list_signers",
    "remove_signer",
    "signature_note",
]
