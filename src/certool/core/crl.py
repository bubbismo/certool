"""Lettura e analisi di una CRL (lista di revoca) come oggetto a sé, non solo per un certificato.

Lavora su byte e oggetti in memoria: nessuna rete.
"""

import re
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from certool.core import conversion, der
from certool.core.certificate import name_attributes, signature_name
from certool.core.errors import CerToolError, FormatNotRecognizedError
from certool.core.extensions import REASON_NAMES, describe_extension_list
from certool.core.models import ExtensionInfo, NameAttribute
from certool.core.revocation import Freshness, crl_signature_valid, freshness_of

_CRL_LABEL = "X509 CRL"
_HEX_DIGITS = re.compile(r"^[0-9a-f]+$")


@dataclass(frozen=True)
class RevokedItem:
    """Una voce dell'elenco dei revocati."""

    serial_hex: str  # senza zeri iniziali, maiuscolo (come negli altri campi dell'app)
    serial_decimal: str
    date: datetime
    reason: str | None  # in italiano
    reason_code: str | None
    invalidity_date: datetime | None


@dataclass(frozen=True)
class CrlInfo:
    issuer: str
    issuer_attributes: tuple[NameAttribute, ...]
    version: str
    this_update: datetime
    next_update: datetime | None
    crl_number: int | None
    base_crl_number: int | None  # solo per le CRL differenziali (delta)
    is_delta: bool
    signature_algorithm: str
    signature_algorithm_oid: str
    sha1: str
    sha256: str
    revoked_count: int
    freshness: Freshness
    extensions: tuple[ExtensionInfo, ...] = ()


@dataclass(frozen=True)
class CrlSignatureResult:
    """Esito della verifica della firma di una CRL con i certificati forniti."""

    issuer_found: bool  # tra i certificati ce n'è uno col nome dell'emittente della CRL
    valid: bool
    signer: str | None  # soggetto del certificato che ha verificato la firma (o l'ultimo provato)


def load_crl_any(data: bytes) -> x509.CertificateRevocationList:
    """Legge una CRL in PEM, DER o Base64 senza intestazioni."""
    try:
        parsed = conversion.parse_input(data)
    except CerToolError as exc:
        raise FormatNotRecognizedError("Il file non è una CRL (PEM, DER o Base64).") from exc
    crls = [o for o in parsed.objects if o.label == _CRL_LABEL]
    if not crls:
        raise FormatNotRecognizedError("Il file non contiene una CRL.")
    try:
        return x509.load_der_x509_crl(crls[0].der)
    except ValueError as exc:
        raise FormatNotRecognizedError("La CRL è danneggiata o incompleta.") from exc


def _ext[E: x509.ExtensionType](extensions: x509.Extensions, extension_type: type[E]) -> E | None:
    try:
        return extensions.get_extension_for_class(extension_type).value
    except (x509.ExtensionNotFound, ValueError):
        return None


def _version(crl: x509.CertificateRevocationList) -> str:
    root = der.parse_single(crl.tbs_certlist_bytes)
    kids = der.children(root) if root else None
    if kids and kids[0].tag == der.TAG_INTEGER:
        number = int.from_bytes(kids[0].value, "big") + 1
        return f"{number} (v{number})"
    return "1 (v1)"


def _digest(crl: x509.CertificateRevocationList, algorithm: hashes.HashAlgorithm) -> str:
    return ":".join(f"{b:02X}" for b in crl.fingerprint(algorithm))


def describe_crl(crl: x509.CertificateRevocationList, now: datetime | None = None) -> CrlInfo:
    now = now or datetime.now(UTC)
    number = _ext(crl.extensions, x509.CRLNumber)
    delta = _ext(crl.extensions, x509.DeltaCRLIndicator)
    try:
        extensions = describe_extension_list(crl.extensions)
    except ValueError:  # estensioni duplicate o malformate
        extensions = ()
    next_update = crl.next_update_utc
    return CrlInfo(
        issuer=crl.issuer.rfc4514_string(),
        issuer_attributes=name_attributes(crl.issuer),
        version=_version(crl),
        this_update=crl.last_update_utc,
        next_update=next_update,
        crl_number=number.crl_number if number else None,
        base_crl_number=delta.crl_number if delta else None,
        is_delta=delta is not None,
        signature_algorithm=signature_name(crl.signature_algorithm_oid),
        signature_algorithm_oid=crl.signature_algorithm_oid.dotted_string,
        sha1=_digest(crl, hashes.SHA1()),  # noqa: S303
        sha256=_digest(crl, hashes.SHA256()),
        revoked_count=len(crl),
        freshness=freshness_of(next_update, now),
        extensions=extensions,
    )


def _item(revoked: x509.RevokedCertificate) -> RevokedItem:
    reason_ext = _ext(revoked.extensions, x509.CRLReason)
    code = reason_ext.reason.name if reason_ext else None
    invalidity = _ext(revoked.extensions, x509.InvalidityDate)
    serial = revoked.serial_number
    return RevokedItem(
        serial_hex=f"{serial:X}",
        serial_decimal=str(serial),
        date=revoked.revocation_date_utc,
        reason=REASON_NAMES.get(code, code) if code else None,
        reason_code=code,
        invalidity_date=invalidity.invalidity_date_utc if invalidity else None,
    )


def revoked_items(crl: x509.CertificateRevocationList) -> tuple[RevokedItem, ...]:
    """Tutte le voci revocate, nell'ordine della CRL."""
    return tuple(_item(r) for r in crl)


def normalize_serial_query(text: str) -> str:
    """Toglie spazi, due punti e «0x», minuscolo: così «0A:BC», «0xabc» e «ABC» coincidono."""
    cleaned = re.sub(r"[\s:]", "", text.strip().lower())
    return cleaned.removeprefix("0x")


def search_revoked(items: tuple[RevokedItem, ...], query: str) -> tuple[RevokedItem, ...]:
    """Voci il cui seriale (esadecimale o decimale) corrisponde a `query`. Vuota = tutte.

    Se c'è una corrispondenza esatta restituisce solo quella; altrimenti le voci il cui
    seriale contiene il testo cercato.
    """
    needle = normalize_serial_query(query)
    if not needle:
        return items
    stripped = needle.lstrip("0") or "0"
    hex_query = stripped if _HEX_DIGITS.match(stripped) else None
    exact = tuple(
        item
        for item in items
        if (hex_query is not None and hex_query == item.serial_hex.lower())
        or needle == item.serial_decimal
    )
    if exact:
        return exact
    return tuple(
        item
        for item in items
        if (hex_query is not None and hex_query in item.serial_hex.lower())
        or needle in item.serial_decimal
    )


def verify_crl_signature(
    crl: x509.CertificateRevocationList, candidates: list[x509.Certificate]
) -> CrlSignatureResult:
    """Verifica la firma con il certificato che ha il nome dell'emittente e la chiave giusta."""
    matching = [c for c in candidates if c.subject == crl.issuer]
    if not matching:
        return CrlSignatureResult(issuer_found=False, valid=False, signer=None)
    for cert in matching:
        if crl_signature_valid(crl, cert):
            return CrlSignatureResult(True, True, cert.subject.rfc4514_string())
    return CrlSignatureResult(True, False, matching[-1].subject.rfc4514_string())
