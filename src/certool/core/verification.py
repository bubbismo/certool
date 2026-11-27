"""Verifiche: scadenza, accoppiamento chiave/certificato, catena.

Tutto è locale e basato solo sui certificati forniti: la catena viene controllata
verificando le firme tra i certificati del file, non contro l'archivio di fiducia
di Windows e senza scaricare nulla (niente CRL/OCSP/AIA).
"""

from datetime import UTC, datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

from certool.core.models import (
    ChainLink,
    ChainReport,
    ExpiryInfo,
    ExpiryStatus,
    LinkStatus,
)

DEFAULT_WARNING_DAYS = 30


def check_expiry(
    not_before: datetime,
    not_after: datetime,
    now: datetime | None = None,
    warning_days: int = DEFAULT_WARNING_DAYS,
) -> ExpiryInfo:
    now = now or datetime.now(UTC)
    days = (not_after - now).days  # floor: 0 = scade entro 24 ore, -1 = scaduto da poco
    if now < not_before:
        return ExpiryInfo(ExpiryStatus.NOT_YET_VALID, days)
    if now > not_after:
        return ExpiryInfo(ExpiryStatus.EXPIRED, days)
    if days <= warning_days:
        return ExpiryInfo(ExpiryStatus.EXPIRING, days)
    return ExpiryInfo(ExpiryStatus.VALID, days)


def key_matches_certificate(private_key: PrivateKeyTypes, cert: x509.Certificate) -> bool:
    """True se la chiave privata corrisponde alla chiave pubblica del certificato."""
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    enc = serialization.Encoding.DER
    return private_key.public_key().public_bytes(enc, fmt) == cert.public_key().public_bytes(
        enc, fmt
    )


def _is_issued_by(cert: x509.Certificate, candidate: x509.Certificate) -> bool | None:
    """True se la firma è valida, False se non lo è, None se i nomi non corrispondono."""
    if cert.issuer != candidate.subject:
        return None
    try:
        cert.verify_directly_issued_by(candidate)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False
    return True


def verify_chain(certs: list[x509.Certificate]) -> ChainReport:
    """Per ogni certificato cerca l'emittente tra gli altri e ne verifica la firma."""
    links = []
    for i, cert in enumerate(certs):
        if cert.subject == cert.issuer:
            ok = _is_issued_by(cert, cert)
            status = LinkStatus.SELF_SIGNED_OK if ok else LinkStatus.SIGNATURE_INVALID
            links.append(ChainLink(i, i, status))
            continue
        link = ChainLink(i, None, LinkStatus.ISSUER_MISSING)
        for j, candidate in enumerate(certs):
            if j == i:
                continue
            outcome = _is_issued_by(cert, candidate)
            if outcome is True:
                link = ChainLink(i, j, LinkStatus.SIGNATURE_OK)
                break
            if outcome is False:
                link = ChainLink(i, j, LinkStatus.SIGNATURE_INVALID)
        links.append(link)
    return ChainReport(tuple(links))


def order_chain(main: x509.Certificate, others: list[x509.Certificate]) -> list[x509.Certificate]:
    """Dispone `others` dall'emittente di `main` verso la radice; quelli non collegati in coda.

    Toglie i duplicati e `main` stesso. L'ordine foglia → intermedia → radice è quello atteso
    da molti software, che spesso non riordinano la catena.
    """
    pool: list[x509.Certificate] = []
    for cert in others:
        if cert != main and cert not in pool:
            pool.append(cert)
    ordered: list[x509.Certificate] = []
    current = main
    while True:
        issuer = next((c for c in pool if c.subject == current.issuer), None)
        if issuer is None or current.subject == current.issuer:
            break
        ordered.append(issuer)
        pool.remove(issuer)
        current = issuer
    return ordered + pool
