"""Stato di revoca di un certificato secondo una CRL (e, in seguito, una risposta OCSP).

Questo modulo lavora solo su byte e oggetti già in memoria: non usa mai la rete.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from certool.core.errors import FormatNotRecognizedError
from certool.core.extensions import REASON_NAMES

EXPIRING_WITHIN = timedelta(hours=24)  # una CRL che scade entro 24 ore è «in scadenza»
CLOCK_TOLERANCE = timedelta(minutes=5)  # tolleranza sull'orologio del PC
MAX_URLS = 5
SUPPORTED_SCHEMES = ("http", "https")


class RevocationStatus(Enum):
    GOOD = "good"  # non risulta revocato
    REVOKED = "revoked"
    ON_HOLD = "on_hold"  # sospeso (certificateHold)
    UNKNOWN = "unknown"  # non determinabile: la risposta non è affidabile o è incompleta


class Freshness(Enum):
    FRESH = "fresh"
    EXPIRING = "expiring"  # scade entro 24 ore
    EXPIRED = "expired"
    NO_NEXT_UPDATE = "no_next_update"  # la CRL non dichiara una data di scadenza


@dataclass(frozen=True)
class RevocationEntry:
    date: datetime
    reason: str | None  # in italiano, es. «compromissione della chiave»
    reason_code: str | None  # nome tecnico, es. «key_compromise»
    invalidity_date: datetime | None = None


@dataclass(frozen=True)
class CrlCheck:
    status: RevocationStatus
    entry: RevocationEntry | None
    crl_issuer: str
    this_update: datetime
    next_update: datetime | None
    crl_number: int | None
    is_delta: bool
    signature_valid: bool
    freshness: Freshness
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class RevocationUrls:
    """URL utilizzabili per il controllo, presi solo dal certificato."""

    crl: tuple[str, ...]
    ocsp: tuple[str, ...]
    unsupported: tuple[str, ...]  # presenti nel certificato ma non contattabili (es. ldap://)


def _ext[E: x509.ExtensionType](extensions: x509.Extensions, extension_type: type[E]) -> E | None:
    """Il valore dell'estensione `extension_type`, o None se manca o non è leggibile."""
    try:
        return extensions.get_extension_for_class(extension_type).value
    except (x509.ExtensionNotFound, ValueError):
        return None


def _split_supported(urls: list[str]) -> tuple[list[str], list[str]]:
    supported: list[str] = []
    unsupported: list[str] = []
    for url in urls:
        scheme = urlsplit(url.strip()).scheme.lower()
        target = supported if scheme in SUPPORTED_SCHEMES else unsupported
        if url not in target:
            target.append(url)
    return supported, unsupported


def revocation_urls(cert: x509.Certificate) -> RevocationUrls:
    """Gli URL di CRL (punti di distribuzione) e OCSP (AIA) scritti nel certificato."""
    crl_all: list[str] = []
    for point in _ext(cert.extensions, x509.CRLDistributionPoints) or []:
        for name in point.full_name or []:
            if isinstance(name, x509.UniformResourceIdentifier):
                crl_all.append(name.value)
    ocsp_all: list[str] = []
    for access in _ext(cert.extensions, x509.AuthorityInformationAccess) or []:
        is_ocsp = access.access_method == x509.oid.AuthorityInformationAccessOID.OCSP
        if is_ocsp and isinstance(access.access_location, x509.UniformResourceIdentifier):
            ocsp_all.append(access.access_location.value)
    crl, crl_bad = _split_supported(crl_all)
    ocsp, ocsp_bad = _split_supported(ocsp_all)
    return RevocationUrls(
        crl=tuple(crl[:MAX_URLS]),
        ocsp=tuple(ocsp[:MAX_URLS]),
        unsupported=tuple(crl_bad + ocsp_bad),
    )


def load_crl(data: bytes) -> x509.CertificateRevocationList:
    """Legge una CRL in DER o PEM."""
    try:
        if b"-----BEGIN" in data:
            return x509.load_pem_x509_crl(data)
        return x509.load_der_x509_crl(data)
    except ValueError as exc:
        raise FormatNotRecognizedError(
            "La risposta del server non è una CRL valida (potrebbe essere una pagina web)."
        ) from exc


def _signature_valid(crl: x509.CertificateRevocationList, issuer: x509.Certificate) -> bool:
    try:
        return crl.is_signature_valid(issuer.public_key())  # type: ignore[arg-type]
    except (UnsupportedAlgorithm, ValueError, TypeError):
        return False


def _freshness(next_update: datetime | None, now: datetime) -> Freshness:
    if next_update is None:
        return Freshness.NO_NEXT_UPDATE
    if now > next_update:
        return Freshness.EXPIRED
    if next_update - now <= EXPIRING_WITHIN:
        return Freshness.EXPIRING
    return Freshness.FRESH


def _entry(revoked: x509.RevokedCertificate) -> RevocationEntry:
    reason_ext = _ext(revoked.extensions, x509.CRLReason)
    code = reason_ext.reason.name if reason_ext else None
    invalidity_ext = _ext(revoked.extensions, x509.InvalidityDate)
    invalidity = invalidity_ext.invalidity_date_utc if invalidity_ext else None
    reason = REASON_NAMES.get(code, code) if code else None
    return RevocationEntry(revoked.revocation_date_utc, reason, code, invalidity)


def _scope_warnings(crl: x509.CertificateRevocationList, cert: x509.Certificate) -> list[str]:
    """Avvisi se la CRL dichiara di coprire solo una parte dei certificati."""
    idp = _ext(crl.extensions, x509.IssuingDistributionPoint)
    if idp is None:
        return []
    basic = _ext(cert.extensions, x509.BasicConstraints)
    is_ca = basic.ca if basic else False
    warnings = []
    if idp.only_contains_ca_certs and not is_ca:
        warnings.append("La CRL riguarda solo certificati di CA, non questo certificato.")
    if idp.only_contains_user_certs and is_ca:
        warnings.append("La CRL riguarda solo certificati di utente, non questo certificato di CA.")
    if idp.only_some_reasons:
        warnings.append("La CRL copre solo alcuni motivi di revoca: potrebbe essere incompleta.")
    if idp.indirect_crl:
        warnings.append("CRL indiretta: potrebbe elencare certificati di altre CA.")
    if idp.only_contains_attribute_certs:
        warnings.append("La CRL riguarda solo certificati di attributo.")
    return warnings


def evaluate_crl(
    crl: x509.CertificateRevocationList,
    cert: x509.Certificate,
    issuer: x509.Certificate,
    now: datetime | None = None,
) -> CrlCheck:
    """Cerca `cert` nella CRL, dopo averne verificato firma ed emittente con `issuer`."""
    now = now or datetime.now(UTC)
    this_update = crl.last_update_utc
    next_update = crl.next_update_utc
    freshness = _freshness(next_update, now)
    signature = _signature_valid(crl, issuer)
    issuer_matches = crl.issuer == issuer.subject
    is_delta = _ext(crl.extensions, x509.DeltaCRLIndicator) is not None
    number_ext = _ext(crl.extensions, x509.CRLNumber)
    warnings: list[str] = []

    if not issuer_matches:
        warnings.append("La CRL non è emessa dall'emittente di questo certificato.")
    if not signature:
        warnings.append("La firma della CRL NON è valida: il contenuto non è affidabile.")
    if this_update > now + CLOCK_TOLERANCE:
        warnings.append("La data di emissione della CRL è nel futuro: controlla l'orologio del PC.")
    if freshness is Freshness.EXPIRED:
        warnings.append("La CRL è SCADUTA: il prossimo aggiornamento era previsto prima di adesso.")
    elif freshness is Freshness.EXPIRING:
        warnings.append("La CRL sta per scadere (entro 24 ore).")
    elif freshness is Freshness.NO_NEXT_UPDATE:
        warnings.append("La CRL non indica la data del prossimo aggiornamento.")
    if is_delta:
        warnings.append("CRL differenziale (delta): da sola non basta per escludere la revoca.")
    warnings.extend(_scope_warnings(crl, cert))

    trustworthy = signature and issuer_matches
    revoked = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    entry = _entry(revoked) if revoked is not None else None

    if not trustworthy:
        status = RevocationStatus.UNKNOWN
        entry = None  # un elenco non affidabile non prova nulla
    elif entry is not None and entry.reason_code == "remove_from_crl":
        status, entry = RevocationStatus.UNKNOWN, None
        warnings.append("La CRL differenziale indica la fine della sospensione del certificato.")
    elif entry is not None:
        on_hold = entry.reason_code == "certificate_hold"
        status = RevocationStatus.ON_HOLD if on_hold else RevocationStatus.REVOKED
    elif is_delta or freshness is Freshness.EXPIRED:
        status = RevocationStatus.UNKNOWN  # «non elencato» non basta se incompleta o scaduta
    else:
        status = RevocationStatus.GOOD

    return CrlCheck(
        status=status,
        entry=entry,
        crl_issuer=crl.issuer.rfc4514_string(),
        this_update=this_update,
        next_update=next_update,
        crl_number=number_ext.crl_number if number_ext else None,
        is_delta=is_delta,
        signature_valid=signature,
        freshness=freshness,
        warnings=tuple(warnings),
    )
