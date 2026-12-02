"""Caso d'uso: verifica dello stato di revoca di un certificato (CRL e OCSP).

È l'unico caso d'uso che usa la rete, e solo su richiesta esplicita: l'interfaccia prima
costruisce un *piano* con gli URL del certificato, li mostra all'utente e solo dopo la sua
conferma chiama `check_crl` o `check_ocsp`. Vengono contattati solo gli URL del piano che
sono davvero scritti nel certificato (punti di distribuzione per la CRL, AIA per l'OCSP).

Cosa viaggia: per la CRL solo l'URL richiesto; per l'OCSP l'identificativo del certificato
(hash del nome e della chiave dell'emittente, più il numero di serie). Mai chiavi, password
o altri dati del certificato.
"""

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from certool.core.certificate import load_certificates
from certool.core.errors import CerToolError
from certool.core.models import LinkStatus
from certool.core.ocsp import OcspCheck, build_ocsp_request, evaluate_ocsp
from certool.core.pkcs12 import load_pkcs12, looks_like_pkcs12
from certool.core.revocation import (
    CrlCheck,
    evaluate_crl,
    load_crl,
    revocation_urls,
)
from certool.core.verification import verify_chain
from certool.infrastructure import network
from certool.infrastructure.files import read_file
from certool.services.trustlist import CaFromList, find_ca_certificates

log = logging.getLogger("certool.services.revocation")

CRL_ACCEPT = "application/pkix-crl, application/x-pkcs7-crl, */*;q=0.1"
OCSP_REQUEST_TYPE = "application/ocsp-request"
OCSP_RESPONSE_TYPE = "application/ocsp-response"

Fetcher = Callable[..., network.Response]


class RevocationMethod(Enum):
    CRL = "CRL"
    OCSP = "OCSP"


class RevocationError(CerToolError):
    """Non è stato possibile completare la verifica di revoca."""


@dataclass(frozen=True)
class UrlAttempt:
    url: str
    error: str  # perché questo URL non ha dato una risposta utilizzabile


class _SourceUnavailableError(RevocationError):
    what = ""

    def __init__(self, attempts: tuple[UrlAttempt, ...]) -> None:
        detail = "\n".join(f"• {a.url}\n  {a.error}" for a in attempts)
        super().__init__(f"Impossibile ottenere {self.what} utilizzabile.\n{detail}")
        self.attempts = attempts


class CrlUnavailableError(_SourceUnavailableError):
    """Nessuno degli URL ha fornito una CRL utilizzabile."""

    what = "una CRL"


class OcspUnavailableError(_SourceUnavailableError):
    """Nessuno degli URL ha fornito una risposta OCSP utilizzabile."""

    what = "una risposta OCSP"


@dataclass(frozen=True)
class RevocationPlan:
    """Cosa verrebbe contattato: da mostrare all'utente prima di qualsiasi richiesta."""

    subject: str
    crl_urls: tuple[str, ...]
    ocsp_urls: tuple[str, ...]
    unsupported_urls: tuple[str, ...]  # nel certificato, ma non contattabili (es. ldap://)
    problem: str | None  # motivo per cui nessuna verifica è possibile, se c'è
    # True se l'unico ostacolo è l'assenza del certificato dell'emittente: si può rimediare
    # chiedendo all'utente il file della CA
    issuer_missing: bool = False
    issuer_name: str = ""  # nome dell'emittente atteso, da mostrare per scegliere il file giusto
    # se il certificato della CA viene dalle liste di fiducia UE importate: da dove (da mostrare)
    issuer_origin: str = ""

    def urls_for(self, method: RevocationMethod) -> tuple[str, ...]:
        return self.crl_urls if method is RevocationMethod.CRL else self.ocsp_urls

    def can_check(self, method: RevocationMethod) -> bool:
        return self.problem is None and bool(self.urls_for(method))

    @property
    def can_check_crl(self) -> bool:
        return self.can_check(RevocationMethod.CRL)

    @property
    def can_check_ocsp(self) -> bool:
        return self.can_check(RevocationMethod.OCSP)

    def no_urls_reason(self, method: RevocationMethod) -> str | None:
        """Se il certificato non ha indirizzi per `method`, il motivo (e un suggerimento)."""
        if self.urls_for(method):
            return None
        if method is RevocationMethod.CRL:
            reason = (
                "Il certificato non indica nessun punto di distribuzione della CRL (http/https)."
            )
            if self.ocsp_urls:
                reason += " Puoi provare la verifica OCSP."
        else:
            reason = "Il certificato non indica nessun server OCSP (http/https)."
            if self.crl_urls:
                reason += " Puoi provare la verifica con la CRL."
        return reason

    def unavailable_reason(self, method: RevocationMethod) -> str | None:
        """Perché `method` non è utilizzabile (testo per l'utente), o None se lo è."""
        if self.problem is not None:
            return self.problem
        return self.no_urls_reason(method)


@dataclass(frozen=True)
class CrlOutcome:
    url: str  # la CRL effettivamente usata
    check: CrlCheck
    failed_attempts: tuple[UrlAttempt, ...]  # URL provati prima che andasse a buon fine
    data: bytes = b""  # la CRL scaricata, così com'è: serve per analizzarla o salvarla


@dataclass(frozen=True)
class OcspOutcome:
    url: str  # il server OCSP che ha risposto
    check: OcspCheck
    failed_attempts: tuple[UrlAttempt, ...]
    data: bytes = b""  # la risposta ricevuta, così com'è: serve per analizzarla o salvarla


def _load_certificates(source: Path, password: str | None) -> list[x509.Certificate]:
    data = read_file(source)
    if looks_like_pkcs12(data):
        return load_pkcs12(data, password.encode("utf-8") if password else None).all_certificates()
    return load_certificates(data)


def _subject_label(cert: x509.Certificate) -> str:
    names = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    return str(names[0].value) if names else cert.subject.rfc4514_string()


@dataclass(frozen=True)
class _IssuerLookup:
    issuer: x509.Certificate | None
    problem: str | None  # perché l'emittente non c'è
    missing: bool  # True se manca soltanto: si può rimediare scegliendo il file della CA


@dataclass(frozen=True)
class _Loaded:
    certs: list[x509.Certificate]
    main_count: int
    from_lists: dict[bytes, CaFromList]  # DER -> provenienza, per i certificati delle liste UE


def _load_with_extra_issuers(
    source: Path,
    password: str | None,
    extra_issuer_files: Sequence[Path],
    use_trust_lists: bool = False,
    cert_index: int = 0,
) -> _Loaded:
    """Tutti i certificati: prima quelli del file principale, poi le CA aggiuntive.

    Le CA aggiuntive sono i file scelti dall'utente e, se richiesto, i certificati di CA delle
    liste di fiducia UE importate con il nome dell'emittente di `cert_index` (attivi alla data
    di emissione). Servono SOLO a trovare l'emittente: restano in coda, così gli indici dei
    certificati del file principale non cambiano. Si leggono dal disco, mai dalla rete.
    """
    certs = _load_certificates(source, password)
    main_count = len(certs)
    for path in extra_issuer_files:
        certs.extend(load_certificates(read_file(path)))
    from_lists: dict[bytes, CaFromList] = {}
    if use_trust_lists and 0 <= cert_index < main_count:
        target = certs[cert_index]
        for candidate in find_ca_certificates(target.issuer, target.not_valid_before_utc):
            der = candidate.certificate.public_bytes(serialization.Encoding.DER)
            from_lists[der] = candidate
            certs.append(candidate.certificate)
    return _Loaded(certs, main_count, from_lists)


def _find_issuer(
    certs: list[x509.Certificate], index: int, extra_loaded: bool = False
) -> _IssuerLookup:
    """Cerca il certificato che ha firmato `certs[index]` tra tutti quelli disponibili."""
    link = verify_chain(certs).links[index]
    if link.status is LinkStatus.SELF_SIGNED_OK:
        problem = "È una radice autofirmata: non ha uno stato di revoca da verificare."
        return _IssuerLookup(None, problem, False)
    if link.status is LinkStatus.ISSUER_MISSING:
        issuer_name = certs[index].issuer.rfc4514_string()
        if extra_loaded:
            problem = f"Il file scelto non contiene il certificato dell'emittente ({issuer_name})."
        else:
            problem = f"Il certificato dell'emittente ({issuer_name}) non è nel file."
        return _IssuerLookup(None, problem, True)
    if link.status is LinkStatus.SIGNATURE_INVALID or link.issuer_index is None:
        problem = "Il certificato dell'emittente nel file non ha firmato questo certificato."
        return _IssuerLookup(None, problem, False)
    return _IssuerLookup(certs[link.issuer_index], None, False)


def _origin(loaded: _Loaded, issuer: x509.Certificate | None) -> str:
    if issuer is None:
        return ""
    found = loaded.from_lists.get(issuer.public_bytes(serialization.Encoding.DER))
    return found.origin if found is not None else ""


def plan_revocation_check(
    source: Path,
    password: str | None,
    cert_index: int,
    extra_issuer_files: Sequence[Path] = (),
    use_trust_lists: bool = False,
) -> RevocationPlan:
    """Prepara il controllo SENZA usare la rete: legge i file e raccoglie gli URL.

    Se l'emittente non è nel file il piano lo segnala (`issuer_missing`): l'interfaccia può
    chiedere all'utente il file della CA, o se cercarla nelle liste di fiducia UE importate
    (`use_trust_lists`), e rifare il piano.
    """
    loaded = _load_with_extra_issuers(
        source, password, extra_issuer_files, use_trust_lists, cert_index
    )
    certs, main_count = loaded.certs, loaded.main_count
    if not 0 <= cert_index < main_count:
        raise RevocationError("Il certificato richiesto non è presente nel file.")
    cert = certs[cert_index]
    urls = revocation_urls(cert)
    lookup = _find_issuer(certs, cert_index, bool(extra_issuer_files))
    problem, issuer_missing = lookup.problem, lookup.missing
    no_urls = (
        "Il certificato non indica nessun punto di distribuzione della CRL né server OCSP "
        "(http/https)."
    )
    if not urls.crl and not urls.ocsp and (problem is None or issuer_missing):
        # inutile chiedere il file della CA se poi non c'è nessun indirizzo da contattare
        problem, issuer_missing = no_urls, False
    return RevocationPlan(
        subject=_subject_label(cert),
        crl_urls=urls.crl,
        ocsp_urls=urls.ocsp,
        unsupported_urls=urls.unsupported,
        problem=problem,
        issuer_missing=issuer_missing,
        issuer_name=cert.issuer.rfc4514_string(),
        issuer_origin=_origin(loaded, lookup.issuer),
    )


@dataclass(frozen=True)
class _Prepared:
    cert: x509.Certificate
    issuer: x509.Certificate
    urls: list[str]  # gli URL del piano che compaiono davvero nel certificato


def _prepare(
    plan: RevocationPlan,
    method: RevocationMethod,
    source: Path,
    password: str | None,
    cert_index: int,
    extra_issuer_files: Sequence[Path],
    use_trust_lists: bool = False,
) -> _Prepared:
    """Controlli comuni prima di toccare la rete. Non usa la rete."""
    if not plan.can_check(method):
        raise RevocationError(plan.unavailable_reason(method) or "Nessun URL da contattare.")
    loaded = _load_with_extra_issuers(
        source, password, extra_issuer_files, use_trust_lists, cert_index
    )
    certs, main_count = loaded.certs, loaded.main_count
    if not 0 <= cert_index < main_count:
        raise RevocationError("Il certificato richiesto non è presente nel file.")
    cert = certs[cert_index]
    lookup = _find_issuer(certs, cert_index, bool(extra_issuer_files))
    if lookup.issuer is None:
        raise RevocationError(lookup.problem or "Emittente non trovato.")
    urls = allowed_urls(cert, method, plan.urls_for(method))
    if not urls:
        raise RevocationError("Gli URL del piano non corrispondono a quelli del certificato.")
    return _Prepared(cert, lookup.issuer, urls)


def crl_for_certificate(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    urls: Sequence[str],
    *,
    fetch: Fetcher = network.fetch,
    now: datetime | None = None,
) -> CrlOutcome:
    """Scarica la CRL (si ferma al primo URL che dà una CRL valida) e valuta `cert`. USA LA RETE.

    Chi la chiama deve aver ottenuto il consenso dell'utente e passare solo URL scritti nel
    certificato (vedi `allowed_urls`).
    """
    attempts: list[UrlAttempt] = []
    fallback: CrlOutcome | None = None
    for url in urls:
        try:
            response = fetch(url, accept=CRL_ACCEPT)
            check = evaluate_crl(load_crl(response.body), cert, issuer, now)
        except CerToolError as exc:
            attempts.append(UrlAttempt(url, str(exc)))
            continue
        outcome = CrlOutcome(url, check, tuple(attempts), response.body)
        if check.signature_valid:
            log.info("Verifica CRL completata: %s", check.status.value)
            return outcome
        fallback = fallback or outcome  # CRL leggibile ma con firma non valida: si prova il resto
        attempts.append(UrlAttempt(url, "La firma della CRL non è valida."))
    if fallback is not None:
        log.info("Verifica CRL completata con firma non valida: %s", fallback.check.status.value)
        return fallback
    log.info("Verifica CRL non riuscita: nessun URL utilizzabile")
    raise CrlUnavailableError(tuple(attempts))


def ocsp_for_certificate(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    urls: Sequence[str],
    *,
    fetch: Fetcher = network.fetch,
    now: datetime | None = None,
) -> OcspOutcome:
    """Interroga i server OCSP (si ferma al primo con firma valida) e valuta `cert`. USA LA RETE.

    Alla richiesta si affida soltanto l'identificativo del certificato (vedi
    `build_ocsp_request`). Stesse regole di `crl_for_certificate` sul consenso e sugli URL.
    """
    return ocsp_query(
        build_ocsp_request(cert, issuer),
        urls,
        lambda body: evaluate_ocsp(body, cert, issuer, now),
        fetch=fetch,
    )


def ocsp_query(
    request: bytes,
    urls: Sequence[str],
    evaluate: Callable[[bytes], OcspCheck],
    *,
    fetch: Fetcher | None = None,
) -> OcspOutcome:
    """Invia `request` ai server OCSP e valuta la risposta con `evaluate`. USA LA RETE."""
    fetch = fetch or network.fetch
    attempts: list[UrlAttempt] = []
    fallback: OcspOutcome | None = None
    for url in urls:
        try:
            response = fetch(
                url,
                method="POST",
                body=request,
                content_type=OCSP_REQUEST_TYPE,
                accept=OCSP_RESPONSE_TYPE,
            )
            check = evaluate(response.body)
        except CerToolError as exc:
            attempts.append(UrlAttempt(url, str(exc)))
            continue
        outcome = OcspOutcome(url, check, tuple(attempts), response.body)
        if check.signature_valid:
            log.info("Verifica OCSP completata: %s", check.status.value)
            return outcome
        fallback = fallback or outcome  # risposta leggibile ma non verificabile: si prova il resto
        attempts.append(UrlAttempt(url, "La firma della risposta OCSP non è valida."))
    if fallback is not None:
        log.info("Verifica OCSP completata senza firma valida: %s", fallback.check.status.value)
        return fallback
    log.info("Verifica OCSP non riuscita: nessun server utilizzabile")
    raise OcspUnavailableError(tuple(attempts))


def validate_server_url(url: str) -> str:
    """L'indirizzo pulito di un server scritto dall'utente, o CerToolError. Non usa la rete."""
    try:
        return network.validate_url(url)
    except network.NetworkError as exc:
        raise CerToolError(f"Indirizzo del server non valido: {exc}") from exc


def allowed_urls(
    cert: x509.Certificate, method: RevocationMethod, planned: Sequence[str]
) -> list[str]:
    """Degli URL pianificati, solo quelli scritti davvero nel certificato (mai altri)."""
    found = revocation_urls(cert)
    allowed = set(found.crl if method is RevocationMethod.CRL else found.ocsp)
    return [u for u in planned if u in allowed]


def check_crl(
    plan: RevocationPlan,
    source: Path,
    password: str | None,
    cert_index: int,
    *,
    extra_issuer_files: Sequence[Path] = (),
    use_trust_lists: bool = False,
    fetch: Fetcher = network.fetch,
    now: datetime | None = None,
) -> CrlOutcome:
    """Scarica la CRL e valuta lo stato del certificato. USA LA RETE.

    Da chiamare solo dopo la conferma dell'utente sul `plan`. Contatta solo gli URL del
    piano che compaiono davvero nel certificato. `extra_issuer_files` sono gli stessi file
    di CA usati per costruire il piano.
    """
    prepared = _prepare(
        plan,
        RevocationMethod.CRL,
        source,
        password,
        cert_index,
        extra_issuer_files,
        use_trust_lists,
    )
    return crl_for_certificate(prepared.cert, prepared.issuer, prepared.urls, fetch=fetch, now=now)


def check_ocsp(
    plan: RevocationPlan,
    source: Path,
    password: str | None,
    cert_index: int,
    *,
    extra_issuer_files: Sequence[Path] = (),
    use_trust_lists: bool = False,
    fetch: Fetcher = network.fetch,
    now: datetime | None = None,
) -> OcspOutcome:
    """Interroga il server OCSP e valuta lo stato del certificato. USA LA RETE.

    Da chiamare solo dopo la conferma dell'utente sul `plan`. Contatta solo i server OCSP
    del piano che compaiono davvero nel certificato (estensione AIA).
    """
    prepared = _prepare(
        plan,
        RevocationMethod.OCSP,
        source,
        password,
        cert_index,
        extra_issuer_files,
        use_trust_lists,
    )
    return ocsp_for_certificate(prepared.cert, prepared.issuer, prepared.urls, fetch=fetch, now=now)
