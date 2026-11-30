"""Caso d'uso: verifica dello stato di revoca di un certificato (CRL).

È l'unico caso d'uso che usa la rete, e solo su richiesta esplicita: l'interfaccia prima
costruisce un *piano* con gli URL del certificato, li mostra all'utente e solo dopo la sua
conferma chiama `check_crl`. Vengono contattati solo gli URL del piano che sono davvero
scritti nel certificato; non viene inviato nulla del certificato, né chiavi o password.
"""

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from cryptography import x509

from certool.core.certificate import load_certificates
from certool.core.errors import CerToolError
from certool.core.models import LinkStatus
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

log = logging.getLogger("certool.services.revocation")

CRL_ACCEPT = "application/pkix-crl, application/x-pkcs7-crl, */*;q=0.1"

Fetcher = Callable[..., network.Response]


class RevocationError(CerToolError):
    """Non è stato possibile completare la verifica di revoca."""


@dataclass(frozen=True)
class UrlAttempt:
    url: str
    error: str  # perché questo URL non ha dato una CRL utilizzabile


class CrlUnavailableError(RevocationError):
    """Nessuno degli URL ha fornito una CRL utilizzabile."""

    def __init__(self, attempts: tuple[UrlAttempt, ...]) -> None:
        detail = "\n".join(f"• {a.url}\n  {a.error}" for a in attempts)
        super().__init__(f"Impossibile ottenere una CRL utilizzabile.\n{detail}")
        self.attempts = attempts


@dataclass(frozen=True)
class RevocationPlan:
    """Cosa verrebbe contattato: da mostrare all'utente prima di qualsiasi richiesta."""

    subject: str
    crl_urls: tuple[str, ...]
    ocsp_urls: tuple[str, ...]
    unsupported_urls: tuple[str, ...]  # nel certificato, ma non contattabili (es. ldap://)
    problem: str | None  # motivo per cui la verifica non si può fare, se c'è
    # True se l'unico ostacolo è l'assenza del certificato dell'emittente: si può rimediare
    # chiedendo all'utente il file della CA
    issuer_missing: bool = False
    issuer_name: str = ""  # nome dell'emittente atteso, da mostrare per scegliere il file giusto

    @property
    def can_check_crl(self) -> bool:
        return self.problem is None and bool(self.crl_urls)


@dataclass(frozen=True)
class CrlOutcome:
    url: str  # la CRL effettivamente usata
    check: CrlCheck
    failed_attempts: tuple[UrlAttempt, ...]  # URL provati prima che andasse a buon fine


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


def _load_with_extra_issuers(
    source: Path, password: str | None, extra_issuer_files: Sequence[Path]
) -> tuple[list[x509.Certificate], int]:
    """(tutti i certificati, quanti sono quelli del file principale).

    Dopo quelli del file principale vengono i certificati dei file di CA scelti dall'utente.

    I file aggiuntivi servono SOLO a trovare l'emittente: restano in coda, così gli indici
    dei certificati del file principale non cambiano. Si leggono dal disco, mai dalla rete.
    """
    certs = _load_certificates(source, password)
    main_count = len(certs)
    for path in extra_issuer_files:
        certs.extend(load_certificates(read_file(path)))
    return certs, main_count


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


def plan_revocation_check(
    source: Path,
    password: str | None,
    cert_index: int,
    extra_issuer_files: Sequence[Path] = (),
) -> RevocationPlan:
    """Prepara il controllo SENZA usare la rete: legge i file e raccoglie gli URL.

    Se l'emittente non è nel file il piano lo segnala (`issuer_missing`): l'interfaccia può
    chiedere all'utente il file della CA e rifare il piano passandolo in `extra_issuer_files`.
    """
    certs, main_count = _load_with_extra_issuers(source, password, extra_issuer_files)
    if not 0 <= cert_index < main_count:
        raise RevocationError("Il certificato richiesto non è presente nel file.")
    cert = certs[cert_index]
    urls = revocation_urls(cert)
    lookup = _find_issuer(certs, cert_index, bool(extra_issuer_files))
    problem, issuer_missing = lookup.problem, lookup.missing
    no_urls = "Il certificato non indica nessun punto di distribuzione della CRL (http/https)."
    if not urls.crl and (problem is None or issuer_missing):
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
    )


def check_crl(
    plan: RevocationPlan,
    source: Path,
    password: str | None,
    cert_index: int,
    *,
    extra_issuer_files: Sequence[Path] = (),
    fetch: Fetcher = network.fetch,
    now: datetime | None = None,
) -> CrlOutcome:
    """Scarica la CRL e valuta lo stato del certificato. USA LA RETE.

    Da chiamare solo dopo la conferma dell'utente sul `plan`. Contatta solo gli URL del
    piano che compaiono davvero nel certificato. `extra_issuer_files` sono gli stessi file
    di CA usati per costruire il piano.
    """
    if not plan.can_check_crl:
        raise RevocationError(plan.problem or "Nessun URL della CRL da contattare.")
    certs, main_count = _load_with_extra_issuers(source, password, extra_issuer_files)
    if not 0 <= cert_index < main_count:
        raise RevocationError("Il certificato richiesto non è presente nel file.")
    cert = certs[cert_index]
    lookup = _find_issuer(certs, cert_index, bool(extra_issuer_files))
    issuer = lookup.issuer
    if issuer is None:
        raise RevocationError(lookup.problem or "Emittente non trovato.")
    allowed = set(revocation_urls(cert).crl)
    urls = [u for u in plan.crl_urls if u in allowed]
    if not urls:
        raise RevocationError("Gli URL del piano non corrispondono a quelli del certificato.")

    attempts: list[UrlAttempt] = []
    fallback: CrlOutcome | None = None
    for url in urls:
        try:
            response = fetch(url, accept=CRL_ACCEPT)
            check = evaluate_crl(load_crl(response.body), cert, issuer, now)
        except CerToolError as exc:
            attempts.append(UrlAttempt(url, str(exc)))
            continue
        outcome = CrlOutcome(url, check, tuple(attempts))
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
