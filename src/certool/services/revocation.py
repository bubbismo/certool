"""Caso d'uso: verifica dello stato di revoca di un certificato (CRL).

È l'unico caso d'uso che usa la rete, e solo su richiesta esplicita: l'interfaccia prima
costruisce un *piano* con gli URL del certificato, li mostra all'utente e solo dopo la sua
conferma chiama `check_crl`. Vengono contattati solo gli URL del piano che sono davvero
scritti nel certificato; non viene inviato nulla del certificato, né chiavi o password.
"""

import logging
from collections.abc import Callable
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


def _find_issuer(
    certs: list[x509.Certificate], index: int
) -> tuple[x509.Certificate | None, str | None]:
    """(certificato dell'emittente, motivo per cui manca) per `certs[index]`."""
    link = verify_chain(certs).links[index]
    if link.status is LinkStatus.SELF_SIGNED_OK:
        return None, "È una radice autofirmata: non ha uno stato di revoca da verificare."
    if link.status is LinkStatus.ISSUER_MISSING:
        return None, (
            "Il certificato dell'emittente non è nel file: servono entrambi. "
            "Apri un file che contenga anche la catena (per esempio il P12 completo)."
        )
    if link.status is LinkStatus.SIGNATURE_INVALID or link.issuer_index is None:
        return None, "Il certificato dell'emittente nel file non ha firmato questo certificato."
    return certs[link.issuer_index], None


def plan_revocation_check(source: Path, password: str | None, cert_index: int) -> RevocationPlan:
    """Prepara il controllo SENZA usare la rete: legge il file e raccoglie gli URL."""
    certs = _load_certificates(source, password)
    if not 0 <= cert_index < len(certs):
        raise RevocationError("Il certificato richiesto non è presente nel file.")
    cert = certs[cert_index]
    urls = revocation_urls(cert)
    _, problem = _find_issuer(certs, cert_index)
    if problem is None and not urls.crl:
        problem = "Il certificato non indica nessun punto di distribuzione della CRL (http/https)."
    return RevocationPlan(
        subject=_subject_label(cert),
        crl_urls=urls.crl,
        ocsp_urls=urls.ocsp,
        unsupported_urls=urls.unsupported,
        problem=problem,
    )


def check_crl(
    plan: RevocationPlan,
    source: Path,
    password: str | None,
    cert_index: int,
    *,
    fetch: Fetcher = network.fetch,
    now: datetime | None = None,
) -> CrlOutcome:
    """Scarica la CRL e valuta lo stato del certificato. USA LA RETE.

    Da chiamare solo dopo la conferma dell'utente sul `plan`. Contatta solo gli URL del
    piano che compaiono davvero nel certificato.
    """
    if not plan.can_check_crl:
        raise RevocationError(plan.problem or "Nessun URL della CRL da contattare.")
    certs = _load_certificates(source, password)
    cert = certs[cert_index]
    issuer, problem = _find_issuer(certs, cert_index)
    if issuer is None:
        raise RevocationError(problem or "Emittente non trovato.")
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
