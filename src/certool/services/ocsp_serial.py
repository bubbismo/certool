"""Caso d'uso: verifica OCSP di un numero di serie, avendo solo la CA emittente.

Serve quando non si ha il certificato ma si conosce il seriale (per esempio da un elenco o da
un verbale): bastano il certificato della CA, da file o dalle liste di fiducia UE importate, e
il numero di serie, in esadecimale o in decimale.

Rete: come per ogni verifica di revoca, solo su richiesta esplicita e dopo il consenso, che
elenca l'indirizzo e cosa viaggia. Qui l'indirizzo del server OCSP non può venire dal
certificato (non c'è): lo scrive l'utente, e solo quello viene contattato.
"""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path

from cryptography import x509

from certool.core.certificate import load_certificates
from certool.core.errors import CerToolError, FormatNotRecognizedError
from certool.core.ocsp import build_ocsp_request_for_serial, evaluate_ocsp_for_serial
from certool.core.pkcs12 import looks_like_pkcs12
from certool.infrastructure.files import read_file
from certool.services.revocation import Fetcher, OcspOutcome, ocsp_query, validate_server_url
from certool.services.trustlist import CaFromList, find_ca_certificates

MAX_SERIAL_BITS = 160  # RFC 5280: al più 20 byte


class SerialFormat(Enum):
    AUTO = "automatico"
    HEX = "esadecimale"
    DECIMAL = "decimale"


def parse_serial(text: str, fmt: SerialFormat = SerialFormat.AUTO) -> int:
    """Legge un numero di serie scritto in esadecimale o in decimale.

    Si ignorano spazi e due punti («0A:BC»); «0x» indica l'esadecimale. In modo automatico è
    esadecimale se c'è «0x», un due punti o una lettera da A a F; altrimenti, con sole cifre,
    è decimale (è il solo caso ambiguo: chi ha un seriale esadecimale di sole cifre sceglie il
    formato a mano).
    """
    cleaned = re.sub(r"[\s:]", "", text.strip())
    prefixed = cleaned.lower().startswith("0x")
    body = cleaned[2:] if prefixed else cleaned
    if not body:
        raise CerToolError("Scrivi il numero di serie.")
    if fmt is SerialFormat.AUTO:
        is_hex = prefixed or ":" in text or re.search(r"[a-fA-F]", body) is not None
    else:
        is_hex = fmt is SerialFormat.HEX
    try:
        value = int(body, 16 if is_hex else 10)
    except ValueError:
        kind = "esadecimale" if is_hex else "decimale"
        raise CerToolError(f"«{text.strip()}» non è un numero di serie {kind} valido.") from None
    if value <= 0:
        raise CerToolError("Il numero di serie deve essere maggiore di zero.")
    if value.bit_length() > MAX_SERIAL_BITS:
        raise CerToolError("Il numero di serie è troppo lungo (al più 20 byte).")
    return value


def serial_hex(value: int) -> str:
    text = f"{value:X}"
    return text if len(text) % 2 == 0 else "0" + text


# --- la CA ---


def load_ca_file(path: Path) -> x509.Certificate:
    """Il certificato della CA contenuto nel file (PEM o DER). Solo lettura dal disco."""
    data = read_file(path)
    if looks_like_pkcs12(data):
        raise FormatNotRecognizedError(
            "Un P12 può contenere chiavi private: usa il solo certificato della CA in PEM o DER."
        )
    certs = load_certificates(data)
    if not certs:
        raise FormatNotRecognizedError("Il file non contiene certificati.")
    cas = [c for c in certs if _may_be_ca(c)]
    if len(cas) != 1:
        raise CerToolError(
            "Il file contiene "
            + (f"{len(cas)} certificati di CA" if cas else "solo certificati che non sono di CA")
            + ": serve un file con la sola CA emittente."
        )
    return cas[0]


@dataclass(frozen=True)
class CaChoice:
    """La CA scelta dall'utente e da dove viene (l'interfaccia non tocca il certificato)."""

    certificate: x509.Certificate
    origin: str

    @property
    def subject(self) -> str:
        return self.certificate.subject.rfc4514_string()


def ca_from_file(path: Path) -> CaChoice:
    return CaChoice(load_ca_file(path), f"file {path.name}")


def ca_from_list(found: CaFromList) -> CaChoice:
    return CaChoice(found.certificate, found.origin)


def _may_be_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return True  # le vecchie radici v1 non hanno basicConstraints


def listed_cas(at: datetime | None = None) -> tuple[CaFromList, ...]:
    """Tutti i certificati di CA delle liste di fiducia importate (in locale, senza rete)."""
    return tuple(
        sorted(
            find_ca_certificates(None, at),
            key=lambda c: (c.territory, c.provider.lower(), c.certificate.subject.rfc4514_string()),
        )
    )


# --- piano e verifica ---


@dataclass(frozen=True)
class SerialOcspPlan:
    """Cosa verrebbe contattato e cosa viaggerebbe: da mostrare prima del consenso."""

    issuer_subject: str
    issuer_origin: str  # «file ...» oppure la provenienza dalle liste UE
    serial: int
    url: str

    @property
    def serial_hex(self) -> str:
        return serial_hex(self.serial)

    @property
    def subject(self) -> str:
        return f"seriale {self.serial_hex} emesso da {self.issuer_subject}"


def plan_serial_check(
    issuer: x509.Certificate, serial: int, url: str, origin: str = ""
) -> SerialOcspPlan:
    """Prepara la verifica SENZA usare la rete: controlla l'indirizzo e il seriale."""
    if not 0 < serial < 1 << MAX_SERIAL_BITS:
        raise CerToolError("Il numero di serie non è valido.")
    clean = validate_server_url(url)
    return SerialOcspPlan(issuer.subject.rfc4514_string(), origin, serial, clean)


def check_ocsp_serial(
    plan: SerialOcspPlan,
    issuer: x509.Certificate,
    *,
    fetch: Fetcher | None = None,
    now: datetime | None = None,
) -> OcspOutcome:
    """Interroga il server OCSP del piano per il seriale e valuta la risposta. USA LA RETE.

    Da chiamare solo dopo la conferma dell'utente sul `plan`. Contatta soltanto `plan.url`.
    La richiesta contiene l'hash del nome e della chiave della CA e il seriale: nient'altro.
    """
    request = build_ocsp_request_for_serial(plan.serial, issuer)
    return ocsp_query(
        request,
        [plan.url],
        lambda body: evaluate_ocsp_for_serial(body, plan.serial, issuer, now),
        fetch=fetch,
    )


__all__ = [
    "CaChoice",
    "CaFromList",
    "SerialFormat",
    "SerialOcspPlan",
    "ca_from_file",
    "ca_from_list",
    "check_ocsp_serial",
    "listed_cas",
    "load_ca_file",
    "parse_serial",
    "plan_serial_check",
    "serial_hex",
]
