"""Caso d'uso: liste di fiducia UE (importazione, elenco) e ricerca dell'emittente.

Le liste sono file XML pubblici (ETSI TS 119 612) che l'utente importa da disco. Questo modulo
non usa la rete. La firma XML delle liste si verifica in `trustlist_signature`.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509

from certool.core.errors import CerToolError, FormatNotRecognizedError
from certool.core.trustlist import (
    Hit,
    Lookup,
    Match,
    TrustList,
    Verdict,
    find_issuer,
    load_service_certificate,
    parse_trust_list,
)
from certool.infrastructure import trustlist_store
from certool.infrastructure.files import write_file
from certool.services.trustlist_signature import (
    ListSignature,
    evaluate_signatures,
    signature_note,
)

__all__ = [
    "CaFromList",
    "Hit",
    "IssuerReport",
    "Lookup",
    "Match",
    "TrustListInfo",
    "Verdict",
    "import_trust_list",
    "find_ca_certificates",
    "import_trust_list_bytes",
    "lists_signature_note",
    "list_trust_lists",
    "lookup_issuer",
    "lookup_text",
    "remove_trust_list",
    "save_lookup_text",
]

_CACHE: dict[str, TrustList] = {}  # sha256 -> lista già letta (le liste pesano molti MB)


@dataclass(frozen=True)
class TrustListInfo:
    sha256: str
    territory: str
    operator: str
    list_type: str
    sequence_number: int | None
    issued: datetime | None
    next_update: datetime | None
    expired: bool
    providers: int
    services: int
    qualified_cas: int  # servizi CA/QC
    signed: bool  # l'elemento Signature c'è (da solo non dice che sia verificata)
    is_list_of_lists: bool
    size: int
    signature: ListSignature | None = None  # esito della verifica della firma XML


def _info(
    trust_list: TrustList, now: datetime | None = None, signature: ListSignature | None = None
) -> TrustListInfo:
    services = [s for p in trust_list.providers for s in p.services]
    return TrustListInfo(
        sha256=trust_list.sha256,
        territory=trust_list.territory,
        operator=trust_list.operator,
        list_type=trust_list.list_type,
        sequence_number=trust_list.sequence_number,
        issued=trust_list.issued,
        next_update=trust_list.next_update,
        expired=trust_list.expired(now),
        providers=len(trust_list.providers),
        services=len(services),
        qualified_cas=sum(1 for s in services if s.is_qualified_ca),
        signed=trust_list.signed,
        is_list_of_lists=trust_list.is_list_of_lists,
        size=trust_list.size,
        signature=signature,
    )


def _load(sha256: str, data: bytes) -> TrustList | None:
    if sha256 in _CACHE:
        return _CACHE[sha256]
    try:
        parsed = parse_trust_list(data)
    except CerToolError:
        return None
    _CACHE[sha256] = parsed
    return parsed


def load_trust_lists() -> list[TrustList]:
    """Le liste dell'archivio (quelle illeggibili si ignorano), con le più recenti per prime."""
    result = []
    for path in trustlist_store.list_files():
        data = trustlist_store.read_stored(path)
        if data is None:
            continue
        if (parsed := _load(path.stem, data)) is not None:
            result.append(parsed)
    return sorted(result, key=lambda t: (t.territory, -(t.issued.timestamp() if t.issued else 0)))


def list_trust_lists() -> tuple[TrustListInfo, ...]:
    lists = load_trust_lists()
    signatures = evaluate_signatures(lists)
    return tuple(_info(t, signature=signatures.get(t.sha256)) for t in lists)


def lists_signature_note() -> str:
    """Una frase sullo stato della firma XML delle liste importate (per i rapporti)."""
    lists = load_trust_lists()
    return signature_note(lists, evaluate_signatures(lists))


def import_trust_list_bytes(data: bytes) -> tuple[TrustListInfo, TrustListInfo | None]:
    """Importa una lista già in memoria. Restituisce (importata, lista sostituita se c'era).

    Per ogni Paese e tipo di lista si tiene una sola versione: la più recente. Una lista più
    vecchia di quella già presente non si importa.
    """
    parsed = parse_trust_list(data)
    if parsed.providers == () and parsed.pointers == ():
        raise FormatNotRecognizedError("La lista non contiene né prestatori né puntatori.")
    replaced: TrustListInfo | None = None
    for existing in load_trust_lists():
        if existing.territory != parsed.territory or existing.list_type != parsed.list_type:
            continue
        if existing.sha256 == parsed.sha256:
            return _info(parsed), None  # già presente
        if existing.issued and parsed.issued and existing.issued > parsed.issued:
            raise CerToolError(
                f"Nell'archivio c'è già una lista di {parsed.territory} più recente "
                f"(emessa il {existing.issued:%d/%m/%Y}, questa il {parsed.issued:%d/%m/%Y})."
            )
        replaced = _info(existing)
        trustlist_store.delete(existing.sha256)
        _CACHE.pop(existing.sha256, None)
    trustlist_store.store(parsed.sha256, data)
    _CACHE[parsed.sha256] = parsed
    return _info(parsed), replaced


def import_trust_list(path: Path) -> tuple[TrustListInfo, TrustListInfo | None]:
    """Importa una lista da un file XML scelto dall'utente (sola lettura del file)."""
    return import_trust_list_bytes(trustlist_store.read_candidate(path))


def remove_trust_list(sha256: str) -> bool:
    _CACHE.pop(sha256, None)
    return trustlist_store.delete(sha256)


# --- ricerca ---


def service_certificates(
    at: datetime | None = None, *, only_verified: bool = False
) -> tuple[x509.Certificate, ...]:
    """I certificati dei servizi CA/QC con stato attivo alla data `at`, dalle liste importate.

    Servono come ancore facoltative nella validazione del percorso. Con `only_verified` si
    usano solo le liste la cui firma XML è verificata; altrimenti è una scelta dell'utente
    fidarsi anche delle altre.
    """
    moment = at or datetime.now(UTC)
    found: dict[bytes, x509.Certificate] = {}
    lists = load_trust_lists()
    signatures = evaluate_signatures(lists) if only_verified else {}
    for trust_list in lists:
        if trust_list.is_list_of_lists:
            continue
        if only_verified and not (
            trust_list.sha256 in signatures and signatures[trust_list.sha256].verified
        ):
            continue
        for provider in trust_list.providers:
            for service in provider.services:
                period = service.status_at(moment)
                if not service.is_qualified_ca or period is None or not period.active:
                    continue
                for der in service.identity.certificates:
                    if der not in found and (cert := load_service_certificate(der)) is not None:
                        found[der] = cert
    return tuple(found.values())


@dataclass(frozen=True)
class CaFromList:
    """Un certificato di CA trovato nelle liste importate, con la sua provenienza."""

    certificate: x509.Certificate
    territory: str
    provider: str
    service: str
    signature: ListSignature | None  # stato della firma XML della lista di provenienza

    @property
    def origin(self) -> str:
        text = f"liste di fiducia UE, {self.territory}: {self.provider} - {self.service}"
        if self.signature is not None and not self.signature.verified:
            text += f" (la firma XML della lista non è verificata: {self.signature.status.value})"
        return text


def find_ca_certificates(
    issuer: x509.Name | None = None, at: datetime | None = None
) -> tuple[CaFromList, ...]:
    """I certificati di CA delle liste importate attivi alla data `at`.

    Con `issuer` solo quelli il cui nome è `issuer`; senza, tutti. Nessuna rete. Chi li usa per
    verificare un certificato deve comunque controllare la firma di quel certificato.
    """
    moment = at or datetime.now(UTC)
    found: dict[bytes, CaFromList] = {}
    lists = load_trust_lists()
    signatures = evaluate_signatures(lists)
    for trust_list in lists:
        if trust_list.is_list_of_lists:
            continue
        for provider in trust_list.providers:
            for service in provider.services:
                period = service.status_at(moment)
                if not service.is_qualified_ca or period is None or not period.active:
                    continue
                for der in service.identity.certificates:
                    if der in found:
                        continue
                    cert = load_service_certificate(der)
                    if cert is not None and (issuer is None or cert.subject == issuer):
                        found[der] = CaFromList(
                            cert,
                            trust_list.territory,
                            provider.name,
                            service.name,
                            signatures.get(trust_list.sha256),
                        )
    return tuple(found.values())


@dataclass(frozen=True)
class IssuerReport:
    lookup: Lookup
    lists: tuple[TrustListInfo, ...]  # le liste in cui si è cercato
    warnings: tuple[str, ...]


def lookup_issuer(
    cert_der: bytes,
    issuer_der: Sequence[bytes] = (),
    at: datetime | None = None,
) -> IssuerReport:
    """Cerca nelle liste importate chi ha emesso il certificato, e lo stato del servizio."""
    cert = x509.load_der_x509_certificate(cert_der)
    issuers = [x509.load_der_x509_certificate(d) for d in issuer_der]
    all_lists = load_trust_lists()
    searchable = [t for t in all_lists if not t.is_list_of_lists]
    lookup = find_issuer(searchable, cert, at or datetime.now(UTC), issuers)
    signatures = evaluate_signatures(all_lists)
    infos = tuple(_info(t, lookup.date, signatures.get(t.sha256)) for t in searchable)
    warnings: list[str] = []
    if not searchable:
        warnings.append(
            "Nessuna lista di fiducia importata: importa le liste dei Paesi (Fiducia → "
            "«Liste di fiducia UE...») per poter cercare l'emittente."
        )
    elif not all(i.signature is not None and i.signature.verified for i in infos):
        warnings.append(signature_note(searchable, signatures))
    expired = [i.territory for i in infos if i.expired]
    if expired:
        warnings.append(
            "Liste scadute (prossimo aggiornamento già passato): "
            + ", ".join(sorted(expired))
            + "."
        )
    if lookup.verdict is Verdict.NOT_FOUND and searchable:
        territories = sorted({i.territory for i in infos})
        warnings.append(
            "L'emittente non risulta nelle liste importate (" + ", ".join(territories) + "): "
            "può mancare la lista del suo Paese."
        )
    return IssuerReport(lookup, infos, tuple(warnings))


def _date(value: datetime | None) -> str:
    return f"{value:%d/%m/%Y}" if value else "data non indicata"


def lookup_text(report: IssuerReport) -> str:
    """Il risultato come testo (solo dati pubblici)."""
    lookup = report.lookup
    lines = [
        "Ricerca dell'emittente nelle liste di fiducia UE",
        f"Esito: {lookup.verdict.value}",
        f"Data di riferimento: {lookup.date:%d/%m/%Y}; "
        f"emissione del certificato: {lookup.issuance:%d/%m/%Y}",
        f"Liste consultate: {lookup.lists_used}",
        "",
    ]
    for hit in lookup.hits:
        now = hit.status_at_date.label if hit.status_at_date else "non ancora presente"
        then = hit.status_at_issuance.label if hit.status_at_issuance else "non ancora presente"
        lines += [
            f"Prestatore: {hit.provider.name} ({hit.list_territory})",
            f"  Servizio: {hit.service.name} - {hit.service.type_label}",
            f"  Riconosciuto per: {hit.via.value}",
            f"  Stato alla data di riferimento: {now}",
            f"  Stato all'emissione del certificato: {then}",
            "",
        ]
    if report.warnings:
        lines.append("Avvertenze:")
        lines += [f"  - {w}" for w in report.warnings]
    return "\n".join(lines) + "\n"


def save_lookup_text(report: IssuerReport, destination: Path) -> None:
    write_file(destination, lookup_text(report).encode("utf-8"))
