"""Liste di fiducia (Trusted List) secondo ETSI TS 119 612: lettura e ricerca dell'emittente.

Lavora su byte XML già in memoria: nessuna rete. L'XML si legge con `defusedxml` (niente
entità esterne né espansioni). La firma XML della lista NON viene verificata da questo modulo:
una lista letta da qui è «non verificata» finché non si controlla la firma.

Una lista elenca i prestatori di servizi fiduciari (TSP) di un Paese, ciascuno con i suoi
servizi (per esempio l'emissione di certificati qualificati, tipo «CA/QC»). Ogni servizio ha uno
stato (concesso, ritirato...) con la data di inizio e lo storico, e un'identità digitale
(certificato, nome del soggetto o identificativo della chiave) con cui si riconosce la CA.
"""

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from xml.etree.ElementTree import Element  # solo il tipo: la lettura passa da defusedxml

from asn1crypto.x509 import Certificate as Asn1Certificate
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from certool.core.errors import FormatNotRecognizedError

_TYPE_PREFIX = "http://uri.etsi.org/TrstSvc/Svctype/"
_STATUS_PREFIXES = (
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/",
    "http://uri.etsi.org/TrstSvc/Svcstatus/",
)

# Tipi di servizio più comuni (codice senza il prefisso ETSI) con la descrizione in italiano
SERVICE_TYPES = {
    "CA/QC": "Emissione di certificati qualificati (CA/QC)",
    "CA/PKC": "Emissione di certificati non qualificati (CA/PKC)",
    "TSA/QTST": "Marche temporali qualificate (TSA/QTST)",
    "TSA": "Marche temporali non qualificate (TSA)",
    "TSA/TSS-QC": "Marche temporali, servizio per certificati qualificati (TSA/TSS-QC)",
    "TSA/TSS-AdESQCandQES": "Marche temporali, servizio per AdES e QES (TSA/TSS-AdESQCandQES)",
    "Certstatus/OCSP/QC": "Stato dei certificati qualificati via OCSP (OCSP/QC)",
    "Certstatus/CRL/QC": "Stato dei certificati qualificati via CRL (CRL/QC)",
    "Certstatus/OCSP": "Stato dei certificati via OCSP",
    "Certstatus/CRL": "Stato dei certificati via CRL",
    "EDS/Q": "Recapito elettronico certificato qualificato (EDS/Q)",
    "PSES/Q": "Conservazione qualificata di firme e sigilli (PSES/Q)",
    "QESValidation/Q": "Convalida qualificata di firme e sigilli (QESValidation/Q)",
    "RemoteQSCDManagement/Q": "Gestione a distanza di QSCD (RemoteQSCDManagement/Q)",
    "Archiv": "Conservazione (Archiv)",
    "NationalRootCA-QC": "Radice nazionale per certificati qualificati (NationalRootCA-QC)",
}

# Stati: codice → (descrizione in italiano, il servizio è considerato attivo?)
STATUSES = {
    "granted": ("concesso (qualificato)", True),
    "withdrawn": ("ritirato", False),
    "recognisedatnationallevel": ("riconosciuto a livello nazionale", True),
    "deprecatedatnationallevel": ("non più riconosciuto a livello nazionale", False),
    "setbynationallaw": ("stabilito dalla legge nazionale", True),
    "deprecatedbynationallaw": ("revocato dalla legge nazionale", False),
    "supervisionincessation": ("vigilanza in cessazione", False),
    "supervisionceased": ("vigilanza cessata", False),
    "accredited": ("accreditato", True),
    "accreditationceased": ("accreditamento cessato", False),
    "accreditationrevoked": ("accreditamento revocato", False),
}

# Estensioni che dicono a cosa serve un servizio qualificato (URI senza il prefisso)
_ADDITIONAL_INFO = {
    "ForeSignatures": "firme elettroniche qualificate",
    "ForeSeals": "sigilli elettronici qualificati",
    "ForWebSiteAuthentication": "autenticazione di siti web",
    "RootCA-QC": "radice per certificati qualificati",
}


class Match(Enum):
    """Con che cosa un certificato è stato riconosciuto in una lista (dal più al meno forte)."""

    CERTIFICATE = "stesso certificato"
    PUBLIC_KEY = "stessa chiave pubblica"
    KEY_IDENTIFIER = "identificativo della chiave (SKI)"
    SUBJECT_NAME = "nome del soggetto"


class Verdict(Enum):
    QUALIFIED = "qualificato"  # servizio CA/QC con stato «concesso» alla data
    QUALIFIED_STATUS_LOST = "qualificato in passato, non alla data"
    NOT_QUALIFIED = "presente in lista ma non come servizio qualificato"
    NOT_FOUND = "non presente nelle liste"


@dataclass(frozen=True)
class StatusPeriod:
    """Uno stato di un servizio e da quando vale."""

    status: str  # URI completo
    start: datetime

    @property
    def code(self) -> str:
        return _code(self.status, _STATUS_PREFIXES)

    @property
    def label(self) -> str:
        return STATUSES.get(self.code, (self.code, False))[0]

    @property
    def active(self) -> bool:
        return STATUSES.get(self.code, ("", False))[1]


@dataclass(frozen=True)
class DigitalIdentity:
    certificates: tuple[bytes, ...] = ()  # DER
    subject_names: tuple[str, ...] = ()
    key_identifiers: tuple[bytes, ...] = ()


@dataclass(frozen=True)
class Service:
    type_uri: str
    names: tuple[tuple[str, str], ...]  # (lingua, testo)
    identity: DigitalIdentity
    current: StatusPeriod
    history: tuple[StatusPeriod, ...] = ()  # stati precedenti, dal più antico
    additional_info: tuple[str, ...] = ()  # URI di AdditionalServiceInformation
    qualifiers: tuple[str, ...] = ()  # URI dei Qualifier delle estensioni «Qualifications»

    @property
    def type_code(self) -> str:
        return _code(self.type_uri, (_TYPE_PREFIX,))

    @property
    def type_label(self) -> str:
        return SERVICE_TYPES.get(self.type_code, self.type_code)

    @property
    def name(self) -> str:
        return _pick(self.names)

    @property
    def is_qualified_ca(self) -> bool:
        return self.type_code == "CA/QC"

    def status_at(self, when: datetime) -> StatusPeriod | None:
        """Lo stato in vigore alla data `when`, o None se il servizio non esisteva ancora."""
        periods = sorted((*self.history, self.current), key=lambda p: p.start)
        valid = [p for p in periods if p.start <= when]
        return valid[-1] if valid else None

    def purposes(self) -> tuple[str, ...]:
        found = []
        for uri in self.additional_info:
            tail = uri.rsplit("/", 1)[-1]
            found.append(_ADDITIONAL_INFO.get(tail, tail))
        return tuple(found)


@dataclass(frozen=True)
class Provider:
    names: tuple[tuple[str, str], ...]
    trade_names: tuple[str, ...]
    services: tuple[Service, ...]

    @property
    def name(self) -> str:
        return _pick(self.names)


@dataclass(frozen=True)
class Pointer:
    """Un puntatore a un'altra lista (nelle liste dei Paesi, la lista principale LOTL)."""

    url: str
    territory: str
    operator: str
    mime_type: str = ""
    certificates: tuple[bytes, ...] = ()  # certificati con cui è firmata quella lista


@dataclass(frozen=True)
class TrustList:
    territory: str  # «IT», «EU»...
    operator: str
    list_type: str
    sequence_number: int | None
    issued: datetime | None
    next_update: datetime | None
    providers: tuple[Provider, ...]
    pointers: tuple[Pointer, ...] = ()
    signed: bool = False  # c'è un elemento Signature (NON significa che sia verificato)
    sha256: str = ""
    size: int = 0

    @property
    def is_list_of_lists(self) -> bool:
        return bool(self.pointers) and not self.providers

    def expired(self, now: datetime | None = None) -> bool:
        return self.next_update is not None and (now or datetime.now(UTC)) > self.next_update


@dataclass(frozen=True)
class Hit:
    """Un servizio di una lista che corrisponde a un certificato."""

    list_territory: str
    provider: Provider
    service: Service
    via: Match
    status_at_date: StatusPeriod | None
    status_at_issuance: StatusPeriod | None

    @property
    def qualified_now(self) -> bool:
        return (
            self.service.is_qualified_ca
            and self.status_at_date is not None
            and self.status_at_date.code == "granted"
        )

    @property
    def qualified_at_issuance(self) -> bool:
        return (
            self.service.is_qualified_ca
            and self.status_at_issuance is not None
            and self.status_at_issuance.code == "granted"
        )


@dataclass(frozen=True)
class Lookup:
    verdict: Verdict
    hits: tuple[Hit, ...]
    date: datetime
    issuance: datetime
    lists_used: int


# --- lettura ---


def _local(tag: object) -> str:
    text = str(tag)
    return text.rsplit("}", 1)[-1]


def _children(element: Element, name: str) -> list[Element]:
    return [c for c in element if _local(c.tag) == name]


def _child(element: Element, name: str) -> Element | None:
    found = _children(element, name)
    return found[0] if found else None


def _text(element: Element | None) -> str:
    return (element.text or "").strip() if element is not None else ""


def _names(element: Element | None) -> tuple[tuple[str, str], ...]:
    """Le voci «Name» con la lingua (xml:lang)."""
    if element is None:
        return ()
    result = []
    for name in _children(element, "Name"):
        lang = name.attrib.get("{http://www.w3.org/XML/1998/namespace}lang", "")
        if _text(name):
            result.append((lang, _text(name)))
    return tuple(result)


def _pick(names: tuple[tuple[str, str], ...]) -> str:
    for lang, text in names:
        if lang.lower().startswith("en"):
            return text
    return names[0][1] if names else ""


def _code(uri: str, prefixes: tuple[str, ...]) -> str:
    for prefix in prefixes:
        if uri.startswith(prefix):
            return uri[len(prefix) :]
    return uri.rsplit("/", 1)[-1]


def _date(text: str) -> datetime | None:
    if not text:
        return None
    try:
        value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _b64(text: str) -> bytes | None:
    import base64
    import binascii

    try:
        return base64.b64decode("".join(text.split()), validate=True)
    except (binascii.Error, ValueError):
        return None


def _identity(element: Element | None) -> DigitalIdentity:
    if element is None:
        return DigitalIdentity()
    certs: list[bytes] = []
    names: list[str] = []
    keys: list[bytes] = []
    for digital_id in _children(element, "DigitalId"):
        for item in digital_id:
            kind = _local(item.tag)
            if kind == "X509Certificate":
                if (der := _b64(_text(item))) is not None:
                    certs.append(der)
            elif kind == "X509SubjectName" and _text(item):
                names.append(_text(item))
            elif kind == "X509SKI" and (ski := _b64(_text(item))) is not None:
                keys.append(ski)
    return DigitalIdentity(tuple(certs), tuple(names), tuple(keys))


def _status(info: Element) -> StatusPeriod | None:
    status = _text(_child(info, "ServiceStatus"))
    start = _date(_text(_child(info, "StatusStartingTime")))
    return StatusPeriod(status, start) if status and start else None


def _extensions(info: Element) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(AdditionalServiceInformation, Qualifier) dalle estensioni del servizio."""
    additional: list[str] = []
    qualifiers: list[str] = []
    container = _child(info, "ServiceInformationExtensions")
    if container is None:
        return (), ()
    for extension in container.iter():
        name = _local(extension.tag)
        if name == "AdditionalServiceInformation":
            uri = _child(extension, "URI")
            if _text(uri):
                additional.append(_text(uri))
        elif name == "Qualifier":
            uri_value = extension.attrib.get("uri", "")
            if uri_value:
                qualifiers.append(uri_value)
    return tuple(dict.fromkeys(additional)), tuple(dict.fromkeys(qualifiers))


def _service(wrapper: Element) -> Service | None:
    info = _child(wrapper, "ServiceInformation")
    if info is None:
        return None
    current = _status(info)
    if current is None:
        return None
    history: list[StatusPeriod] = []
    history_element = _child(wrapper, "ServiceHistory")
    for instance in (
        _children(history_element, "ServiceHistoryInstance") if history_element is not None else []
    ):
        if (period := _status(instance)) is not None:
            history.append(period)
    additional, qualifiers = _extensions(info)
    return Service(
        type_uri=_text(_child(info, "ServiceTypeIdentifier")),
        names=_names(_child(info, "ServiceName")),
        identity=_identity(_child(info, "ServiceDigitalIdentity")),
        current=current,
        history=tuple(sorted(history, key=lambda p: p.start)),
        additional_info=additional,
        qualifiers=qualifiers,
    )


def _provider(element: Element) -> Provider:
    information = _child(element, "TSPInformation")
    names = _names(_child(information, "TSPName")) if information is not None else ()
    trade = _names(_child(information, "TSPTradeName")) if information is not None else ()
    services = []
    container = _child(element, "TSPServices")
    for wrapper in _children(container, "TSPService") if container is not None else []:
        if (service := _service(wrapper)) is not None:
            services.append(service)
    return Provider(names, tuple(text for _, text in trade), tuple(services))


def _pointer(element: Element) -> Pointer:
    certs: list[bytes] = []
    for digital_id in element.iter():
        if _local(digital_id.tag) == "X509Certificate" and (der := _b64(_text(digital_id))):
            certs.append(der)
    territory = operator = mime = ""
    for item in element.iter():
        name = _local(item.tag)
        if name == "SchemeTerritory":
            territory = _text(item)
        elif name == "SchemeOperatorName":
            operator = _pick(_names(item))
        elif name == "MimeType":
            mime = _text(item)
    return Pointer(_text(_child(element, "TSLLocation")), territory, operator, mime, tuple(certs))


def parse_trust_list(data: bytes) -> TrustList:
    """Legge una lista di fiducia (o la lista principale). Non verifica la firma."""
    try:
        root = SafeET.fromstring(data, forbid_dtd=False, forbid_entities=True, forbid_external=True)
    except (SafeET.ParseError, DefusedXmlException, ValueError) as exc:
        raise FormatNotRecognizedError(
            "Il file non è un XML valido (o contiene costrutti non ammessi)."
        ) from exc
    if _local(root.tag) != "TrustServiceStatusList":
        raise FormatNotRecognizedError("Il file XML non è una lista di fiducia (ETSI TS 119 612).")
    scheme = _child(root, "SchemeInformation")
    if scheme is None:
        raise FormatNotRecognizedError("La lista di fiducia non ha la sezione SchemeInformation.")
    next_update = _child(scheme, "NextUpdate")
    sequence = _text(_child(scheme, "TSLSequenceNumber"))
    pointers_container = _child(scheme, "PointersToOtherTSL")
    pointers = tuple(
        _pointer(p)
        for p in (
            _children(pointers_container, "OtherTSLPointer")
            if pointers_container is not None
            else []
        )
    )
    provider_list = _child(root, "TrustServiceProviderList")
    providers = tuple(
        _provider(p)
        for p in (
            _children(provider_list, "TrustServiceProvider") if provider_list is not None else []
        )
    )
    return TrustList(
        territory=_text(_child(scheme, "SchemeTerritory")),
        operator=_pick(_names(_child(scheme, "SchemeOperatorName"))),
        list_type=_text(_child(scheme, "TSLType")),
        sequence_number=int(sequence) if sequence.isdigit() else None,
        issued=_date(_text(_child(scheme, "ListIssueDateTime"))),
        next_update=_date(_text(_child(next_update, "dateTime")))
        if next_update is not None
        else None,
        providers=providers,
        pointers=pointers,
        signed=any(_local(c.tag) == "Signature" for c in root),
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
    )


# --- ricerca ---


def _spki(cert: x509.Certificate) -> bytes:
    """SubjectPublicKeyInfo del certificato, letto dai byte: non richiede di interpretare la
    chiave, quindi funziona anche con chiavi che la libreria crittografica non sa caricare
    (curve con parametri espliciti, algoritmi insoliti) come se ne trovano nelle liste UE."""
    der = cert.public_bytes(serialization.Encoding.DER)
    info = Asn1Certificate.load(der)["tbs_certificate"]["subject_public_key_info"]
    return bytes(info.dump())


def _cert_ski(cert: x509.Certificate) -> bytes | None:
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    except (x509.ExtensionNotFound, ValueError):
        return None


def _aki(cert: x509.Certificate) -> bytes | None:
    try:
        return cert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.key_identifier
    except (x509.ExtensionNotFound, ValueError):
        return None


def _norm(name: str) -> str:
    return " ".join(name.replace(",", " ").replace("=", " ").casefold().split())


def load_service_certificate(raw: bytes) -> x509.Certificate | None:
    """Un certificato di una lista, o None se non è utilizzabile.

    Le liste reali contengono a volte certificati che la libreria carica ma poi si rompono alla
    lettura di un campo (nome malformato, estensioni duplicate): li si scarta in blocco invece
    di fermare l'intera operazione.
    """
    try:
        cert = x509.load_der_x509_certificate(raw)
        cert.subject.rfc4514_string()
        cert.issuer.rfc4514_string()
        cert.serial_number  # noqa: B018 - forza la lettura del campo
        _ = cert.not_valid_before_utc, cert.not_valid_after_utc
    except ValueError:
        return None
    return cert


def _service_certs(service: Service) -> list[x509.Certificate]:
    return [c for raw in service.identity.certificates if (c := load_service_certificate(raw))]


def _match_service(
    service: Service,
    targets: list[x509.Certificate],
    wanted_keys: set[bytes],
    wanted_names: set[str],
) -> Match | None:
    """Il modo più forte in cui l'identità del servizio corrisponde ai certificati cercati."""
    certs = _service_certs(service)
    ders = {t.public_bytes(serialization.Encoding.DER) for t in targets}
    if any(raw in ders for raw in service.identity.certificates):
        return Match.CERTIFICATE
    spkis = {_spki(t) for t in targets}
    if any(_spki(c) in spkis for c in certs):
        return Match.PUBLIC_KEY
    service_keys = set(service.identity.key_identifiers)
    service_keys.update(k for c in certs if (k := _cert_ski(c)) is not None)
    if service_keys & wanted_keys:
        return Match.KEY_IDENTIFIER
    service_names = {_norm(n) for n in service.identity.subject_names}
    service_names.update(_norm(c.subject.rfc4514_string()) for c in certs)
    if service_names & wanted_names:
        return Match.SUBJECT_NAME
    return None


_STRENGTH = {
    Match.CERTIFICATE: 0,
    Match.PUBLIC_KEY: 1,
    Match.KEY_IDENTIFIER: 2,
    Match.SUBJECT_NAME: 3,
}


def find_issuer(
    lists: list[TrustList],
    cert: x509.Certificate,
    at: datetime | None = None,
    issuers: list[x509.Certificate] | None = None,
) -> Lookup:
    """Cerca nelle liste il servizio che ha emesso `cert` (o che è `cert` stesso).

    Si cerca per certificato o chiave (di `cert` e degli eventuali `issuers` noti), poi per
    identificativo della chiave (AKI di `cert` contro SKI del servizio) e per nome (emittente
    di `cert` contro soggetto del servizio). Restituisce lo stato dei servizi trovati alla data
    `at` e alla data di emissione di `cert`.
    """
    at = at or datetime.now(UTC)
    issued = cert.not_valid_before_utc
    targets = [cert, *(issuers or [])]
    wanted_keys = {k for t in targets if (k := _cert_ski(t)) is not None}
    if (aki := _aki(cert)) is not None:
        wanted_keys.add(aki)
    wanted_names = {_norm(t.subject.rfc4514_string()) for t in targets}
    wanted_names.add(_norm(cert.issuer.rfc4514_string()))
    hits: list[Hit] = []
    for trust_list in lists:
        for provider in trust_list.providers:
            for service in provider.services:
                via = _match_service(service, targets, wanted_keys, wanted_names)
                if via is not None:
                    hits.append(
                        Hit(
                            trust_list.territory,
                            provider,
                            service,
                            via,
                            service.status_at(at),
                            service.status_at(issued),
                        )
                    )
    ordered = sorted(hits, key=lambda h: (_STRENGTH[h.via], not h.service.is_qualified_ca))
    return Lookup(_verdict(ordered), tuple(ordered), at, issued, len(lists))


def _verdict(hits: list[Hit]) -> Verdict:
    if not hits:
        return Verdict.NOT_FOUND
    qualified = [h for h in hits if h.service.is_qualified_ca]
    if any(h.qualified_now for h in qualified):
        return Verdict.QUALIFIED
    if any(h.qualified_at_issuance for h in qualified):
        return Verdict.QUALIFIED_STATUS_LOST
    return Verdict.NOT_QUALIFIED


__all__ = [
    "SERVICE_TYPES",
    "STATUSES",
    "DigitalIdentity",
    "Hit",
    "Lookup",
    "Match",
    "Pointer",
    "Provider",
    "Service",
    "StatusPeriod",
    "TrustList",
    "Verdict",
    "find_issuer",
    "parse_trust_list",
]
