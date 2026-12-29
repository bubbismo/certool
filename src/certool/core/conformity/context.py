"""Dati estratti dal certificato che i controlli di conformità usano (nessuna rete, nessun I/O)."""

from dataclasses import dataclass, field
from datetime import UTC, datetime

from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from certool.core import der
from certool.core.conformity.model import (
    CertKind,
    ConformityConfig,
    ProfileInfo,
    SubjectKind,
)
from certool.core.safe_extensions import certificate_extensions, malformed_extension_oids

# --- OID delle estensioni ---
OID_KEY_USAGE = "2.5.29.15"
OID_SDA = "2.5.29.9"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_SAN = "2.5.29.17"
OID_IAN = "2.5.29.18"
OID_EKU = "2.5.29.37"
OID_AKI = "2.5.29.35"
OID_POLICIES = "2.5.29.32"
OID_POLICY_MAPPINGS = "2.5.29.33"
OID_NAME_CONSTRAINTS = "2.5.29.30"
OID_POLICY_CONSTRAINTS = "2.5.29.36"
OID_INHIBIT_ANY = "2.5.29.54"
OID_QC_STATEMENTS = "1.3.6.1.5.5.7.1.3"

# --- QCStatements (EN 319 412-5) ---
ESI4 = "0.4.0.1862.1."
QC_COMPLIANCE = ESI4 + "1"
QC_LIMIT_VALUE = ESI4 + "2"
QC_RETENTION = ESI4 + "3"
QC_SSCD = ESI4 + "4"
QC_PDS = ESI4 + "5"
QC_TYPE = ESI4 + "6"
QC_CC_LEGISLATION = ESI4 + "7"
QC_IDENT_METHOD = ESI4 + "8"
QC_QSCD_LEGISLATION = ESI4 + "9"
QC_TYPES = {ESI4 + "6.1": "esign", ESI4 + "6.2": "eseal", ESI4 + "6.3": "web"}
QC_IDENT_METHODS = {ESI4 + "8.1", ESI4 + "8.2", ESI4 + "8.3", ESI4 + "8.4"}
RFC3739_SEMANTICS = "1.3.6.1.5.5.7.11.2"  # id-qcs-pkixQCSyntax-v2: NON è esi4-qcStatement-2
SEMANTICS_NATURAL = {"0.4.0.194121.1.1", "0.4.0.194121.1.3"}
SEMANTICS_LEGAL = {"0.4.0.194121.1.2", "0.4.0.194121.1.4"}
KNOWN_STATEMENTS = {
    QC_COMPLIANCE,
    QC_LIMIT_VALUE,
    QC_RETENTION,
    QC_SSCD,
    QC_PDS,
    QC_TYPE,
    QC_CC_LEGISLATION,
    QC_IDENT_METHOD,
    QC_QSCD_LEGISLATION,
}

# --- policy ETSI (EN 319 411-2 §5.3) ---
ETSI_POLICIES = {
    "0.4.0.194112.1.0": "QCP-n",
    "0.4.0.194112.1.1": "QCP-l",
    "0.4.0.194112.1.2": "QCP-n-qscd",
    "0.4.0.194112.1.3": "QCP-l-qscd",
}
NATURAL_CLASSES = {"QCP-n", "QCP-n-qscd"}
LEGAL_CLASSES = {"QCP-l", "QCP-l-qscd"}
QSCD_CLASSES = {"QCP-n-qscd", "QCP-l-qscd"}

OID_VALIDITY_ASSURED = "0.4.0.194121.2.1"  # EN 319 412-1 §5.2.2
OID_NO_REV_AVAIL = "2.5.29.56"  # RFC 9608
OID_CRL_DP = "2.5.29.31"
OID_AIA = "1.3.6.1.5.5.7.1.1"
OID_ORGANIZATION_IDENTIFIER = "2.5.4.97"
OID_PSEUDONYM = "2.5.4.65"
IDENTIFICATION_ATTRIBUTES = {  # attributi di identificazione del soggetto (412-2 §4.2.4)
    NameOID.COMMON_NAME.dotted_string,
    NameOID.SURNAME.dotted_string,
    NameOID.SERIAL_NUMBER.dotted_string,
    NameOID.COUNTRY_NAME.dotted_string,
    NameOID.ORGANIZATION_NAME.dotted_string,
    NameOID.GIVEN_NAME.dotted_string,
    OID_PSEUDONYM,
    OID_ORGANIZATION_IDENTIFIER,
}


@dataclass(frozen=True)
class QcStatement:
    oid: str
    info: der.Tlv | None


@dataclass(frozen=True)
class QcParse:
    """L'estensione qcStatements letta in modo rigoroso."""

    present: bool = False
    critical: bool = False
    statements: tuple[QcStatement, ...] = ()
    error: str | None = None  # perché la decodifica è fallita

    def get(self, oid: str) -> list[QcStatement]:
        return [s for s in self.statements if s.oid == oid]

    def has(self, oid: str) -> bool:
        return any(s.oid == oid for s in self.statements)


def parse_qc_statements(raw: bytes) -> tuple[tuple[QcStatement, ...], str | None]:
    """QCStatements ::= SEQUENCE OF QCStatement (RFC 3739), con decodifica DER stretta."""
    root = der.parse_single(raw)
    if root is None:
        return (), "il contenuto non è un unico elemento DER"
    if root.tag != der.TAG_SEQUENCE:
        return (), "il contenuto non è una SEQUENCE"
    items = der.children(root)
    if items is None:
        return (), "la SEQUENCE è malformata"
    statements = []
    for index, item in enumerate(items, start=1):
        parts = der.children(item)
        if not parts or len(parts) > 2 or parts[0].tag != der.TAG_OID:
            return (), f"lo statement n. {index} non è una SEQUENCE {{ OID, info OPZIONALE }}"
        statements.append(
            QcStatement(der.decode_oid(parts[0].value), parts[1] if len(parts) == 2 else None)
        )
    return tuple(statements), None


# --- lettura dei valori degli statement (sollevano ValueError se la struttura non è quella attesa) ---


def _kids(tlv: der.Tlv) -> list[der.Tlv]:
    kids = der.children(tlv)
    if kids is None:
        raise ValueError("SEQUENCE malformata")
    return kids


def read_oid_sequence(info: der.Tlv | None) -> list[str]:
    """SEQUENCE OF OBJECT IDENTIFIER (QcType, QcIdentMethod)."""
    if info is None:
        raise ValueError("manca il contenuto")
    result = []
    for item in _kids(info):
        if item.tag != der.TAG_OID:
            raise ValueError("atteso un OID")
        result.append(der.decode_oid(item.value))
    return result


def read_string_sequence(info: der.Tlv | None) -> list[str]:
    """SEQUENCE OF PrintableString/UTF8String (codici paese)."""
    if info is None:
        raise ValueError("manca il contenuto")
    return [item.value.decode("utf-8", errors="replace") for item in _kids(info)]


def read_integer(info: der.Tlv | None) -> int:
    if info is None or info.tag != der.TAG_INTEGER:
        raise ValueError("atteso un INTEGER")
    return int.from_bytes(info.value, "big", signed=True)


def read_pds(info: der.Tlv | None) -> list[tuple[str, str]]:
    """SEQUENCE OF PdsLocation { url IA5String, language PrintableString }."""
    if info is None:
        raise ValueError("manca il contenuto")
    result = []
    for location in _kids(info):
        parts = _kids(location)
        if len(parts) != 2:
            raise ValueError("PdsLocation deve avere url e lingua")
        result.append(
            (
                parts[0].value.decode("utf-8", errors="replace"),
                parts[1].value.decode("utf-8", errors="replace"),
            )
        )
    return result


def read_limit_value(info: der.Tlv | None) -> tuple[str | int, int, int]:
    """MonetaryValue { currency (alfabetica o numerica), amount, exponent }."""
    if info is None:
        raise ValueError("manca il contenuto")
    parts = _kids(info)
    if len(parts) != 3:
        raise ValueError("MonetaryValue deve avere valuta, importo ed esponente")
    currency: str | int
    if parts[0].tag == der.TAG_INTEGER:
        currency = int.from_bytes(parts[0].value, "big", signed=True)
    else:
        currency = parts[0].value.decode("utf-8", errors="replace")
    return currency, read_integer(parts[1]), read_integer(parts[2])


# --- contesto ---


def read_semantics(info: der.Tlv | None) -> tuple[str | None, tuple[str, ...]]:
    """Semantics identifier e URI delle nameRegistrationAuthorities (RFC 3739, statement 2)."""
    if info is None:
        return None, ()
    kids = _kids(info)
    semantics = None
    urls: list[str] = []
    for kid in kids:
        if kid.tag == der.TAG_OID and semantics is None:
            semantics = der.decode_oid(kid.value)
        elif kid.tag == der.TAG_SEQUENCE:
            for name in _kids(kid):
                if name.tag == 0x86:  # uniformResourceIdentifier [6]
                    urls.append(name.value.decode("utf-8", errors="replace"))
    return semantics, tuple(urls)


def name_values(name: x509.Name, oid: str) -> list[str]:
    """I valori testuali degli attributi di `name` con quell'OID, nell'ordine in cui compaiono."""
    return [str(a.value) for a in name if a.oid.dotted_string == oid]


@dataclass(frozen=True)
class KeyUsageBits:
    present: bool = False
    critical: bool = False
    non_repudiation: bool = False
    digital_signature: bool = False
    key_encipherment: bool = False
    key_agreement: bool = False
    other: tuple[str, ...] = ()  # bit non previsti dalla Table 1 di 412-2


@dataclass(frozen=True)
class CertContext:
    cert: x509.Certificate
    config: ConformityConfig
    now: datetime
    profile: ProfileInfo
    extensions: dict[str, x509.Extension[x509.ExtensionType]]
    qc: QcParse
    key_usage: KeyUsageBits
    policy_oids: tuple[str, ...]
    # OID delle estensioni con struttura malformata (la libreria non le legge)
    malformed: frozenset[str] = frozenset()
    policy_classes: dict[str, str] = field(
        default_factory=dict
    )  # OID -> classe (diretta o da mappa)
    direct_etsi: tuple[str, ...] = ()  # OID ETSI presenti nel certificato
    semantics: tuple[str, ...] = ()  # semantics identifier (RFC 3739) presenti
    registration_urls: tuple[str, ...] = ()  # nameRegistrationAuthorities (URI)
    validity_assured: bytes | None = None  # valore dell'estensione, None se assente
    edition: str = "reg"  # edizione in valutazione: «reg» o «latest» (controlli edition_aware)

    def ext(self, oid: str) -> x509.Extension[x509.ExtensionType] | None:
        return self.extensions.get(oid)

    @property
    def classes(self) -> set[str]:
        return set(self.policy_classes.values())

    @property
    def qc_types(self) -> set[str]:
        """I tipi (esign/eseal/web) dichiarati in QcType, anche se la struttura è irregolare."""
        found: set[str] = set()
        for statement in self.qc.get(QC_TYPE):
            try:
                found |= {QC_TYPES[o] for o in read_oid_sequence(statement.info) if o in QC_TYPES}
            except ValueError:
                continue
        return found


def _key_usage(cert: x509.Certificate) -> KeyUsageBits:
    try:
        extension = certificate_extensions(cert).get_extension_for_class(x509.KeyUsage)
    except (x509.ExtensionNotFound, ValueError):
        return KeyUsageBits()
    value = extension.value
    other = []
    if value.data_encipherment:
        other.append("dataEncipherment")
    if value.key_cert_sign:
        other.append("keyCertSign")
    if value.crl_sign:
        other.append("cRLSign")
    if value.key_agreement:
        if value.encipher_only:
            other.append("encipherOnly")
        if value.decipher_only:
            other.append("decipherOnly")
    return KeyUsageBits(
        present=True,
        critical=extension.critical,
        non_repudiation=value.content_commitment,
        digital_signature=value.digital_signature,
        key_encipherment=value.key_encipherment,
        key_agreement=value.key_agreement,
        other=tuple(other),
    )


def _extensions(cert: x509.Certificate) -> dict[str, x509.Extension[x509.ExtensionType]]:
    result: dict[str, x509.Extension[x509.ExtensionType]] = {}
    for extension in certificate_extensions(cert):
        result.setdefault(extension.oid.dotted_string, extension)
    return result


def _qc_parse(extensions: dict[str, x509.Extension[x509.ExtensionType]]) -> QcParse:
    extension = extensions.get(OID_QC_STATEMENTS)
    if extension is None:
        return QcParse()
    value = extension.value
    raw = value.value if isinstance(value, x509.UnrecognizedExtension) else b""
    statements, error = parse_qc_statements(raw)
    return QcParse(True, extension.critical, statements, error)


def _policy_oids(extensions: dict[str, x509.Extension[x509.ExtensionType]]) -> tuple[str, ...]:
    extension = extensions.get(OID_POLICIES)
    if extension is None:
        return ()
    if isinstance(extension.value, x509.UnrecognizedExtension):
        return _policy_oids_from_bytes(extension.value.value)  # estensione malformata
    if not isinstance(extension.value, x509.CertificatePolicies):
        return ()
    return tuple(info.policy_identifier.dotted_string for info in extension.value)


def _policy_oids_from_bytes(raw: bytes) -> tuple[str, ...]:
    """Gli identificatori delle policy letti dai byte, anche se i qualificatori sono malformati."""
    try:
        policies = asn1_x509.CertificatePolicies.load(raw)
        return tuple(str(p["policy_identifier"].dotted) for p in policies)
    except Exception:  # noqa: BLE001 - struttura troppo rovinata: nessuna policy leggibile
        return ()


def _kind(
    cert: x509.Certificate, extensions: dict[str, x509.Extension[x509.ExtensionType]]
) -> CertKind:
    basic = extensions.get(OID_BASIC_CONSTRAINTS)
    if basic is not None and isinstance(basic.value, x509.BasicConstraints) and basic.value.ca:
        return CertKind.CA
    eku = extensions.get(OID_EKU)
    if (
        eku is not None
        and isinstance(eku.value, x509.ExtendedKeyUsage)
        and ExtendedKeyUsageOID.OCSP_SIGNING in eku.value
    ):
        return CertKind.OCSP_RESPONDER
    return CertKind.END_ENTITY


def _subject_signals(
    cert: x509.Certificate, qc: QcParse, classes: set[str]
) -> list[tuple[str, SubjectKind]]:
    """I segnali di P-02, in ordine di affidabilità."""
    signals: list[tuple[str, SubjectKind]] = []
    types = set()
    for statement in qc.get(QC_TYPE):
        try:
            types |= {QC_TYPES[o] for o in read_oid_sequence(statement.info) if o in QC_TYPES}
        except ValueError:
            continue
    if "esign" in types:
        signals.append(("QcType = esign", SubjectKind.NATURAL))
    if "eseal" in types:
        signals.append(("QcType = eseal", SubjectKind.LEGAL))
    for statement in qc.get(RFC3739_SEMANTICS):
        if statement.info is None:
            continue
        kids = der.children(statement.info) or []
        if kids and kids[0].tag == der.TAG_OID:
            semantics = der.decode_oid(kids[0].value)
            if semantics in SEMANTICS_NATURAL:
                signals.append((f"semantics identifier {semantics}", SubjectKind.NATURAL))
            elif semantics in SEMANTICS_LEGAL:
                signals.append((f"semantics identifier {semantics}", SubjectKind.LEGAL))
    if classes & NATURAL_CLASSES:
        signals.append(
            (f"policy {', '.join(sorted(classes & NATURAL_CLASSES))}", SubjectKind.NATURAL)
        )
    if classes & LEGAL_CLASSES:
        signals.append((f"policy {', '.join(sorted(classes & LEGAL_CLASSES))}", SubjectKind.LEGAL))
    oids = [attr.oid.dotted_string for attr in cert.subject]
    natural_attrs = {NameOID.GIVEN_NAME.dotted_string, NameOID.SURNAME.dotted_string, OID_PSEUDONYM}
    if any(o in natural_attrs for o in oids):
        signals.append(("attributi del soggetto (nome, cognome o pseudonimo)", SubjectKind.NATURAL))
    elif OID_ORGANIZATION_IDENTIFIER in oids and NameOID.ORGANIZATION_NAME.dotted_string in oids:
        signals.append(("attributi del soggetto (organizationIdentifier)", SubjectKind.LEGAL))
    return signals


def detect_profile(
    cert: x509.Certificate,
    extensions: dict[str, x509.Extension[x509.ExtensionType]],
    qc: QcParse,
    classes: set[str],
    config: ConformityConfig,
) -> ProfileInfo:
    kind = _kind(cert, extensions)
    signals = _subject_signals(cert, qc, classes)
    qualified = qc.has(QC_COMPLIANCE)
    distinct = {s for _, s in signals}
    conflicting = len(distinct) > 1
    if config.subject_override is not None:
        return ProfileInfo(
            kind, config.subject_override, qualified, tuple((n, s.value) for n, s in signals),
            conflicting, "alta", overridden=True,
        )  # fmt: skip
    if not signals:
        subject, confidence = SubjectKind.UNKNOWN, "nessuna"
    else:
        subject = signals[0][1]  # il segnale più affidabile vince
        strong = [s for n, s in signals if not n.startswith("attributi")]
        if conflicting:
            confidence = "bassa"
        elif len(strong) >= 2:
            confidence = "alta"
        elif strong:
            confidence = "media"
        else:
            confidence = "bassa"
    return ProfileInfo(
        kind, subject, qualified, tuple((n, s.value) for n, s in signals), conflicting, confidence
    )


def build_context(
    cert: x509.Certificate, config: ConformityConfig, now: datetime | None = None
) -> CertContext:
    extensions = _extensions(cert)
    qc = _qc_parse(extensions)
    policies = _policy_oids(extensions)
    mapping = dict(config.policy_map)
    policy_classes: dict[str, str] = {}
    direct = []
    for oid in policies:
        if oid in ETSI_POLICIES:
            policy_classes[oid] = ETSI_POLICIES[oid]
            direct.append(oid)
        elif oid in mapping:
            policy_classes[oid] = mapping[oid]
    profile = detect_profile(cert, extensions, qc, set(policy_classes.values()), config)
    semantics: list[str] = []
    urls: list[str] = []
    for statement in qc.get(RFC3739_SEMANTICS):
        try:
            found, found_urls = read_semantics(statement.info)
        except ValueError:
            continue
        if found:
            semantics.append(found)
        urls.extend(found_urls)
    validity = extensions.get(OID_VALIDITY_ASSURED)
    validity_value = None
    if validity is not None:
        value = validity.value
        validity_value = value.value if isinstance(value, x509.UnrecognizedExtension) else b""
    return CertContext(
        cert=cert,
        config=config,
        now=now or datetime.now(UTC),
        profile=profile,
        extensions=extensions,
        qc=qc,
        key_usage=_key_usage(cert),
        policy_oids=policies,
        malformed=malformed_extension_oids(cert),
        policy_classes=policy_classes,
        direct_etsi=tuple(direct),
        semantics=tuple(semantics),
        registration_urls=tuple(urls),
        validity_assured=validity_value,
    )
