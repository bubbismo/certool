"""Generazione di una chiave privata e della relativa CSR."""

import ipaddress
import re
from dataclasses import dataclass
from enum import Enum

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.types import CertificateIssuerPrivateKeyTypes
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from certool.core.errors import CerToolError


class CsrBuildError(CerToolError):
    """I dati inseriti non permettono di costruire la CSR."""


class KeyAlgorithm(Enum):
    RSA_2048 = "RSA 2048 bit"
    RSA_3072 = "RSA 3072 bit"
    RSA_4096 = "RSA 4096 bit"
    EC_P256 = "EC P-256"
    EC_P384 = "EC P-384"
    EC_P521 = "EC P-521"


class SignatureHash(Enum):
    SHA256 = "SHA-256"
    SHA384 = "SHA-384"
    SHA512 = "SHA-512"


_HASHES: dict[SignatureHash, hashes.SHA256 | hashes.SHA384 | hashes.SHA512] = {
    SignatureHash.SHA256: hashes.SHA256(),
    SignatureHash.SHA384: hashes.SHA384(),
    SignatureHash.SHA512: hashes.SHA512(),
}
_RSA_SIZES = {
    KeyAlgorithm.RSA_2048: 2048,
    KeyAlgorithm.RSA_3072: 3072,
    KeyAlgorithm.RSA_4096: 4096,
}
_EC_CURVES: dict[KeyAlgorithm, type[ec.EllipticCurve]] = {
    KeyAlgorithm.EC_P256: ec.SECP256R1,
    KeyAlgorithm.EC_P384: ec.SECP384R1,
    KeyAlgorithm.EC_P521: ec.SECP521R1,
}

# Attributi del soggetto proposti, nell'ordine in cui vengono scritti nella richiesta:
# (sigla, descrizione, OID)
SUBJECT_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("C", "Paese (2 lettere)", NameOID.COUNTRY_NAME.dotted_string),
    ("ST", "Provincia / Stato", NameOID.STATE_OR_PROVINCE_NAME.dotted_string),
    ("L", "Località", NameOID.LOCALITY_NAME.dotted_string),
    ("O", "Organizzazione", NameOID.ORGANIZATION_NAME.dotted_string),
    ("OU", "Unità organizzativa", NameOID.ORGANIZATIONAL_UNIT_NAME.dotted_string),
    ("organizationIdentifier", "Identificativo organizzazione (es. VATIT-...)", "2.5.4.97"),
    ("SN", "Cognome", NameOID.SURNAME.dotted_string),
    ("GN", "Nome", NameOID.GIVEN_NAME.dotted_string),
    ("serialNumber", "Numero di serie (es. TINIT-...)", NameOID.SERIAL_NUMBER.dotted_string),
    ("CN", "Common Name", NameOID.COMMON_NAME.dotted_string),
    ("emailAddress", "Email", NameOID.EMAIL_ADDRESS.dotted_string),
)

KEY_USAGE_FLAGS: tuple[tuple[str, str], ...] = (
    ("digital_signature", "Digital Signature"),
    ("content_commitment", "Non Repudiation (Content Commitment)"),
    ("key_encipherment", "Key Encipherment"),
    ("data_encipherment", "Data Encipherment"),
    ("key_agreement", "Key Agreement"),
    ("key_cert_sign", "Certificate Sign"),
    ("crl_sign", "CRL Sign"),
    ("encipher_only", "Encipher Only (con Key Agreement)"),
    ("decipher_only", "Decipher Only (con Key Agreement)"),
)

EXTENDED_KEY_USAGES: tuple[tuple[str, str], ...] = (
    ("serverAuth", ExtendedKeyUsageOID.SERVER_AUTH.dotted_string),
    ("clientAuth", ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string),
    ("codeSigning", ExtendedKeyUsageOID.CODE_SIGNING.dotted_string),
    ("emailProtection", ExtendedKeyUsageOID.EMAIL_PROTECTION.dotted_string),
    ("timeStamping", ExtendedKeyUsageOID.TIME_STAMPING.dotted_string),
    ("OCSPSigning", ExtendedKeyUsageOID.OCSP_SIGNING.dotted_string),
    ("documentSigning (Microsoft)", "1.3.6.1.4.1.311.10.3.12"),
    ("pdfSigning (Adobe)", "1.2.840.113583.1.1.5"),
    ("smartcardLogon (Microsoft)", "1.3.6.1.4.1.311.20.2.2"),
    ("anyExtendedKeyUsage", ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE.dotted_string),
)


def generate_key(algorithm: KeyAlgorithm) -> rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey:
    if algorithm in _RSA_SIZES:
        return rsa.generate_private_key(public_exponent=65537, key_size=_RSA_SIZES[algorithm])
    return ec.generate_private_key(_EC_CURVES[algorithm]())


@dataclass(frozen=True)
class SubjectEntry:
    oid: str  # in forma puntata, es. "2.5.4.3"
    value: str


@dataclass(frozen=True)
class CsrRequest:
    subject: tuple[SubjectEntry, ...]
    san: tuple[str, ...] = ()  # "DNS:a.it", "Email:x@a.it", "URI:...", "IP:..." o senza prefisso
    key_usages: frozenset[str] = frozenset()  # nomi di KEY_USAGE_FLAGS
    key_usage_critical: bool = True
    extended_key_usages: tuple[str, ...] = ()  # OID in forma puntata
    signature_hash: SignatureHash = SignatureHash.SHA256


_SAN_PREFIXES = {"dns": "dns", "email": "email", "mail": "email", "uri": "uri", "ip": "ip"}


def parse_san_line(line: str) -> x509.GeneralName:
    """Una riga di SAN. Prefissi: DNS:, Email:, URI:, IP:; senza prefisso si deduce dal valore."""
    text = line.strip()
    prefix, sep, rest = text.partition(":")
    if sep and prefix.strip().lower() in _SAN_PREFIXES and not rest.startswith("//"):
        kind, value = _SAN_PREFIXES[prefix.strip().lower()], rest.strip()
    else:
        kind, value = _guess_kind(text), text
    if not value:
        raise CsrBuildError(f"Voce SAN vuota: «{text}».")
    try:
        if kind == "dns":
            return x509.DNSName(value)
        if kind == "email":
            if "@" not in value:
                raise CsrBuildError(f"Indirizzo email non valido nei SAN: «{value}».")
            return x509.RFC822Name(value)
        if kind == "uri":
            return x509.UniformResourceIdentifier(value)
        return x509.IPAddress(ipaddress.ip_address(value))
    except ValueError as exc:
        raise CsrBuildError(f"Voce SAN non valida «{value}»: {exc}") from exc


def _guess_kind(text: str) -> str:
    if "://" in text:
        return "uri"
    if "@" in text:
        return "email"
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return "dns"
    return "ip"


# Attributi codificati come PrintableString (solo questi caratteri) o IA5String (solo ASCII)
_PRINTABLE_OIDS = {
    NameOID.COUNTRY_NAME,
    NameOID.SERIAL_NUMBER,
    NameOID.DN_QUALIFIER,
}
_PRINTABLE_CHARS = re.compile(r"[A-Za-z0-9 '()+,\-./:=?]+")
_IA5_OIDS = {NameOID.EMAIL_ADDRESS, NameOID.DOMAIN_COMPONENT}


def _check_charset(oid: x509.ObjectIdentifier, value: str) -> None:
    if oid in _PRINTABLE_OIDS and not _PRINTABLE_CHARS.fullmatch(value):
        raise CsrBuildError(
            f"Il valore «{value}» contiene caratteri non ammessi per questo campo: "
            "sono ammessi lettere non accentate, cifre, spazio e ' ( ) + , - . / : = ?"
        )
    if oid in _IA5_OIDS and not value.isascii():
        raise CsrBuildError(f"Il valore «{value}» deve contenere solo caratteri ASCII.")


def _build_subject(entries: tuple[SubjectEntry, ...]) -> x509.Name:
    attributes = []
    for entry in entries:
        value = entry.value.strip()
        if not value:
            continue
        try:
            oid = x509.ObjectIdentifier(entry.oid)
        except ValueError as exc:
            raise CsrBuildError(f"OID non valido nel soggetto: «{entry.oid}».") from exc
        if oid == NameOID.COUNTRY_NAME:
            if len(value) != 2 or not value.isalpha():
                raise CsrBuildError("Il Paese deve essere un codice di 2 lettere (es. IT).")
            value = value.upper()
        _check_charset(oid, value)
        try:
            attributes.append(x509.NameAttribute(oid, value))
        except ValueError as exc:
            raise CsrBuildError(f"Valore non ammesso per {entry.oid}: «{value}» ({exc}).") from exc
    if not attributes:
        raise CsrBuildError("Inserisci almeno un campo del soggetto.")
    return x509.Name(attributes)


def _build_key_usage(names: frozenset[str]) -> x509.KeyUsage:
    known = {name for name, _ in KEY_USAGE_FLAGS}
    unknown = names - known
    if unknown:
        raise CsrBuildError(f"Key usage sconosciuto: {', '.join(sorted(unknown))}.")
    if ({"encipher_only", "decipher_only"} & names) and "key_agreement" not in names:
        raise CsrBuildError("Encipher Only e Decipher Only richiedono anche Key Agreement.")
    return x509.KeyUsage(**{name: name in names for name, _ in KEY_USAGE_FLAGS})


def build_csr(
    key: CertificateIssuerPrivateKeyTypes, request: CsrRequest
) -> x509.CertificateSigningRequest:
    """Costruisce e firma la CSR con `key`."""
    builder = x509.CertificateSigningRequestBuilder().subject_name(_build_subject(request.subject))
    san_lines = [line for line in request.san if line.strip()]
    if san_lines:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([parse_san_line(line) for line in san_lines]),
            critical=False,
        )
    if request.key_usages:
        builder = builder.add_extension(
            _build_key_usage(request.key_usages), critical=request.key_usage_critical
        )
    if request.extended_key_usages:
        try:
            oids = [x509.ObjectIdentifier(o) for o in dict.fromkeys(request.extended_key_usages)]
        except ValueError as exc:
            raise CsrBuildError(f"OID non valido negli Extended Key Usage: {exc}") from exc
        builder = builder.add_extension(x509.ExtendedKeyUsage(oids), critical=False)
    try:
        return builder.sign(key, _HASHES[request.signature_hash])
    except ValueError as exc:  # es. caratteri non ammessi in un campo del soggetto
        raise CsrBuildError(f"Impossibile costruire la CSR: {exc}") from exc
