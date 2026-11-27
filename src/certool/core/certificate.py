"""Lettura e descrizione di certificati X.509 in formato PEM, DER o Base64."""

import base64

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from certool.core.errors import FormatNotRecognizedError
from certool.core.extensions import describe_extensions
from certool.core.models import CertInfo, KeyInfo, NameAttribute

_PEM_MARKER = b"-----BEGIN"
_CERT_MARKERS = (b"-----BEGIN CERTIFICATE-----", b"-----BEGIN TRUSTED CERTIFICATE-----")
_UNKNOWN = "Unknown OID"


def load_certificates(data: bytes) -> list[x509.Certificate]:
    """Legge uno o più certificati da dati PEM (anche concatenati) o DER."""
    if _PEM_MARKER in data:
        return _load_pem(data)
    try:
        return [x509.load_der_x509_certificate(data)]
    except ValueError:
        pass
    try:  # Base64 senza intestazioni
        return [
            x509.load_der_x509_certificate(base64.b64decode(b"".join(data.split()), validate=True))
        ]
    except ValueError as exc:  # include binascii.Error
        raise FormatNotRecognizedError(
            "Il file non è un certificato PEM, DER o Base64 valido."
        ) from exc


def _load_pem(data: bytes) -> list[x509.Certificate]:
    if not any(marker in data for marker in _CERT_MARKERS):
        raise FormatNotRecognizedError(
            "Il file PEM non contiene certificati (potrebbe essere una chiave o una CSR)."
        )
    try:
        return x509.load_pem_x509_certificates(data)
    except ValueError as exc:
        raise FormatNotRecognizedError("Il certificato PEM è danneggiato o incompleto.") from exc


def name_attributes(name: x509.Name) -> tuple[NameAttribute, ...]:
    result = []
    for attr in name:
        label = attr.oid._name
        result.append(
            NameAttribute(
                oid=attr.oid.dotted_string,
                label=attr.oid.dotted_string if label == _UNKNOWN else label,
                value=str(attr.value),
            )
        )
    return tuple(result)


def signature_name(oid: x509.ObjectIdentifier) -> str:
    """Nome dell'algoritmo di firma, o l'OID se non è noto alla libreria."""
    return oid.dotted_string if oid._name == _UNKNOWN else oid._name


def describe_key(public_key: object) -> KeyInfo:
    if isinstance(public_key, rsa.RSAPublicKey):
        return KeyInfo("RSA", public_key.key_size)
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return KeyInfo("EC", public_key.curve.key_size, public_key.curve.name)
    if isinstance(public_key, dsa.DSAPublicKey):
        return KeyInfo("DSA", public_key.key_size)
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return KeyInfo("Ed25519", 256)
    if isinstance(public_key, ed448.Ed448PublicKey):
        return KeyInfo("Ed448", 448)
    return KeyInfo(type(public_key).__name__, None)


def _hex(data: bytes) -> str:
    return ":".join(f"{b:02X}" for b in data)


def describe_certificate(cert: x509.Certificate) -> CertInfo:
    oid = cert.signature_algorithm_oid
    signature = signature_name(oid)
    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        subject_attributes=name_attributes(cert.subject),
        issuer=cert.issuer.rfc4514_string(),
        issuer_attributes=name_attributes(cert.issuer),
        serial_number_hex=f"{cert.serial_number:X}",
        version=cert.version.name,
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        signature_algorithm=signature,
        signature_algorithm_oid=oid.dotted_string,
        public_key=describe_key(cert.public_key()),
        sha1=_hex(cert.fingerprint(hashes.SHA1())),  # noqa: S303 - solo impronta
        sha256=_hex(cert.fingerprint(hashes.SHA256())),
        self_signed=cert.subject == cert.issuer,
        extensions=describe_extensions(cert),
    )
