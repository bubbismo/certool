"""Rilevamento automatico del formato e del tipo di contenuto di un file.

Guarda solo il contenuto, mai l'estensione. Non decifra nulla e non solleva mai:
se non riconosce il file restituisce `ContentKind.UNKNOWN`.
"""

import base64
import binascii
import re
from dataclasses import dataclass
from enum import Enum

from certool.core import der
from certool.core.conversion import guess_label

_PEM_LABEL = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----")
_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.DOTALL)
_OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
_OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
_TAG_ENUMERATED = 0x0A
_TAG_CONTEXT_0 = 0xA0
_BOM = b"\xef\xbb\xbf"
_MAX_TEXT_BYTES = 12 * 1024 * 1024


class Encoding(Enum):
    PEM = "PEM"
    DER = "DER"
    BASE64 = "Base64"
    RAW = "file"  # PDF e XML: non sono una codifica di un oggetto ASN.1


class ContentKind(Enum):
    CERTIFICATE = "certificato"
    CSR = "richiesta di certificato (CSR)"
    CRL = "CRL (lista di revoca)"
    OCSP_RESPONSE = "risposta OCSP"
    TIMESTAMP = "marca temporale (RFC 3161)"
    SIGNED_DATA = "file firmato (CMS/PKCS#7, es. .p7m)"
    PKCS12 = "P12/PFX"
    PRIVATE_KEY = "chiave privata"
    PUBLIC_KEY = "chiave pubblica"
    PDF = "documento PDF"
    XML = "documento XML"
    UNKNOWN = "formato non riconosciuto"


@dataclass(frozen=True)
class DetectedFormat:
    kind: ContentKind
    encoding: Encoding | None  # None solo per UNKNOWN

    @property
    def description(self) -> str:
        if self.encoding is None:
            return self.kind.value
        if self.encoding is Encoding.RAW:
            return self.kind.value
        return f"{self.kind.value} in formato {self.encoding.value}"


_UNKNOWN = DetectedFormat(ContentKind.UNKNOWN, None)

# Quando un file PEM contiene oggetti di tipo diverso vince il primo di questo elenco
_PRIORITY = (
    ContentKind.PKCS12,
    ContentKind.CERTIFICATE,
    ContentKind.CSR,
    ContentKind.CRL,
    ContentKind.OCSP_RESPONSE,
    ContentKind.TIMESTAMP,
    ContentKind.SIGNED_DATA,
    ContentKind.PRIVATE_KEY,
    ContentKind.PUBLIC_KEY,
)

_LABEL_KINDS = {
    "CERTIFICATE": ContentKind.CERTIFICATE,
    "X509 CERTIFICATE": ContentKind.CERTIFICATE,
    "TRUSTED CERTIFICATE": ContentKind.CERTIFICATE,
    "CERTIFICATE REQUEST": ContentKind.CSR,
    "NEW CERTIFICATE REQUEST": ContentKind.CSR,
    "X509 CRL": ContentKind.CRL,
    "OCSP RESPONSE": ContentKind.OCSP_RESPONSE,
    "PKCS7": ContentKind.SIGNED_DATA,
    "CMS": ContentKind.SIGNED_DATA,
    "PKCS12": ContentKind.PKCS12,
    "PRIVATE KEY": ContentKind.PRIVATE_KEY,
    "ENCRYPTED PRIVATE KEY": ContentKind.PRIVATE_KEY,
    "RSA PRIVATE KEY": ContentKind.PRIVATE_KEY,
    "EC PRIVATE KEY": ContentKind.PRIVATE_KEY,
    "DSA PRIVATE KEY": ContentKind.PRIVATE_KEY,
    "PUBLIC KEY": ContentKind.PUBLIC_KEY,
    "RSA PUBLIC KEY": ContentKind.PUBLIC_KEY,
}


def detect_format(data: bytes) -> DetectedFormat:
    """Riconosce codifica e tipo di contenuto di `data`. Non solleva mai."""
    try:
        return _detect(data)
    except Exception:  # noqa: BLE001 - il rilevamento è un aiuto: nel dubbio "non riconosciuto"
        return _UNKNOWN


def _detect(data: bytes) -> DetectedFormat:
    text = data.lstrip(_BOM + b" \t\r\n")
    if b"%PDF-" in data[:1024]:
        return DetectedFormat(ContentKind.PDF, Encoding.RAW)
    if _PEM_LABEL.search(data):
        return _detect_pem(data)
    if der.parse_single(data) is not None:
        kind = _classify_der(data)
        return DetectedFormat(kind, Encoding.DER) if kind else _UNKNOWN
    if text.startswith(b"<?xml") or re.match(rb"<[A-Za-z]", text):
        return DetectedFormat(ContentKind.XML, Encoding.RAW)
    decoded = _decode_base64(data)
    if decoded is not None and der.parse_single(decoded) is not None:
        kind = _classify_der(decoded)
        return DetectedFormat(kind, Encoding.BASE64) if kind else _UNKNOWN
    return _UNKNOWN


def _detect_pem(data: bytes) -> DetectedFormat:
    kinds: set[ContentKind] = set()
    for match in _PEM_BLOCK.finditer(data):
        label = match.group(1).decode("ascii")
        kind = _LABEL_KINDS.get(label)
        if kind is ContentKind.SIGNED_DATA:
            body = _decode_base64(match.group(2))
            if body is not None and _classify_der(body) is ContentKind.TIMESTAMP:
                kind = ContentKind.TIMESTAMP
        if kind is not None:
            kinds.add(kind)
    for kind in _PRIORITY:
        if kind in kinds:
            return DetectedFormat(kind, Encoding.PEM)
    return _UNKNOWN


def _decode_base64(text: bytes) -> bytes | None:
    if len(text) > _MAX_TEXT_BYTES:
        return None
    compact = b"".join(text.split())
    if len(compact) < 8:
        return None
    try:
        return base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        return None


_DER_LABEL_KINDS = {
    "CERTIFICATE": ContentKind.CERTIFICATE,
    "CERTIFICATE REQUEST": ContentKind.CSR,
    "X509 CRL": ContentKind.CRL,
    "PKCS12": ContentKind.PKCS12,
    "PUBLIC KEY": ContentKind.PUBLIC_KEY,
    "RSA PUBLIC KEY": ContentKind.PUBLIC_KEY,
    "PRIVATE KEY": ContentKind.PRIVATE_KEY,
    "ENCRYPTED PRIVATE KEY": ContentKind.PRIVATE_KEY,
    "RSA PRIVATE KEY": ContentKind.PRIVATE_KEY,
    "DSA PRIVATE KEY": ContentKind.PRIVATE_KEY,
    "EC PRIVATE KEY": ContentKind.PRIVATE_KEY,
}


def _classify_der(data: bytes) -> ContentKind | None:
    label = guess_label(data)
    if label == "PKCS7":
        return ContentKind.TIMESTAMP if _is_timestamp_token(data) else ContentKind.SIGNED_DATA
    if label is not None:
        return _DER_LABEL_KINDS.get(label)
    if _is_ocsp_response(data):
        return ContentKind.OCSP_RESPONSE
    if _is_timestamp_response(data):
        return ContentKind.TIMESTAMP
    return None


def _is_ocsp_response(data: bytes) -> bool:
    """OCSPResponse ::= SEQUENCE { ENUMERATED status, [0] EXPLICIT responseBytes OPTIONAL }."""
    root = der.parse_single(data)
    kids = der.children(root) if root else None
    if not kids or kids[0].tag != _TAG_ENUMERATED or len(kids) > 2:
        return False
    return len(kids) == 1 or kids[1].tag == _TAG_CONTEXT_0


def _is_timestamp_token(data: bytes) -> bool:
    """ContentInfo signedData il cui contenuto firmato è un TSTInfo."""
    root = der.parse_single(data)
    return root is not None and _tlv_is_timestamp_token(root)


def _tlv_is_timestamp_token(root: der.Tlv) -> bool:
    kids = der.children(root)
    if not kids or len(kids) != 2 or kids[0].tag != der.TAG_OID:
        return False
    if der.decode_oid(kids[0].value) != _OID_SIGNED_DATA or kids[1].tag != _TAG_CONTEXT_0:
        return False
    wrapper = der.children(kids[1], any_constructed=True)
    signed = der.children(wrapper[0]) if wrapper else None
    if not signed or len(signed) < 3:
        return False
    encap = der.children(signed[2])
    if not encap or encap[0].tag != der.TAG_OID:
        return False
    return der.decode_oid(encap[0].value) == _OID_TST_INFO


def _is_timestamp_response(data: bytes) -> bool:
    """TimeStampResp ::= SEQUENCE { PKIStatusInfo, timeStampToken OPTIONAL }."""
    root = der.parse_single(data)
    kids = der.children(root) if root else None
    if not kids or len(kids) > 2 or kids[0].tag != der.TAG_SEQUENCE:
        return False
    status = der.children(kids[0])
    if not status or status[0].tag != der.TAG_INTEGER:
        return False
    return len(kids) == 1 or _tlv_is_timestamp_token(kids[1])
