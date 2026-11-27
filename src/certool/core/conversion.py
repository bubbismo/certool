"""Conversione tra PEM, DER e Base64 di certificati, chiavi, CSR e altri oggetti DER.

La conversione non decifra né rielabora nulla: gli stessi byte DER vengono solo
reimpacchettati. Una chiave cifrata resta cifrata, una in chiaro resta in chiaro.
"""

import base64
import binascii
import re
import textwrap
from dataclasses import dataclass
from enum import Enum

from cryptography import x509

from certool.core import der
from certool.core.errors import CerToolError, FormatNotRecognizedError

_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.DOTALL)
_OID_PKCS7 = bytes.fromhex("2a864886f70d010702")  # 1.2.840.113549.1.7.2 (signedData)
_LINE_WIDTH = 64

# Etichette PEM di oggetti usciti da altri strumenti, ricondotte a quelle canoniche
_LABEL_ALIASES = {
    "NEW CERTIFICATE REQUEST": "CERTIFICATE REQUEST",
    "X509 CERTIFICATE": "CERTIFICATE",
    "TRUSTED CERTIFICATE": "CERTIFICATE",
}


class ConvertFormat(Enum):
    PEM = "PEM"
    DER = "DER"
    BASE64 = "Base64"


class ConversionError(CerToolError):
    """La conversione richiesta non è possibile."""


@dataclass(frozen=True)
class DerObject:
    label: str  # etichetta PEM, es. "CERTIFICATE"
    der: bytes


@dataclass(frozen=True)
class ParsedInput:
    fmt: ConvertFormat
    objects: tuple[DerObject, ...]


def guess_label(data: bytes) -> str | None:
    """Riconosce il tipo di un oggetto DER dalla sua struttura. None se non riconosciuto."""
    root = der.parse_single(data)
    kids = der.children(root) if root else None
    if root is None or kids is None:
        return None
    for loader, label in (
        (x509.load_der_x509_certificate, "CERTIFICATE"),
        (x509.load_der_x509_csr, "CERTIFICATE REQUEST"),
        (x509.load_der_x509_crl, "X509 CRL"),
    ):
        try:
            loader(data)
        except ValueError:
            continue
        return label
    tags = [k.tag for k in kids]
    first = kids[0] if kids else None
    if first and first.tag == der.TAG_OID and first.value == _OID_PKCS7:
        return "PKCS7"
    if tags == [der.TAG_SEQUENCE, der.TAG_BIT_STRING]:
        return "PUBLIC KEY"
    if tags == [der.TAG_INTEGER, der.TAG_INTEGER]:
        return "RSA PUBLIC KEY"
    if tags == [der.TAG_SEQUENCE, der.TAG_OCTET_STRING]:
        return "ENCRYPTED PRIVATE KEY"
    if tags[:2] == [der.TAG_INTEGER, der.TAG_SEQUENCE] and first and first.value == b"\x03":
        return "PKCS12"  # PFX: versione 3, poi authSafe
    if tags[:3] == [der.TAG_INTEGER, der.TAG_SEQUENCE, der.TAG_OCTET_STRING] and first:
        return "PRIVATE KEY" if first.value in (b"\x00", b"\x01") else None
    if tags and all(t == der.TAG_INTEGER for t in tags) and first and first.value == b"\x00":
        return {9: "RSA PRIVATE KEY", 6: "DSA PRIVATE KEY"}.get(len(tags))
    if tags[:2] == [der.TAG_INTEGER, der.TAG_OCTET_STRING] and first and first.value == b"\x01":
        return "EC PRIVATE KEY"
    return None


def _decode_base64(text: bytes) -> bytes | None:
    compact = b"".join(text.split())
    if not compact:
        return None
    try:
        return base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        return None


def _parse_pem(data: bytes) -> ParsedInput:
    objects = []
    for match in _PEM_BLOCK.finditer(data):
        label = match.group(1).decode("ascii")
        body = match.group(2)
        if b"Proc-Type:" in body:
            raise ConversionError(
                "La chiave PEM è cifrata con il vecchio formato OpenSSL (Proc-Type/DEK-Info): "
                "non si può convertire senza decifrarla."
            )
        decoded = _decode_base64(body)
        if decoded is None:
            raise FormatNotRecognizedError(f"Il blocco PEM «{label}» è danneggiato.")
        objects.append(DerObject(_LABEL_ALIASES.get(label, label), decoded))
    if not objects:
        raise FormatNotRecognizedError("Il file PEM è incompleto o danneggiato.")
    return ParsedInput(ConvertFormat.PEM, tuple(objects))


def parse_input(data: bytes) -> ParsedInput:
    """Riconosce il formato (PEM, DER o Base64 senza intestazioni) e ne estrae gli oggetti."""
    if b"-----BEGIN" in data:
        return _parse_pem(data)
    if der.parse_single(data) is not None:
        fmt, raw = ConvertFormat.DER, data
    else:
        decoded = _decode_base64(data)
        if decoded is None or der.parse_single(decoded) is None:
            raise FormatNotRecognizedError("Il file non è in formato PEM, DER né Base64.")
        fmt, raw = ConvertFormat.BASE64, decoded
    label = guess_label(raw)
    if label is None:
        raise FormatNotRecognizedError(
            "Formato riconosciuto, ma il tipo di contenuto no: "
            "non è un certificato, una chiave o una CSR noti."
        )
    return ParsedInput(fmt, (DerObject(label, raw),))


def _wrap(encoded: bytes) -> bytes:
    return "\n".join(textwrap.wrap(encoded.decode("ascii"), _LINE_WIDTH)).encode("ascii")


def render(objects: tuple[DerObject, ...], fmt: ConvertFormat) -> bytes:
    for obj in objects:
        if obj.label == "PKCS12":
            raise ConversionError(
                "I file P12/PFX non si convertono in PEM, DER o Base64: "
                "usa le funzioni dedicate ai P12."
            )
    if fmt is ConvertFormat.PEM:
        blocks = [
            f"-----BEGIN {o.label}-----\n".encode()
            + _wrap(base64.b64encode(o.der))
            + f"\n-----END {o.label}-----\n".encode()
            for o in objects
        ]
        return b"".join(blocks)
    if len(objects) != 1:
        raise ConversionError(
            f"Il file contiene {len(objects)} oggetti: in {fmt.value} se ne può salvare uno solo. "
            "Usa PEM per tenerli insieme."
        )
    if fmt is ConvertFormat.DER:
        return objects[0].der
    return _wrap(base64.b64encode(objects[0].der)) + b"\n"


def convert(data: bytes, target: ConvertFormat) -> bytes:
    return render(parse_input(data).objects, target)
