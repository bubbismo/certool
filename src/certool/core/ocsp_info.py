"""Lettura e descrizione di una risposta OCSP come oggetto a sé (da file o salvata).

Lavora solo su byte e oggetti in memoria: nessuna rete.
"""

import base64
import binascii
import contextlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp

from certool.core import der
from certool.core.errors import FormatNotRecognizedError
from certool.core.extensions import REASON_NAMES, describe_extension_list
from certool.core.models import ExtensionInfo
from certool.core.revocation import Freshness, freshness_of

_PEM = re.compile(rb"-----BEGIN OCSP RESPONSE-----(.*?)-----END OCSP RESPONSE-----", re.DOTALL)

STATUS_TEXT = {
    ocsp.OCSPResponseStatus.SUCCESSFUL: "riuscita",
    ocsp.OCSPResponseStatus.MALFORMED_REQUEST: "richiesta malformata",
    ocsp.OCSPResponseStatus.INTERNAL_ERROR: "errore interno del server",
    ocsp.OCSPResponseStatus.TRY_LATER: "server occupato, riprovare più tardi",
    ocsp.OCSPResponseStatus.SIG_REQUIRED: "richiesta firmata necessaria",
    ocsp.OCSPResponseStatus.UNAUTHORIZED: "non autorizzato a rispondere",
}


class CertStatus(Enum):
    GOOD = "valido"
    REVOKED = "revocato"
    UNKNOWN = "sconosciuto"


@dataclass(frozen=True)
class OcspSingle:
    """La risposta per un singolo certificato (una risposta OCSP può contenerne più d'una)."""

    serial_hex: str
    serial_decimal: str
    hash_algorithm: str
    issuer_name_hash: str
    issuer_key_hash: str
    status: CertStatus
    revocation_time: datetime | None
    reason: str | None  # in italiano
    reason_code: str | None
    this_update: datetime
    next_update: datetime | None


@dataclass(frozen=True)
class OcspInfo:
    response_status: str  # nome tecnico, es. «SUCCESSFUL»
    status_text: str  # in italiano
    successful: bool
    sha256: str
    # i campi seguenti hanno senso solo se la risposta è andata a buon fine
    responder: str = ""
    produced_at: datetime | None = None
    signature_algorithm: str = ""
    signature_algorithm_oid: str = ""
    singles: tuple[OcspSingle, ...] = ()
    nonce: str | None = None
    certificates: tuple[str, ...] = ()  # soggetti dei certificati inclusi nella risposta
    extensions: tuple[ExtensionInfo, ...] = ()
    freshness: Freshness = Freshness.NO_NEXT_UPDATE


def _raw_der(data: bytes) -> bytes | None:
    """I byte DER della risposta, da DER, PEM («OCSP RESPONSE») o Base64 senza intestazioni."""
    pem = _PEM.search(data)
    text = pem.group(1) if pem is not None else data
    if pem is None and der.parse_single(text) is not None:
        return text
    try:
        decoded = base64.b64decode(b"".join(text.split()), validate=True)
    except (binascii.Error, ValueError):
        return None
    return decoded if der.parse_single(decoded) is not None else None


def load_ocsp_any(data: bytes) -> ocsp.OCSPResponse:
    """Legge una risposta OCSP. Accetta anche quelle con esito diverso da «successo»."""
    raw = _raw_der(data)
    if raw is None:
        raise FormatNotRecognizedError("Il file non è una risposta OCSP (DER, PEM o Base64).")
    try:
        return ocsp.load_der_ocsp_response(raw)
    except ValueError as exc:
        raise FormatNotRecognizedError("La risposta OCSP è danneggiata o incompleta.") from exc


def encoding_of(data: bytes) -> str:
    """«PEM», «DER» o «Base64», secondo come è scritto il file."""
    if _PEM.search(data):
        return "PEM"
    return "DER" if der.parse_single(data) is not None else "Base64"


def _hex(data: bytes) -> str:
    return ":".join(f"{b:02X}" for b in data)


def _single(item: ocsp.OCSPSingleResponse) -> OcspSingle:
    revoked = item.certificate_status is ocsp.OCSPCertStatus.REVOKED
    reason = item.revocation_reason if revoked else None
    code = reason.name if reason is not None else None
    status = {
        ocsp.OCSPCertStatus.GOOD: CertStatus.GOOD,
        ocsp.OCSPCertStatus.REVOKED: CertStatus.REVOKED,
    }.get(item.certificate_status, CertStatus.UNKNOWN)
    serial = item.serial_number
    return OcspSingle(
        serial_hex=f"{serial:X}",
        serial_decimal=str(serial),
        hash_algorithm=item.hash_algorithm.name,
        issuer_name_hash=_hex(item.issuer_name_hash),
        issuer_key_hash=_hex(item.issuer_key_hash),
        status=status,
        revocation_time=item.revocation_time_utc if revoked else None,
        reason=REASON_NAMES.get(code, code) if code else None,
        reason_code=code,
        this_update=item.this_update_utc,
        next_update=item.next_update_utc,
    )


def _responder(response: ocsp.OCSPResponse) -> str:
    if response.responder_name is not None:
        return response.responder_name.rfc4514_string()
    if response.responder_key_hash is not None:
        return "chiave " + _hex(response.responder_key_hash)
    return "sconosciuto"


def describe_ocsp(response: ocsp.OCSPResponse, now: datetime | None = None) -> OcspInfo:
    now = now or datetime.now(UTC)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(response.public_bytes(serialization.Encoding.DER))
    status = response.response_status
    sha256 = _hex(digest.finalize())
    if status is not ocsp.OCSPResponseStatus.SUCCESSFUL:
        return OcspInfo(status.name, STATUS_TEXT.get(status, status.name), False, sha256)
    singles = tuple(_single(item) for item in response.responses)
    nonce = None
    with contextlib.suppress(x509.ExtensionNotFound, ValueError):
        nonce = _hex(response.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce)
    try:
        extensions = describe_extension_list(response.extensions)
    except ValueError:
        extensions = ()
    next_updates = [s.next_update for s in singles if s.next_update is not None]
    freshness = freshness_of(min(next_updates), now) if next_updates else Freshness.NO_NEXT_UPDATE
    return OcspInfo(
        response_status=status.name,
        status_text=STATUS_TEXT.get(status, status.name),
        successful=True,
        sha256=sha256,
        responder=_responder(response),
        produced_at=response.produced_at_utc,
        signature_algorithm=response.signature_algorithm_oid._name,
        signature_algorithm_oid=response.signature_algorithm_oid.dotted_string,
        singles=singles,
        nonce=nonce,
        certificates=tuple(c.subject.rfc4514_string() for c in response.certificates),
        extensions=extensions,
        freshness=freshness,
    )
