"""Stato di revoca di un certificato secondo una risposta OCSP (RFC 6960).

Questo modulo costruisce la richiesta e interpreta la risposta; non usa mai la rete.

La richiesta contiene soltanto l'identificativo del certificato (hash del nome e della
chiave dell'emittente, più il numero di serie): nessuna chiave, nessuna password, nessun
altro dato del certificato, e nessun «nonce».
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, SignatureAlgorithmOID

from certool.core.errors import CerToolError, FormatNotRecognizedError
from certool.core.extensions import REASON_NAMES
from certool.core.revocation import CLOCK_TOLERANCE, RevocationEntry, RevocationStatus


class ResponderRole(Enum):
    ISSUER = "issuer"  # la risposta è firmata dalla CA emittente stessa
    DELEGATED = "delegated"  # firmata da un risponditore delegato dalla CA (EKU OCSPSigning)
    UNVERIFIED = "unverified"  # non si è potuto stabilire chi l'ha firmata


class OcspUnsuccessfulError(CerToolError):
    """Il server ha risposto con un esito diverso da «successo»: non c'è nulla da verificare."""


@dataclass(frozen=True)
class OcspCheck:
    status: RevocationStatus
    entry: RevocationEntry | None  # solo se revocato o sospeso
    responder: str  # nome del risponditore, o hash della sua chiave
    responder_role: ResponderRole
    produced_at: datetime
    this_update: datetime
    next_update: datetime | None
    signature_valid: bool
    signature_algorithm: str
    warnings: tuple[str, ...]


_UNSUCCESSFUL = {
    ocsp.OCSPResponseStatus.MALFORMED_REQUEST: "il server ha giudicato la richiesta malformata",
    ocsp.OCSPResponseStatus.INTERNAL_ERROR: "errore interno del server OCSP",
    ocsp.OCSPResponseStatus.TRY_LATER: "il server OCSP è occupato: riprova più tardi",
    ocsp.OCSPResponseStatus.SIG_REQUIRED: "il server vuole una richiesta firmata (non supportata)",
    ocsp.OCSPResponseStatus.UNAUTHORIZED: "il server non può rispondere per questo certificato",
}


def build_ocsp_request(cert: x509.Certificate, issuer: x509.Certificate) -> bytes:
    """La richiesta OCSP in DER. CertID con SHA-1, il più accettato dai risponditori."""
    request = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(cert, issuer, hashes.SHA1())  # noqa: S303 - solo un identificativo
        .build()
    )
    return request.public_bytes(serialization.Encoding.DER)


def load_ocsp_response(data: bytes) -> ocsp.OCSPResponse:
    """Legge una risposta OCSP. Solleva OcspUnsuccessfulError se l'esito non è «successo»."""
    try:
        response = ocsp.load_der_ocsp_response(data)
    except ValueError as exc:
        raise FormatNotRecognizedError(
            "La risposta del server non è una risposta OCSP valida (forse una pagina web)."
        ) from exc
    if response.response_status is not ocsp.OCSPResponseStatus.SUCCESSFUL:
        detail = _UNSUCCESSFUL.get(response.response_status, response.response_status.name)
        raise OcspUnsuccessfulError(f"Il server OCSP non ha dato una risposta valida: {detail}.")
    return response


# --- firma ---


def _key_hash(cert: x509.Certificate) -> bytes:
    return x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest


def _matches_responder_id(cert: x509.Certificate, response: ocsp.OCSPResponse) -> bool:
    if response.responder_name is not None:
        return bool(cert.subject == response.responder_name)
    if response.responder_key_hash is not None:
        return _key_hash(cert) == response.responder_key_hash
    return False


def _verify_signature(public_key: object, response: ocsp.OCSPResponse) -> bool:
    signature, tbs = response.signature, response.tbs_response_bytes
    algorithm = response.signature_hash_algorithm
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            if response.signature_algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS:
                return False  # firma RSA-PSS: non supportata
            public_key.verify(signature, tbs, padding.PKCS1v15(), algorithm)  # type: ignore[arg-type]
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, tbs, ec.ECDSA(algorithm))  # type: ignore[arg-type]
        elif isinstance(public_key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            public_key.verify(signature, tbs)
        else:
            return False
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False
    return True


def _delegated_problem(
    cert: x509.Certificate, issuer: x509.Certificate, now: datetime
) -> str | None:
    """Perché `cert` non può essere un risponditore delegato valido di `issuer`, o None."""
    try:
        cert.verify_directly_issued_by(issuer)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return "Il certificato del risponditore non è stato emesso dalla CA emittente."
    try:
        usages = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        usages = None
    if usages is None or ExtendedKeyUsageOID.OCSP_SIGNING not in usages:
        return "Il certificato del risponditore non ha l'uso «firma OCSP»."
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        return "Il certificato del risponditore è scaduto o non ancora valido."
    return None


def _find_signer(
    response: ocsp.OCSPResponse, issuer: x509.Certificate, now: datetime
) -> tuple[x509.Certificate | None, ResponderRole, list[str]]:
    """Il certificato con cui verificare la firma, il suo ruolo e gli eventuali avvisi."""
    if _matches_responder_id(issuer, response):
        return issuer, ResponderRole.ISSUER, []
    warnings: list[str] = []
    for candidate in response.certificates:
        if not _matches_responder_id(candidate, response):
            continue
        problem = _delegated_problem(candidate, issuer, now)
        if problem is None:
            return candidate, ResponderRole.DELEGATED, []
        warnings.append(problem)
    if not warnings:
        warnings.append(
            "Non è stato possibile identificare chi ha firmato la risposta: "
            "né la CA emittente né un risponditore delegato incluso."
        )
    return None, ResponderRole.UNVERIFIED, warnings


def _responder_text(response: ocsp.OCSPResponse) -> str:
    if response.responder_name is not None:
        return response.responder_name.rfc4514_string()
    if response.responder_key_hash is not None:
        return "chiave " + response.responder_key_hash.hex(":").upper()
    return "sconosciuto"


def _answers_for(
    response: ocsp.OCSPResponse, cert: x509.Certificate, issuer: x509.Certificate
) -> bool:
    """La risposta riguarda proprio questo certificato (stessi serie ed emittente)?"""
    if response.serial_number != cert.serial_number:
        return False
    reference = (
        ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, response.hash_algorithm).build()
    )
    return (
        reference.issuer_name_hash == response.issuer_name_hash
        and reference.issuer_key_hash == response.issuer_key_hash
    )


def evaluate_ocsp(
    data: bytes,
    cert: x509.Certificate,
    issuer: x509.Certificate,
    now: datetime | None = None,
) -> OcspCheck:
    """Interpreta una risposta OCSP per `cert`, verificandone corrispondenza, firma e validità."""
    now = now or datetime.now(UTC)
    response = load_ocsp_response(data)
    warnings: list[str] = []

    matches = _answers_for(response, cert, issuer)
    if not matches:
        warnings.append(
            "La risposta riguarda un altro certificato o un'altra CA: non è affidabile."
        )

    signer, role, signer_warnings = _find_signer(response, issuer, now)
    warnings.extend(signer_warnings)
    signature = signer is not None and _verify_signature(signer.public_key(), response)
    if signer is not None and not signature:
        warnings.append("La firma della risposta NON è valida: il contenuto non è affidabile.")

    this_update = response.this_update_utc
    next_update = response.next_update_utc
    produced_at = response.produced_at_utc
    expired = next_update is not None and now > next_update
    if this_update > now + CLOCK_TOLERANCE or produced_at > now + CLOCK_TOLERANCE:
        warnings.append("La risposta ha una data nel futuro: controlla l'orologio del PC.")
    if expired:
        warnings.append("La risposta è SCADUTA: il suo periodo di validità è terminato.")

    raw_status = response.certificate_status
    entry: RevocationEntry | None = None
    if raw_status is ocsp.OCSPCertStatus.REVOKED:
        reason = response.revocation_reason
        code = reason.name if reason is not None else None
        entry = RevocationEntry(
            response.revocation_time_utc or this_update,
            REASON_NAMES.get(code, code) if code else None,
            code,
        )

    trustworthy = matches and signature
    if not trustworthy:
        status, entry = (
            RevocationStatus.UNKNOWN,
            None,
        )  # una risposta non affidabile non prova nulla
    elif raw_status is ocsp.OCSPCertStatus.REVOKED:
        on_hold = entry is not None and entry.reason_code == "certificate_hold"
        status = RevocationStatus.ON_HOLD if on_hold else RevocationStatus.REVOKED
    elif raw_status is ocsp.OCSPCertStatus.GOOD:
        status = RevocationStatus.UNKNOWN if expired else RevocationStatus.GOOD
    else:
        status = RevocationStatus.UNKNOWN
        warnings.append("Il server OCSP dichiara di non conoscere questo certificato.")

    return OcspCheck(
        status=status,
        entry=entry,
        responder=_responder_text(response),
        responder_role=role,
        produced_at=produced_at,
        this_update=this_update,
        next_update=next_update,
        signature_valid=signature,
        signature_algorithm=response.signature_algorithm_oid._name,
        warnings=tuple(warnings),
    )
