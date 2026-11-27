"""Lettura e descrizione di richieste di certificato (CSR) in PEM, DER o Base64."""

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization

from certool.core import conversion
from certool.core.certificate import describe_key, name_attributes, signature_name
from certool.core.errors import CerToolError, FormatNotRecognizedError
from certool.core.extensions import describe_extension_list, hex_bytes
from certool.core.models import CsrInfo, ExtensionInfo

_OID_EXTENSION_REQUEST = "1.2.840.113549.1.9.14"
_OID_CHALLENGE_PASSWORD = "1.2.840.113549.1.9.7"
_CSR_LABEL = "CERTIFICATE REQUEST"


def is_csr(data: bytes) -> bool:
    """True se `data` è una CSR (in PEM, DER o Base64). Non solleva mai."""
    try:
        parsed = conversion.parse_input(data)
    except CerToolError:
        return False
    return len(parsed.objects) == 1 and parsed.objects[0].label == _CSR_LABEL


def load_csr(data: bytes) -> x509.CertificateSigningRequest:
    """Legge una CSR; accetta anche l'etichetta PEM «NEW CERTIFICATE REQUEST»."""
    try:
        parsed = conversion.parse_input(data)
    except CerToolError as exc:
        raise FormatNotRecognizedError("Il file non è una richiesta di certificato (CSR).") from exc
    csrs = [o for o in parsed.objects if o.label == _CSR_LABEL]
    if not csrs:
        raise FormatNotRecognizedError("Il file non contiene una richiesta di certificato (CSR).")
    try:
        return x509.load_der_x509_csr(csrs[0].der)
    except ValueError as exc:
        raise FormatNotRecognizedError("La richiesta di certificato è danneggiata.") from exc


def _signature_valid(csr: x509.CertificateSigningRequest) -> bool:
    try:
        return csr.is_signature_valid
    except (UnsupportedAlgorithm, ValueError):
        return False


def _requested_extensions(csr: x509.CertificateSigningRequest) -> tuple[ExtensionInfo, ...]:
    try:
        return describe_extension_list(csr.extensions)
    except ValueError:  # estensioni duplicate o malformate
        return ()


def _other_attributes(csr: x509.CertificateSigningRequest) -> tuple[tuple[str, str], ...]:
    result = []
    for attr in csr.attributes:
        oid = attr.oid.dotted_string
        if oid == _OID_EXTENSION_REQUEST:
            continue
        name = oid if attr.oid._name == "Unknown OID" else attr.oid._name
        if oid == _OID_CHALLENGE_PASSWORD:
            result.append((name, "presente (valore non mostrato)"))
        else:
            result.append((name, hex_bytes(attr.value)))
    return tuple(result)


def describe_csr(csr: x509.CertificateSigningRequest) -> CsrInfo:
    der = csr.public_bytes(serialization.Encoding.DER)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return CsrInfo(
        subject=csr.subject.rfc4514_string(),
        subject_attributes=name_attributes(csr.subject),
        public_key=describe_key(csr.public_key()),
        signature_algorithm=signature_name(csr.signature_algorithm_oid),
        signature_algorithm_oid=csr.signature_algorithm_oid.dotted_string,
        signature_valid=_signature_valid(csr),
        sha256=hex_bytes(digest.finalize()),
        extensions=_requested_extensions(csr),
        other_attributes=_other_attributes(csr),
    )
