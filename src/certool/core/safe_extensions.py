"""Lettura tollerante delle estensioni di un certificato.

`cert.extensions` della libreria crittografica rifiuta TUTTE le estensioni se anche una sola è
malformata (per esempio un qualificatore di policy con una struttura non prevista): il
certificato non si apre più. I certificati reali, anche di prestatori qualificati, a volte hanno
piccoli difetti di questo tipo e vanno comunque mostrati.

Qui le estensioni si leggono una per una: quelle valide restano normali; quella malformata
resta come estensione «non riconosciuta» (OID e byte originali) e se ne segnala l'OID, così
l'interfaccia può mostrarla in forma grezza con un avviso e i controlli sanno che non è assente.
Nessuna rete, nessuna chiave: la firma di prova usa una chiave casuale usa e getta.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache

from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


@dataclass(frozen=True)
class SafeExtensions:
    extensions: x509.Extensions
    malformed: frozenset[str]  # OID (con i punti) delle estensioni che la libreria non legge


@lru_cache(maxsize=1)
def _probe_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _probe(
    oid: x509.ObjectIdentifier, critical: bool, raw: bytes
) -> x509.Extension[x509.ExtensionType]:
    """Rilegge una sola estensione con la libreria; ValueError se è malformata."""
    key = _probe_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "prova")])
    start = datetime(2020, 1, 1, tzinfo=UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=1))
        .add_extension(x509.UnrecognizedExtension(oid, raw), critical)
        .sign(key, hashes.SHA256())
    )
    extension: x509.Extension[x509.ExtensionType] = cert.extensions[0]
    return extension


def _raw_extensions(der: bytes) -> list[tuple[x509.ObjectIdentifier, bool, bytes]]:
    parsed = asn1_x509.Certificate.load(der)["tbs_certificate"]["extensions"]
    result = []
    for item in parsed or []:
        oid = x509.ObjectIdentifier(item["extn_id"].dotted)
        result.append((oid, bool(item["critical"].native), bytes(item["extn_value"].contents)))
    return result


@lru_cache(maxsize=64)
def _read(der: bytes) -> SafeExtensions:
    cert = x509.load_der_x509_certificate(der)
    try:
        return SafeExtensions(cert.extensions, frozenset())
    except ValueError:
        pass  # almeno un'estensione è malformata (o duplicata): si leggono una per una
    items: list[x509.Extension[x509.ExtensionType]] = []
    malformed: set[str] = set()
    try:
        raws = _raw_extensions(der)
    except Exception:  # noqa: BLE001 - struttura troppo rovinata anche per asn1crypto
        return SafeExtensions(x509.Extensions([]), frozenset())
    for oid, critical, raw in raws:
        try:
            items.append(_probe(oid, critical, raw))
        except ValueError:
            malformed.add(oid.dotted_string)
            items.append(x509.Extension(oid, critical, x509.UnrecognizedExtension(oid, raw)))
    return SafeExtensions(x509.Extensions(items), frozenset(malformed))


def read_extensions(cert: x509.Certificate) -> SafeExtensions:
    """Le estensioni del certificato anche se qualcuna è malformata."""
    return _read(cert.public_bytes(serialization.Encoding.DER))


def certificate_extensions(cert: x509.Certificate) -> x509.Extensions:
    return read_extensions(cert).extensions


def malformed_extension_oids(cert: x509.Certificate) -> frozenset[str]:
    return read_extensions(cert).malformed
