"""Caso d'uso: creare un P12 da chiave privata, certificato e catena (file separati)."""

from dataclasses import dataclass
from pathlib import Path

from cryptography import x509

from certool.core.certificate import load_certificates
from certool.core.errors import CerToolError
from certool.core.keys import load_private_key
from certool.core.pkcs12 import Pkcs12Bundle, Pkcs12Profile
from certool.core.pkcs12_info import Pkcs12Protection
from certool.core.verification import key_matches_certificate, order_chain, verify_chain
from certool.infrastructure.files import read_file
from certool.services.pkcs12_edit import save_bundle


class KeyCertificateMismatchError(CerToolError):
    """La chiave privata non corrisponde a nessun certificato fornito."""


@dataclass(frozen=True)
class CreationResult:
    main_subject: str
    chain_length: int  # certificati CA inclusi, oltre a quello principale
    chain_complete: bool  # la catena arriva a una radice autofirmata valida
    friendly_name: str | None
    protection: Pkcs12Protection | None


def _common_name(cert: x509.Certificate) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else None


def create_pkcs12(
    key_path: Path,
    key_password: str | None,
    cert_path: Path,
    chain_paths: list[Path],
    new_password: str,
    profile: Pkcs12Profile,
    destination: Path,
    friendly_name: str | None = None,
) -> CreationResult:
    """Crea `destination`. Se `cert_path` contiene più certificati sceglie quello della chiave.

    Chiave e certificato possono stare nello stesso file (es. un unico PEM). Il nome
    predefinito del P12 è il Common Name del certificato. La catena viene disposta
    dall'emittente del certificato verso la radice.
    """
    key = load_private_key(
        read_file(key_path), key_password.encode("utf-8") if key_password else None
    )
    candidates = load_certificates(read_file(cert_path))
    main = next((c for c in candidates if key_matches_certificate(key, c)), None)
    if main is None:
        raise KeyCertificateMismatchError(
            "La chiave privata non corrisponde al certificato"
            + ("" if len(candidates) == 1 else " (nessuno dei certificati del file)")
            + "."
        )
    pool = [c for c in candidates if c != main]
    for path in chain_paths:
        pool.extend(load_certificates(read_file(path)))
    chain = order_chain(main, pool)
    name = (friendly_name or "").strip() or _common_name(main)
    bundle = Pkcs12Bundle(key, main, chain, name, [None] * len(chain))
    protection = save_bundle(bundle, new_password, profile, destination)
    report = verify_chain([main, *chain])
    return CreationResult(
        main_subject=main.subject.rfc4514_string(),
        chain_length=len(chain),
        chain_complete=report.complete,
        friendly_name=name,
        protection=protection,
    )
