"""Verifica della firma di una risposta OCSP già in mano, senza un certificato da controllare.

Serve quando si apre una risposta salvata: si indica il certificato della CA e si controlla
chi ha firmato. Nessuna rete.
"""

from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp

from certool.core import der
from certool.core.ocsp import ResponderRole, find_signer, verify_signature


@dataclass(frozen=True)
class OcspSignatureResult:
    """Esito della verifica della firma di una risposta OCSP con i certificati forniti."""

    issuer_found: bool  # tra i certificati c'è chi ha firmato la risposta (CA o delegato)
    valid: bool
    role: ResponderRole
    signer: str | None  # soggetto del certificato che ha firmato
    covers_issuer: bool  # gli hash di nome e chiave nella risposta sono quelli di questa CA
    warnings: tuple[str, ...]


def issuer_hashes_match(response: ocsp.OCSPResponse, issuer: x509.Certificate) -> bool:
    """La risposta si riferisce a certificati emessi da `issuer` (hash di nome e chiave)?"""
    algorithm = response.hash_algorithm
    name_digest = hashes.Hash(algorithm)
    name_digest.update(issuer.subject.public_bytes())
    spki = issuer.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    root = der.parse_single(spki)
    kids = der.children(root) if root else None
    if not kids or len(kids) != 2:
        return False
    key_digest = hashes.Hash(algorithm)
    key_digest.update(kids[1].value[1:])  # senza il byte dei bit inutilizzati
    return bool(
        name_digest.finalize() == response.issuer_name_hash
        and key_digest.finalize() == response.issuer_key_hash
    )


def verify_response_signature(
    response: ocsp.OCSPResponse,
    candidates: list[x509.Certificate],
    now: datetime | None = None,
) -> OcspSignatureResult:
    """Verifica la firma con la CA emittente o con il suo risponditore delegato.

    `candidates` sono i certificati della CA forniti dall'utente; un risponditore delegato
    deve essere incluso nella risposta stessa ed emesso da uno di essi.
    """
    now = now or datetime.now(UTC)
    last_warnings: list[str] = []
    for issuer in candidates:
        signer, role, warnings = find_signer(response, issuer, now)
        if signer is None:
            last_warnings = warnings
            continue
        valid = verify_signature(signer.public_key(), response)
        all_warnings = list(warnings)
        covers = issuer_hashes_match(response, issuer)
        if not valid:
            all_warnings.append("La firma della risposta NON è valida.")
        if not covers:
            all_warnings.append("La risposta riguarda certificati di un'altra CA.")
        return OcspSignatureResult(
            True, valid, role, signer.subject.rfc4514_string(), covers, tuple(all_warnings)
        )
    return OcspSignatureResult(
        False, False, ResponderRole.UNVERIFIED, None, False, tuple(last_warnings)
    )
