from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from certool.core.certificate import describe_certificate, load_certificates
from certool.core.errors import FormatNotRecognizedError


def _make(key: Any, hash_alg: hashes.HashAlgorithm | None = None) -> x509.Certificate:
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "Prova"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Org Test"),
        ]
    )
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0xABCDEF)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hash_alg)
    )


def test_pem_e_der_danno_lo_stesso_risultato(self_signed_cert: x509.Certificate) -> None:
    pem = self_signed_cert.public_bytes(serialization.Encoding.PEM)
    der = self_signed_cert.public_bytes(serialization.Encoding.DER)
    assert load_certificates(pem) == load_certificates(der) == [self_signed_cert]


def test_pem_con_piu_certificati(self_signed_cert: x509.Certificate) -> None:
    pem = self_signed_cert.public_bytes(serialization.Encoding.PEM) * 3
    assert len(load_certificates(pem)) == 3


def test_pem_con_testo_prima_del_certificato(self_signed_cert: x509.Certificate) -> None:
    pem = b"Bag Attributes\n  friendlyName: x\n" + self_signed_cert.public_bytes(
        serialization.Encoding.PEM
    )
    assert load_certificates(pem) == [self_signed_cert]


def test_rsa_dettagli(rsa_key: rsa.RSAPrivateKey) -> None:
    info = describe_certificate(_make(rsa_key, hashes.SHA256()))
    assert "CN=Prova" in info.subject
    assert [a.label for a in info.subject_attributes] == ["commonName", "organizationName"]
    assert info.serial_number_hex == "ABCDEF"
    assert info.public_key.algorithm == "RSA"
    assert info.public_key.size_bits == 2048
    assert info.signature_algorithm == "sha256WithRSAEncryption"
    assert info.self_signed
    assert info.not_after > info.not_before


def test_impronte_formato_e_valore(self_signed_cert: x509.Certificate) -> None:
    info = describe_certificate(self_signed_cert)
    assert len(info.sha1.split(":")) == 20
    assert len(info.sha256.split(":")) == 32
    assert info.sha256 == self_signed_cert.fingerprint(hashes.SHA256()).hex(":").upper()


def test_chiave_ec() -> None:
    info = describe_certificate(_make(ec.generate_private_key(ec.SECP384R1()), hashes.SHA384()))
    assert (info.public_key.algorithm, info.public_key.size_bits) == ("EC", 384)
    assert info.public_key.detail == "secp384r1"
    assert info.signature_algorithm == "ecdsa-with-SHA384"


def test_chiave_ed25519() -> None:
    info = describe_certificate(_make(ed25519.Ed25519PrivateKey.generate()))
    assert info.public_key.algorithm == "Ed25519"


@pytest.mark.parametrize("data", [b"", b"non sono un certificato", b"\x30\x03\x01\x01\x00"])
def test_dati_non_validi(data: bytes) -> None:
    with pytest.raises(FormatNotRecognizedError):
        load_certificates(data)


def test_pem_di_chiave_privata_rifiutato(rsa_key: rsa.RSAPrivateKey) -> None:
    pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(FormatNotRecognizedError, match="non contiene certificati"):
        load_certificates(pem)
