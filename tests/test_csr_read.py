import base64
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import AttributeOID, ExtendedKeyUsageOID, NameOID

from certool.core.csr import describe_csr, is_csr, load_csr
from certool.core.errors import FormatNotRecognizedError
from certool.services.csr import inspect_csr_file, is_csr_file

PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER


def _csr(key: Any, hash_alg: hashes.HashAlgorithm | None = None, **opts: Any) -> bytes:
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Org Prova"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Mario Rossi"),
            ]
        )
    )
    if opts.get("extensions", True):
        builder = (
            builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName("a.test"), x509.RFC822Name("m@a.test")]),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=True,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        )
    if opts.get("challenge"):
        builder = builder.add_attribute(AttributeOID.CHALLENGE_PASSWORD, b"segreto-da-non-mostrare")
    return builder.sign(key, hash_alg or hashes.SHA256()).public_bytes(opts.get("enc", PEM))


@pytest.fixture(scope="module")
def rsa_csr_pem(rsa_key: rsa.RSAPrivateKey) -> bytes:
    return _csr(rsa_key)


def test_descrizione_completa(rsa_csr_pem: bytes) -> None:
    info = describe_csr(load_csr(rsa_csr_pem))
    assert [a.label for a in info.subject_attributes] == [
        "countryName",
        "organizationName",
        "commonName",
    ]
    assert info.public_key.algorithm == "RSA"
    assert info.public_key.size_bits == 2048
    assert info.signature_algorithm == "sha256WithRSAEncryption"
    assert info.signature_valid
    assert len(info.sha256.split(":")) == 32
    by_name = {e.name: e for e in info.extensions}
    assert by_name["subjectAltName"].values == ("DNS: a.test", "Email: m@a.test")
    assert by_name["keyUsage"].critical
    assert by_name["keyUsage"].values == (
        "Digital Signature",
        "Non Repudiation (Content Commitment)",
    )
    assert by_name["extendedKeyUsage"].values == ("clientAuth (1.3.6.1.5.5.7.3.2)",)
    assert info.other_attributes == ()


def test_chiave_ec() -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    info = describe_csr(load_csr(_csr(key, hashes.SHA384())))
    assert (info.public_key.algorithm, info.public_key.size_bits) == ("EC", 384)
    assert info.public_key.detail == "secp384r1"
    assert info.signature_algorithm == "ecdsa-with-SHA384"


def test_csr_senza_estensioni(rsa_key: rsa.RSAPrivateKey) -> None:
    info = describe_csr(load_csr(_csr(rsa_key, extensions=False)))
    assert info.extensions == ()


def test_challenge_password_non_viene_mostrata(rsa_key: rsa.RSAPrivateKey) -> None:
    info = describe_csr(load_csr(_csr(rsa_key, challenge=True)))
    assert info.other_attributes == (("challengePassword", "presente (valore non mostrato)"),)
    assert "segreto" not in repr(info)


def test_formati_pem_der_base64_e_vecchia_etichetta(rsa_key: rsa.RSAPrivateKey) -> None:
    pem = _csr(rsa_key)
    der = _csr(rsa_key, enc=DER)
    old_label = pem.replace(b"CERTIFICATE REQUEST", b"NEW CERTIFICATE REQUEST")
    for data in (pem, der, base64.b64encode(der), old_label):
        assert is_csr(data)
        assert describe_csr(load_csr(data)).public_key.size_bits == 2048


def test_firma_alterata_viene_rilevata(rsa_key: rsa.RSAPrivateKey) -> None:
    der = bytearray(_csr(rsa_key, enc=DER))
    position = bytes(der).index(b"Mario Rossi")
    der[position] ^= 0x01  # cambia una lettera del nome: la firma non torna più
    info = describe_csr(load_csr(bytes(der)))
    assert not info.signature_valid


def test_un_certificato_non_e_una_csr(self_signed_cert: x509.Certificate) -> None:
    pem = self_signed_cert.public_bytes(PEM)
    assert not is_csr(pem)
    with pytest.raises(FormatNotRecognizedError, match="CSR"):
        load_csr(pem)


@pytest.mark.parametrize("data", [b"", b"testo", b"\x30\x03\x02\x01\x01"])
def test_dati_non_validi(data: bytes) -> None:
    assert not is_csr(data)
    with pytest.raises(FormatNotRecognizedError):
        load_csr(data)


def test_csr_danneggiata_con_etichetta_giusta() -> None:
    pem = b"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"
    with pytest.raises(FormatNotRecognizedError):
        load_csr(pem)


def test_servizio(rsa_csr_pem: bytes, tmp_path: Path, self_signed_cert: x509.Certificate) -> None:
    path = tmp_path / "richiesta.csr"
    path.write_bytes(rsa_csr_pem)
    assert is_csr_file(path)
    result = inspect_csr_file(path)
    assert result.file_name == "richiesta.csr"
    assert result.source_format == "PEM"
    assert result.info.signature_valid
    cert_path = tmp_path / "c.pem"
    cert_path.write_bytes(self_signed_cert.public_bytes(PEM))
    assert not is_csr_file(cert_path)
    assert not is_csr_file(tmp_path / "manca.csr")
