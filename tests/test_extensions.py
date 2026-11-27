import ipaddress
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from certool.core.certificate import describe_certificate
from certool.core.extensions import describe_extensions

UNKNOWN_OID = x509.ObjectIdentifier("1.2.3.4.5.6")


@pytest.fixture(scope="module")
def full_cert(rsa_key: rsa.RSAPrivateKey) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Estensioni")])
    now = datetime.now(UTC)
    pub = rsa_key.public_key()
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(pub)
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=10))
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
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, UNKNOWN_OID]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("example.test"),
                    x509.RFC822Name("a@example.test"),
                    x509.IPAddress(ipaddress.ip_address("10.0.0.1")),
                    x509.UniformResourceIdentifier("https://example.test"),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(pub), critical=False)
        .add_extension(x509.UnrecognizedExtension(UNKNOWN_OID, b"\x04\x01\xff"), critical=False)
        .add_extension(x509.InhibitAnyPolicy(3), critical=True)
        .sign(rsa_key, hashes.SHA256())
    )


@pytest.fixture(scope="module")
def by_name(full_cert: x509.Certificate):  # type: ignore[no-untyped-def]
    return {e.name: e for e in describe_extensions(full_cert)}


def test_key_usage(by_name) -> None:  # type: ignore[no-untyped-def]
    ext = by_name["keyUsage"]
    assert ext.critical
    assert ext.values == ("Digital Signature", "Non Repudiation (Content Commitment)")


def test_key_usage_con_key_agreement(rsa_key: rsa.RSAPrivateKey) -> None:
    flags = dict.fromkeys(
        (
            "digital_signature",
            "content_commitment",
            "key_encipherment",
            "data_encipherment",
            "key_cert_sign",
            "crl_sign",
            "decipher_only",
        ),
        False,
    )
    ku = x509.KeyUsage(key_agreement=True, encipher_only=True, **flags)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ka")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(rsa_key.public_key())
        .serial_number(2)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .add_extension(ku, critical=True)
        .sign(rsa_key, hashes.SHA256())
    )
    assert describe_extensions(cert)[0].values == ("Key Agreement", "Encipher Only")


def test_extended_key_usage(by_name) -> None:  # type: ignore[no-untyped-def]
    values = by_name["extendedKeyUsage"].values
    assert values == ("clientAuth (1.3.6.1.5.5.7.3.2)", "1.2.3.4.5.6")


def test_san(by_name) -> None:  # type: ignore[no-untyped-def]
    assert by_name["subjectAltName"].values == (
        "DNS: example.test",
        "Email: a@example.test",
        "IP: 10.0.0.1",
        "URI: https://example.test",
    )


def test_basic_constraints(by_name) -> None:  # type: ignore[no-untyped-def]
    ext = by_name["basicConstraints"]
    assert ext.critical
    assert ext.values == ("CA: Sì", "Lunghezza massima del percorso: 2")


def test_identificatori_di_chiave(by_name, full_cert: x509.Certificate) -> None:  # type: ignore[no-untyped-def]
    ski = by_name["subjectKeyIdentifier"].values[0]
    assert (
        ski.replace(":", "").lower()
        == full_cert.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest.hex()
    )
    assert by_name["authorityKeyIdentifier"].values[0] == f"Key ID: {ski}"


def test_estensione_sconosciuta_in_forma_grezza(by_name) -> None:  # type: ignore[no-untyped-def]
    ext = by_name["1.2.3.4.5.6"]
    assert not ext.decoded  # struttura sconosciuta: decodifica generica + DER esadecimale
    assert ext.values == ("OCTET STRING: FF", "DER (esadecimale): 04:01:FF")


def test_inhibit_any_policy_decodificata(by_name) -> None:  # type: ignore[no-untyped-def]
    ext = by_name["inhibitAnyPolicy"]
    assert ext.decoded
    assert ext.critical
    assert ext.values == ("AnyPolicy vietata dopo: 3 certificati",)


def test_certificato_senza_estensioni(self_signed_cert: x509.Certificate) -> None:
    assert describe_certificate(self_signed_cert).extensions == ()


def test_describe_certificate_include_le_estensioni(full_cert: x509.Certificate) -> None:
    assert len(describe_certificate(full_cert).extensions) == 8
