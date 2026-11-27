import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from certool.core.certificate import load_certificates
from certool.core.conversion import (
    ConversionError,
    ConvertFormat,
    convert,
    guess_label,
    parse_input,
)
from certool.core.errors import FormatNotRecognizedError
from certool.services.conversion import convert_file, detect_file, suggested_name

PEM, DER, B64 = ConvertFormat.PEM, ConvertFormat.DER, ConvertFormat.BASE64
Enc = serialization.Encoding
Fmt = serialization.PrivateFormat
NoEnc = serialization.NoEncryption()


@pytest.fixture(scope="module")
def cert(rsa_key: rsa.RSAPrivateKey) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Conv")])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(rsa_key.public_key())
        .serial_number(7)
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=5))
        .sign(rsa_key, hashes.SHA256())
    )


# --- certificati: tutte le combinazioni ---


@pytest.mark.parametrize("source", list(ConvertFormat))
@pytest.mark.parametrize("target", list(ConvertFormat))
def test_certificato_tutte_le_conversioni(
    cert: x509.Certificate, source: ConvertFormat, target: ConvertFormat
) -> None:
    der_bytes = cert.public_bytes(Enc.DER)
    inputs = {
        PEM: cert.public_bytes(Enc.PEM),
        DER: der_bytes,
        B64: base64.b64encode(der_bytes),
    }
    out = convert(inputs[source], target)
    parsed = parse_input(out)
    assert parsed.fmt is target
    assert parsed.objects[0].label == "CERTIFICATE"
    assert parsed.objects[0].der == der_bytes


def test_formati_di_uscita(cert: x509.Certificate) -> None:
    pem = convert(cert.public_bytes(Enc.DER), PEM)
    assert pem.startswith(b"-----BEGIN CERTIFICATE-----\n")
    assert pem.endswith(b"-----END CERTIFICATE-----\n")
    assert all(len(line) <= 64 for line in pem.splitlines()[1:-1])
    assert x509.load_pem_x509_certificate(pem) == cert
    b64 = convert(pem, B64)
    assert b"BEGIN" not in b64
    assert base64.b64decode(b64) == cert.public_bytes(Enc.DER)
    assert convert(pem, DER) == cert.public_bytes(Enc.DER)


def test_base64_con_ritorni_a_capo_e_spazi(cert: x509.Certificate) -> None:
    raw = base64.b64encode(cert.public_bytes(Enc.DER)).decode()
    wrapped = "\r\n".join(raw[i : i + 76] for i in range(0, len(raw), 76)) + "\r\n"
    assert parse_input(wrapped.encode()).fmt is B64


def test_pem_con_testo_prima_e_crlf(cert: x509.Certificate) -> None:
    pem = b"Bag Attributes\r\n  friendlyName: x\r\n" + cert.public_bytes(Enc.PEM).replace(
        b"\n", b"\r\n"
    )
    assert parse_input(pem).objects[0].der == cert.public_bytes(Enc.DER)


# --- altri tipi di oggetto ---


def test_csr(rsa_key: rsa.RSAPrivateKey) -> None:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "csr")]))
        .sign(rsa_key, hashes.SHA256())
    )
    der_bytes = csr.public_bytes(Enc.DER)
    assert guess_label(der_bytes) == "CERTIFICATE REQUEST"
    assert x509.load_pem_x509_csr(convert(der_bytes, PEM)) == csr


def test_nuova_csr_riconosciuta_come_csr(rsa_key: rsa.RSAPrivateKey) -> None:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "csr")]))
        .sign(rsa_key, hashes.SHA256())
    )
    pem = csr.public_bytes(Enc.PEM).replace(b"CERTIFICATE REQUEST", b"NEW CERTIFICATE REQUEST")
    assert parse_input(pem).objects[0].label == "CERTIFICATE REQUEST"


@pytest.mark.parametrize(
    ("make_pem", "label"),
    [
        (lambda k: k.private_bytes(Enc.PEM, Fmt.PKCS8, NoEnc), "PRIVATE KEY"),
        (lambda k: k.private_bytes(Enc.PEM, Fmt.TraditionalOpenSSL, NoEnc), "RSA PRIVATE KEY"),
        (
            lambda k: k.private_bytes(
                Enc.PEM, Fmt.PKCS8, serialization.BestAvailableEncryption(b"pw")
            ),
            "ENCRYPTED PRIVATE KEY",
        ),
        (
            lambda k: k.public_key().public_bytes(Enc.PEM, serialization.PublicFormat.PKCS1),
            "RSA PUBLIC KEY",
        ),
        (
            lambda k: k.public_key().public_bytes(
                Enc.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ),
            "PUBLIC KEY",
        ),
    ],
)
def test_chiavi_rsa_pem_der_pem(rsa_key: rsa.RSAPrivateKey, make_pem: Any, label: str) -> None:
    pem = make_pem(rsa_key)
    der_bytes = convert(pem, DER)
    assert guess_label(der_bytes) == label  # il tipo si riconosce anche senza intestazione
    assert convert(der_bytes, PEM) == pem.replace(b"\r\n", b"\n")  # round-trip identico
    assert convert(convert(pem, B64), PEM) == pem


def test_chiave_ec_sec1_e_dsa() -> None:
    ec_key = ec.generate_private_key(ec.SECP256R1())
    der_ec = ec_key.private_bytes(Enc.DER, Fmt.TraditionalOpenSSL, NoEnc)
    assert guess_label(der_ec) == "EC PRIVATE KEY"
    dsa_key = dsa.generate_private_key(2048)
    der_dsa = dsa_key.private_bytes(Enc.DER, Fmt.TraditionalOpenSSL, NoEnc)
    assert guess_label(der_dsa) == "DSA PRIVATE KEY"


def test_chiave_cifrata_resta_cifrata(rsa_key: rsa.RSAPrivateKey) -> None:
    pem = rsa_key.private_bytes(Enc.PEM, Fmt.PKCS8, serialization.BestAvailableEncryption(b"pw"))
    back = convert(convert(pem, DER), PEM)
    assert serialization.load_pem_private_key(back, b"pw")


def test_pem_vecchio_stile_cifrato_rifiutato() -> None:
    pem = (
        b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
        b"DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\nAAAA\n"
        b"-----END RSA PRIVATE KEY-----\n"
    )
    with pytest.raises(ConversionError, match="Proc-Type"):
        convert(pem, DER)


# --- più oggetti ---


def test_pem_con_piu_certificati(cert: x509.Certificate) -> None:
    pem = cert.public_bytes(Enc.PEM) * 2
    assert len(parse_input(pem).objects) == 2
    assert convert(pem, PEM) == pem
    for target in (DER, B64):
        with pytest.raises(ConversionError, match="2 oggetti"):
            convert(pem, target)


# --- errori ---


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"testo qualunque",
        b"\x00\x01\x02",
        b"-----BEGIN CERTIFICATE-----\nnon base64!!\n-----END CERTIFICATE-----\n",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n",
        base64.b64encode(b"non e' DER"),
    ],
)
def test_input_non_valido(data: bytes) -> None:
    with pytest.raises(FormatNotRecognizedError):
        parse_input(data)


def test_der_valido_ma_tipo_sconosciuto() -> None:
    with pytest.raises(FormatNotRecognizedError, match="tipo di contenuto"):
        parse_input(bytes.fromhex("3003020101"))  # SEQUENCE { INTEGER 1 }


def test_p12_non_si_converte(cert: x509.Certificate, rsa_key: rsa.RSAPrivateKey) -> None:
    data = pkcs12.serialize_key_and_certificates(b"x", rsa_key, cert, None, NoEnc)
    assert guess_label(data) == "PKCS12"
    with pytest.raises(ConversionError, match="P12"):
        convert(data, PEM)


def test_der_troncato(cert: x509.Certificate) -> None:
    with pytest.raises(FormatNotRecognizedError):
        parse_input(cert.public_bytes(Enc.DER)[:-5])


# --- lettura certificati in Base64 ---


def test_load_certificates_accetta_base64(cert: x509.Certificate) -> None:
    assert load_certificates(base64.b64encode(cert.public_bytes(Enc.DER))) == [cert]


# --- servizio ---


def test_servizio_rileva_e_converte(cert: x509.Certificate, tmp_path: Path) -> None:
    src = tmp_path / "a.cer"
    src.write_bytes(cert.public_bytes(Enc.DER))
    detection = detect_file(src)
    assert detection.source_format is DER
    assert detection.contents == ("Certificato",)
    assert not detection.has_private_key
    assert detection.target_formats == (PEM, DER, B64)
    dest = tmp_path / "a.pem"
    convert_file(src, PEM, dest)
    assert x509.load_pem_x509_certificate(dest.read_bytes()) == cert
    assert src.read_bytes() == cert.public_bytes(Enc.DER)  # il sorgente non cambia


def test_servizio_segnala_chiave_privata_e_multi_oggetto(
    cert: x509.Certificate, rsa_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    src = tmp_path / "tutto.pem"
    src.write_bytes(cert.public_bytes(Enc.PEM) + rsa_key.private_bytes(Enc.PEM, Fmt.PKCS8, NoEnc))
    detection = detect_file(src)
    assert detection.has_private_key
    assert detection.contents == ("Certificato", "Chiave privata (PKCS#8)")
    assert detection.target_formats == (PEM,)


def test_servizio_rifiuta_di_sovrascrivere_il_sorgente(
    cert: x509.Certificate, tmp_path: Path
) -> None:
    src = tmp_path / "a.pem"
    src.write_bytes(cert.public_bytes(Enc.PEM))
    with pytest.raises(ConversionError, match="nome diverso"):
        convert_file(src, DER, src)


def test_servizio_p12_senza_formati_di_destinazione(
    cert: x509.Certificate, rsa_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    src = tmp_path / "a.p12"
    src.write_bytes(pkcs12.serialize_key_and_certificates(b"x", rsa_key, cert, None, NoEnc))
    assert detect_file(src).target_formats == ()


def test_nome_suggerito(tmp_path: Path) -> None:
    assert suggested_name(tmp_path / "mio.cer", PEM) == "mio.pem"
    assert suggested_name(tmp_path / "mio.pem", B64) == "mio.b64"
