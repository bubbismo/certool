"""Rilevamento automatico del formato: ogni tipo, ogni codifica, a prescindere dall'estensione."""

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID

from certool.core import der
from certool.core.detect import ContentKind, Encoding, detect_format
from certool.core.errors import FormatNotRecognizedError
from certool.services.opening import (
    detect_bytes,
    detect_file,
    is_viewable,
    not_viewable_message,
)

PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER


def _wrap(b64: bytes) -> bytes:
    text = b64.decode("ascii")
    return "\n".join(text[i : i + 64] for i in range(0, len(text), 64)).encode("ascii")


def _pem(label: str, data: bytes) -> bytes:
    body = _wrap(base64.b64encode(data))
    return (
        b"-----BEGIN "
        + label.encode()
        + b"-----\n"
        + body
        + b"\n-----END "
        + label.encode()
        + b"-----\n"
    )


def _crl(key: rsa.RSAPrivateKey) -> x509.CertificateRevocationList:
    now = datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")])
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(name)
        .last_update(now)
        .next_update(now + timedelta(days=1))
    )
    return builder.sign(key, hashes.SHA256())


def _csr(key: rsa.RSAPrivateKey) -> x509.CertificateSigningRequest:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")])
    return x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA256())


def _timestamp_token() -> bytes:
    """ContentInfo signedData con contenuto TSTInfo: la forma basta al rilevamento."""
    encap = der.encode_tlv(
        der.TAG_SEQUENCE,
        der.encode_oid("1.2.840.113549.1.9.16.1.4")
        + der.encode_tlv(0xA0, der.encode_tlv(der.TAG_OCTET_STRING, b"x")),
    )
    signed = der.encode_tlv(
        der.TAG_SEQUENCE,
        der.encode_tlv(der.TAG_INTEGER, b"\x03") + der.encode_tlv(0x31, b"") + encap,
    )
    return der.encode_tlv(
        der.TAG_SEQUENCE,
        der.encode_oid("1.2.840.113549.1.7.2") + der.encode_tlv(0xA0, signed),
    )


def _timestamp_response(*, granted: bool) -> bytes:
    status = der.encode_tlv(
        der.TAG_SEQUENCE, der.encode_tlv(der.TAG_INTEGER, b"\x00" if granted else b"\x02")
    )
    return der.encode_tlv(der.TAG_SEQUENCE, status + (_timestamp_token() if granted else b""))


@pytest.fixture
def objects(
    rsa_key: rsa.RSAPrivateKey, self_signed_cert: x509.Certificate
) -> dict[ContentKind, bytes]:
    """Un esempio DER per ciascun tipo."""
    p12 = pkcs12.serialize_key_and_certificates(
        b"n", rsa_key, self_signed_cert, None, serialization.BestAvailableEncryption(b"pw")
    )
    signed = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(b"ciao")
        .add_signer(self_signed_cert, rsa_key, hashes.SHA256())
        .sign(DER, [pkcs7.PKCS7Options.Binary])
    )
    return {
        ContentKind.CERTIFICATE: self_signed_cert.public_bytes(DER),
        ContentKind.CSR: _csr(rsa_key).public_bytes(DER),
        ContentKind.CRL: _crl(rsa_key).public_bytes(DER),
        ContentKind.OCSP_RESPONSE: ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.UNAUTHORIZED
        ).public_bytes(DER),
        ContentKind.TIMESTAMP: _timestamp_token(),
        ContentKind.SIGNED_DATA: signed,
        ContentKind.PKCS12: p12,
        ContentKind.PRIVATE_KEY: rsa_key.private_bytes(
            DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
        ContentKind.PUBLIC_KEY: rsa_key.public_key().public_bytes(
            DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
    }


_PEM_LABELS = {
    ContentKind.CERTIFICATE: "CERTIFICATE",
    ContentKind.CSR: "CERTIFICATE REQUEST",
    ContentKind.CRL: "X509 CRL",
    ContentKind.SIGNED_DATA: "PKCS7",
    ContentKind.TIMESTAMP: "PKCS7",
    ContentKind.PRIVATE_KEY: "PRIVATE KEY",
    ContentKind.PUBLIC_KEY: "PUBLIC KEY",
}


@pytest.mark.parametrize("kind", list(ContentKind)[:9])
def test_der_di_ogni_tipo(objects: dict[ContentKind, bytes], kind: ContentKind) -> None:
    result = detect_format(objects[kind])
    assert (result.kind, result.encoding) == (kind, Encoding.DER)


@pytest.mark.parametrize("kind", list(ContentKind)[:9])
def test_base64_di_ogni_tipo(objects: dict[ContentKind, bytes], kind: ContentKind) -> None:
    result = detect_format(_wrap(base64.b64encode(objects[kind])))
    assert (result.kind, result.encoding) == (kind, Encoding.BASE64)


@pytest.mark.parametrize("kind", list(_PEM_LABELS))
def test_pem_di_ogni_tipo(objects: dict[ContentKind, bytes], kind: ContentKind) -> None:
    result = detect_format(_pem(_PEM_LABELS[kind], objects[kind]))
    assert (result.kind, result.encoding) == (kind, Encoding.PEM)


def test_pem_p12_non_esiste_ma_l_etichetta_si_riconosce(objects: dict[ContentKind, bytes]) -> None:
    result = detect_format(_pem("PKCS12", objects[ContentKind.PKCS12]))
    assert result.kind is ContentKind.PKCS12


def test_marca_temporale_risposta_completa_e_rifiutata() -> None:
    assert detect_format(_timestamp_response(granted=True)).kind is ContentKind.TIMESTAMP
    assert detect_format(_timestamp_response(granted=False)).kind is ContentKind.TIMESTAMP


def test_pkcs7_non_marca_resta_file_firmato(objects: dict[ContentKind, bytes]) -> None:
    assert detect_format(objects[ContentKind.SIGNED_DATA]).kind is ContentKind.SIGNED_DATA


def test_pem_con_certificato_e_chiave_vince_il_certificato(
    objects: dict[ContentKind, bytes],
) -> None:
    data = _pem("PRIVATE KEY", objects[ContentKind.PRIVATE_KEY]) + _pem(
        "CERTIFICATE", objects[ContentKind.CERTIFICATE]
    )
    assert detect_format(data).kind is ContentKind.CERTIFICATE


def test_pem_con_certificato_e_testo_attorno(objects: dict[ContentKind, bytes]) -> None:
    data = b"Bag Attributes\n  friendlyName: x\n" + _pem(
        "CERTIFICATE", objects[ContentKind.CERTIFICATE]
    )
    assert detect_format(data).kind is ContentKind.CERTIFICATE


def test_pem_con_a_capo_windows(objects: dict[ContentKind, bytes]) -> None:
    data = _pem("CERTIFICATE", objects[ContentKind.CERTIFICATE]).replace(b"\n", b"\r\n")
    assert detect_format(data).kind is ContentKind.CERTIFICATE


def test_chiavi_vecchio_formato_e_cifrate() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    traditional = key.private_bytes(
        PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    )
    encrypted = key.private_bytes(
        PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw")
    )
    assert detect_format(traditional).kind is ContentKind.PRIVATE_KEY
    assert detect_format(encrypted).kind is ContentKind.PRIVATE_KEY


def test_base64_con_spazi_e_a_capo_diversi(objects: dict[ContentKind, bytes]) -> None:
    raw = base64.b64encode(objects[ContentKind.CERTIFICATE])
    assert detect_format(raw).kind is ContentKind.CERTIFICATE  # su una riga
    spaced = b"\r\n  ".join(raw[i : i + 50] for i in range(0, len(raw), 50))
    assert detect_format(spaced).kind is ContentKind.CERTIFICATE


def test_pdf_e_xml() -> None:
    assert detect_format(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj").kind is ContentKind.PDF
    assert detect_format(b"\xef\xbb\xbf<?xml version='1.0'?><a/>").kind is ContentKind.XML
    assert detect_format(b"  \n<ds:Signature xmlns:ds='x'/>").kind is ContentKind.XML
    assert detect_format(b"%PDF-1.4 ...").encoding is Encoding.RAW


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"   \n",
        b"ciao, questo non e' un certificato",
        b"\x00\x01\x02\x03",
        b"0\x82\x10",  # SEQUENCE con lunghezza oltre i dati
        b"-----BEGIN CERTIFICATE-----\nAAAA\n",  # PEM senza chiusura
        b"-----BEGIN QUALCOSA-----\nAAAA\n-----END QUALCOSA-----\n",
        b"QUJDRA==",  # Base64 valido ma non ASN.1
        bytes(range(256)) * 4,
    ],
)
def test_non_riconosciuti(data: bytes) -> None:
    result = detect_format(data)
    assert result.kind is ContentKind.UNKNOWN
    assert result.encoding is None


@pytest.mark.parametrize("kind", [ContentKind.CERTIFICATE, ContentKind.CRL, ContentKind.CSR])
def test_file_troncati_non_sono_riconosciuti(
    objects: dict[ContentKind, bytes], kind: ContentKind
) -> None:
    data = objects[kind]
    assert detect_format(data[: len(data) // 2]).kind is ContentKind.UNKNOWN
    assert detect_format(base64.b64encode(data)[:-8]).kind is ContentKind.UNKNOWN


def test_non_solleva_mai_su_dati_casuali() -> None:
    import random

    rng = random.Random(7)
    for _ in range(300):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 60)))
        if rng.random() < 0.5 and data:
            data = b"\x30" + data
        detect_format(data)


def test_ignora_l_estensione(objects: dict[ContentKind, bytes], tmp_path: Path) -> None:
    cert = objects[ContentKind.CERTIFICATE]
    for name in ("a.p12", "a.pdf", "a.txt", "senza_estensione", "a.crl"):
        path = tmp_path / name
        path.write_bytes(cert)
        assert detect_file(path).kind is ContentKind.CERTIFICATE
    crl_path = tmp_path / "x.cer"
    crl_path.write_bytes(objects[ContentKind.CRL])
    assert detect_file(crl_path).kind is ContentKind.CRL


def test_file_vuoto_da_errore_chiaro() -> None:
    with pytest.raises(FormatNotRecognizedError, match="vuoto"):
        detect_bytes(b"  \n")


def test_tipi_visualizzabili_e_messaggi(objects: dict[ContentKind, bytes]) -> None:
    assert is_viewable(detect_format(objects[ContentKind.CERTIFICATE]))
    assert is_viewable(detect_format(objects[ContentKind.PKCS12]))
    assert is_viewable(detect_format(objects[ContentKind.CSR]))
    assert is_viewable(detect_format(objects[ContentKind.CRL]))
    assert is_viewable(detect_format(objects[ContentKind.OCSP_RESPONSE]))
    assert is_viewable(detect_format(objects[ContentKind.TIMESTAMP]))
    signed = detect_format(objects[ContentKind.SIGNED_DATA])
    assert not is_viewable(signed)
    assert "firmato" in not_viewable_message(signed)
    key = detect_format(objects[ContentKind.PRIVATE_KEY])
    assert "Converti" in not_viewable_message(key)
    assert "DER" in detect_format(objects[ContentKind.CRL]).description
