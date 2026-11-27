from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from certool.core import der
from certool.core.csr import describe_csr
from certool.core.csr_builder import (
    CsrBuildError,
    CsrRequest,
    CustomAttribute,
    CustomExtension,
    SubjectEntry,
    ValueEncoding,
    build_csr,
    encode_extension_value,
)

CN = "2.5.4.3"
CUSTOM_OID = "1.3.6.1.4.1.99999.1"


def _hex(data: bytes) -> str:
    return ":".join(f"{b:02X}" for b in data)


@pytest.fixture(scope="module")
def key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _request(**kw: Any) -> CsrRequest:
    return CsrRequest(subject=(SubjectEntry(CN, "Prova"),), **kw)


# --- codifica dei valori ---


@pytest.mark.parametrize(
    ("encoding", "text", "expected"),
    [
        (ValueEncoding.UTF8_STRING, "abc", bytes.fromhex("0c03616263")),
        (ValueEncoding.IA5_STRING, "abc", bytes.fromhex("1603616263")),
        (ValueEncoding.PRINTABLE_STRING, "abc", bytes.fromhex("1303616263")),
        (ValueEncoding.UTF8_STRING, "è", bytes.fromhex("0c02c3a8")),
        (ValueEncoding.HEX_DER, "0C03616263", bytes.fromhex("0c03616263")),
        (ValueEncoding.HEX_DER, "0c:03:61:62:63", bytes.fromhex("0c03616263")),
        (ValueEncoding.HEX_DER, "0x0C 03 61 62 63", bytes.fromhex("0c03616263")),
        (ValueEncoding.HEX_DER, "0500", bytes.fromhex("0500")),
    ],
)
def test_codifica_valori(encoding: ValueEncoding, text: str, expected: bytes) -> None:
    assert encode_extension_value(encoding, text) == expected


def test_stringa_lunga_usa_la_lunghezza_estesa() -> None:
    value = encode_extension_value(ValueEncoding.UTF8_STRING, "a" * 300)
    assert value[:4] == bytes([0x0C, 0x82, 0x01, 0x2C])
    root = der.parse_single(value)
    assert root is not None
    assert len(root.value) == 300


@pytest.mark.parametrize(
    ("encoding", "text", "message"),
    [
        (ValueEncoding.HEX_DER, "zz", "caratteri non validi"),
        (ValueEncoding.HEX_DER, "0C0", "caratteri non validi"),  # numero dispari di cifre
        (ValueEncoding.HEX_DER, "", "DER valido"),
        (ValueEncoding.HEX_DER, "0C0361", "DER valido"),  # lunghezza dichiarata maggiore
        (ValueEncoding.HEX_DER, "0C0161620000", "DER valido"),  # byte in più
        (ValueEncoding.IA5_STRING, "è", "ASCII"),
        (ValueEncoding.PRINTABLE_STRING, "a@b", "PrintableString"),
    ],
)
def test_valori_non_validi(encoding: ValueEncoding, text: str, message: str) -> None:
    with pytest.raises(CsrBuildError, match=message):
        encode_extension_value(encoding, text)


# --- estensioni personalizzate nella CSR ---


def test_estensione_personalizzata_nella_csr(key: ec.EllipticCurvePrivateKey) -> None:
    value = encode_extension_value(ValueEncoding.UTF8_STRING, "profilo-x")
    csr = build_csr(
        key,
        _request(custom_extensions=(CustomExtension(CUSTOM_OID, value, critical=True),)),
    )
    ext = csr.extensions.get_extension_for_oid(x509.ObjectIdentifier(CUSTOM_OID))
    assert ext.critical
    assert isinstance(ext.value, x509.UnrecognizedExtension)
    assert ext.value.value == value
    info = describe_csr(csr)
    assert info.extensions[0].oid == CUSTOM_OID
    assert not info.extensions[0].decoded  # estensione non decodificata: dato grezzo
    assert info.extensions[0].values == (
        "UTF8String: 'profilo-x'",
        f"DER (esadecimale): {_hex(value)}",
    )
    assert info.signature_valid


def test_estensioni_multiple_con_quelle_standard(key: ec.EllipticCurvePrivateKey) -> None:
    csr = build_csr(
        key,
        _request(
            san=("a.test",),
            custom_extensions=(
                CustomExtension(CUSTOM_OID, bytes.fromhex("0500")),
                CustomExtension("1.3.6.1.4.1.99999.2", bytes.fromhex("0c0161"), critical=False),
            ),
        ),
    )
    names = [e.name for e in describe_csr(csr).extensions]
    assert names == ["subjectAltName", CUSTOM_OID, "1.3.6.1.4.1.99999.2"]


def test_estensione_duplicata(key: ec.EllipticCurvePrivateKey) -> None:
    ext = CustomExtension(CUSTOM_OID, bytes.fromhex("0500"))
    with pytest.raises(CsrBuildError, match="Impossibile costruire"):
        build_csr(key, _request(custom_extensions=(ext, ext)))


def test_estensione_che_ripete_una_standard(key: ec.EllipticCurvePrivateKey) -> None:
    clash = CustomExtension("2.5.29.17", bytes.fromhex("3000"))  # subjectAltName
    with pytest.raises(CsrBuildError):
        build_csr(key, _request(san=("a.test",), custom_extensions=(clash,)))


def test_oid_non_valido_nell_estensione(key: ec.EllipticCurvePrivateKey) -> None:
    with pytest.raises(CsrBuildError, match="Estensioni personalizzate"):
        build_csr(key, _request(custom_extensions=(CustomExtension("abc", b"\x05\x00"),)))


# --- certificate policies ---


def test_certificate_policies(key: ec.EllipticCurvePrivateKey) -> None:
    csr = build_csr(key, _request(certificate_policies=("0.4.0.194112.1.2", " ", "1.2.3.4")))
    policies = csr.extensions.get_extension_for_class(x509.CertificatePolicies).value
    assert [p.policy_identifier.dotted_string for p in policies] == ["0.4.0.194112.1.2", "1.2.3.4"]


def test_policy_con_oid_non_valido(key: ec.EllipticCurvePrivateKey) -> None:
    with pytest.raises(CsrBuildError, match="Certificate policies"):
        build_csr(key, _request(certificate_policies=("non-oid",)))


# --- attributi della CSR ---


def test_attributi_della_csr(key: ec.EllipticCurvePrivateKey) -> None:
    csr = build_csr(
        key,
        _request(
            attributes=(
                CustomAttribute("1.2.840.113549.1.9.7", "segreto"),  # challengePassword
                CustomAttribute("1.3.6.1.4.1.99999.9", "valore"),
            ),
            san=("a.test",),
        ),
    )
    info = describe_csr(csr)
    assert dict(info.other_attributes) == {
        "challengePassword": "presente (valore non mostrato)",
        "1.3.6.1.4.1.99999.9": _hex(b"valore"),
    }
    assert [e.name for e in info.extensions] == ["subjectAltName"]  # le estensioni restano a parte
    assert info.signature_valid


def test_attributo_extension_request_riservato(key: ec.EllipticCurvePrivateKey) -> None:
    with pytest.raises(CsrBuildError, match="extensionRequest"):
        build_csr(key, _request(attributes=(CustomAttribute("1.2.840.113549.1.9.14", "x"),)))


def test_attributo_con_oid_non_valido(key: ec.EllipticCurvePrivateKey) -> None:
    with pytest.raises(CsrBuildError, match="Attributi della CSR"):
        build_csr(key, _request(attributes=(CustomAttribute("x.y", "v"),)))
