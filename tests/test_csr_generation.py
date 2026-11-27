from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from certool.core import csr_builder
from certool.core.csr import describe_csr
from certool.core.csr_builder import (
    CsrBuildError,
    CsrRequest,
    KeyAlgorithm,
    SignatureHash,
    SubjectEntry,
    build_csr,
    generate_key,
    parse_san_line,
)
from certool.core.errors import CerToolError
from certool.core.export import OutputFormat
from certool.core.keys import load_private_key
from certool.services.csr_generation import generate_key_and_csr

CN = NameOID.COMMON_NAME.dotted_string
C = NameOID.COUNTRY_NAME.dotted_string
O = NameOID.ORGANIZATION_NAME.dotted_string  # noqa: E741
SERIAL = NameOID.SERIAL_NUMBER.dotted_string
ORG_ID = "2.5.4.97"


@pytest.fixture(scope="module")
def key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _request(**kw: Any) -> CsrRequest:
    subject = kw.pop("subject", (SubjectEntry(CN, "Mario Rossi"),))
    return CsrRequest(subject=subject, **kw)


# --- chiavi ---


@pytest.mark.parametrize(
    ("algorithm", "curve"),
    [
        (KeyAlgorithm.EC_P256, "secp256r1"),
        (KeyAlgorithm.EC_P384, "secp384r1"),
        (KeyAlgorithm.EC_P521, "secp521r1"),
    ],
)
def test_chiavi_ec(algorithm: KeyAlgorithm, curve: str) -> None:
    generated = generate_key(algorithm)
    assert isinstance(generated, ec.EllipticCurvePrivateKey)
    assert generated.curve.name == curve


def test_chiave_rsa_2048() -> None:
    generated = generate_key(KeyAlgorithm.RSA_2048)
    assert isinstance(generated, rsa.RSAPrivateKey)
    assert generated.key_size == 2048


@pytest.mark.parametrize(
    ("algorithm", "size"), [(KeyAlgorithm.RSA_3072, 3072), (KeyAlgorithm.RSA_4096, 4096)]
)
def test_dimensioni_rsa_richieste(
    algorithm: KeyAlgorithm, size: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []

    def fake(public_exponent: int, key_size: int) -> str:
        calls.append(key_size)
        assert public_exponent == 65537
        return "chiave-finta"

    monkeypatch.setattr(csr_builder.rsa, "generate_private_key", fake)
    assert generate_key(algorithm) == "chiave-finta"  # type: ignore[comparison-overlap]
    assert calls == [size]


# --- costruzione della CSR ---


def test_soggetto_nell_ordine_dato(key: ec.EllipticCurvePrivateKey) -> None:
    request = _request(
        subject=(
            SubjectEntry(C, "it"),
            SubjectEntry(O, "Org Prova"),
            SubjectEntry(ORG_ID, "VATIT-01234567890"),
            SubjectEntry(SERIAL, "TINIT-RSSMRA80A01H501U"),
            SubjectEntry(CN, "Mario Rossi"),
            SubjectEntry("2.5.4.12", "   "),  # vuoto: ignorato
        )
    )
    info = describe_csr(build_csr(key, request))
    assert [(a.oid, a.value) for a in info.subject_attributes] == [
        (C, "IT"),
        (O, "Org Prova"),
        (ORG_ID, "VATIT-01234567890"),
        (SERIAL, "TINIT-RSSMRA80A01H501U"),
        (CN, "Mario Rossi"),
    ]
    assert info.signature_valid


def test_oid_personalizzato_nel_soggetto(key: ec.EllipticCurvePrivateKey) -> None:
    csr = build_csr(key, _request(subject=(SubjectEntry("1.2.3.4.5", "valore"),)))
    assert csr.subject.rfc4514_string() == "1.2.3.4.5=valore"


def test_san_key_usage_eku(key: ec.EllipticCurvePrivateKey) -> None:
    request = _request(
        san=("DNS:a.test", "Email: m@a.test", "URI:https://a.test/x", "IP:10.1.2.3", "  "),
        key_usages=frozenset({"digital_signature", "content_commitment"}),
        extended_key_usages=(
            ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string,
            "1.2.3.4",
            ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string,  # duplicato
        ),
    )
    info = describe_csr(build_csr(key, request))
    by_name = {e.name: e for e in info.extensions}
    assert by_name["subjectAltName"].values == (
        "DNS: a.test",
        "Email: m@a.test",
        "URI: https://a.test/x",
        "IP: 10.1.2.3",
    )
    assert by_name["keyUsage"].critical
    assert by_name["keyUsage"].values == (
        "Digital Signature",
        "Non Repudiation (Content Commitment)",
    )
    assert by_name["extendedKeyUsage"].values == ("clientAuth (1.3.6.1.5.5.7.3.2)", "1.2.3.4")


def test_key_usage_non_critico(key: ec.EllipticCurvePrivateKey) -> None:
    request = _request(key_usages=frozenset({"digital_signature"}), key_usage_critical=False)
    info = describe_csr(build_csr(key, request))
    assert not info.extensions[0].critical


def test_senza_estensioni(key: ec.EllipticCurvePrivateKey) -> None:
    assert describe_csr(build_csr(key, _request())).extensions == ()


@pytest.mark.parametrize(
    ("digest", "expected"),
    [
        (SignatureHash.SHA256, "ecdsa-with-SHA256"),
        (SignatureHash.SHA384, "ecdsa-with-SHA384"),
        (SignatureHash.SHA512, "ecdsa-with-SHA512"),
    ],
)
def test_hash_di_firma(
    key: ec.EllipticCurvePrivateKey, digest: SignatureHash, expected: str
) -> None:
    info = describe_csr(build_csr(key, _request(signature_hash=digest)))
    assert info.signature_algorithm == expected


def test_firma_rsa(rsa_key: rsa.RSAPrivateKey) -> None:
    info = describe_csr(build_csr(rsa_key, _request()))
    assert info.signature_algorithm == "sha256WithRSAEncryption"
    assert info.public_key.size_bits == 2048


# --- errori ---


@pytest.mark.parametrize(
    ("request_kwargs", "message"),
    [
        ({"subject": ()}, "almeno un campo"),
        ({"subject": (SubjectEntry(CN, "  "),)}, "almeno un campo"),
        ({"subject": (SubjectEntry(C, "ITA"),)}, "2 lettere"),
        ({"subject": (SubjectEntry(C, "1T"),)}, "2 lettere"),
        ({"subject": (SubjectEntry("non-un-oid", "x"),)}, "OID non valido"),
        ({"subject": (SubjectEntry(SERIAL, "con#cancelletto"),)}, "caratteri non ammessi"),
        ({"subject": (SubjectEntry(SERIAL, "perché"),)}, "caratteri non ammessi"),
        ({"subject": (SubjectEntry("1.2.840.113549.1.9.1", "è@a.it"),)}, "ASCII"),
        ({"san": ("IP:999.1.1.1",)}, "non valida"),
        ({"san": ("Email:senza-chiocciola",)}, "email non valido"),
        ({"san": ("DNS:",)}, "vuota"),
        ({"key_usages": frozenset({"inventato"})}, "sconosciuto"),
        ({"key_usages": frozenset({"encipher_only"})}, "Key Agreement"),
        ({"extended_key_usages": ("abc",)}, "OID non valido"),
    ],
)
def test_dati_non_validi(
    key: ec.EllipticCurvePrivateKey, request_kwargs: dict[str, Any], message: str
) -> None:
    with pytest.raises(CsrBuildError, match=message):
        build_csr(key, _request(**request_kwargs))


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("a.test", x509.DNSName("a.test")),
        ("DNS:a.test", x509.DNSName("a.test")),
        ("dns: a.test ", x509.DNSName("a.test")),
        ("m@a.test", x509.RFC822Name("m@a.test")),
        ("mail:m@a.test", x509.RFC822Name("m@a.test")),
        ("https://a.test/p", x509.UniformResourceIdentifier("https://a.test/p")),
        ("URI:https://a.test/p", x509.UniformResourceIdentifier("https://a.test/p")),
        ("192.168.0.1", x509.IPAddress(__import__("ipaddress").ip_address("192.168.0.1"))),
        ("IP:::1", x509.IPAddress(__import__("ipaddress").ip_address("::1"))),
    ],
)
def test_parse_san(line: str, expected: x509.GeneralName) -> None:
    assert parse_san_line(line) == expected


# --- servizio ---


def test_servizio_scrive_chiave_e_csr(tmp_path: Path) -> None:
    key_path, csr_path = tmp_path / "chiave.pem", tmp_path / "richiesta.csr"
    result = generate_key_and_csr(
        KeyAlgorithm.EC_P256,
        _request(san=("a.test",), key_usages=frozenset({"digital_signature"})),
        None,
        key_path,
        csr_path,
    )
    assert not result.key_encrypted
    assert result.csr_info.signature_valid
    key = load_private_key(key_path.read_bytes())
    csr = x509.load_pem_x509_csr(csr_path.read_bytes())
    assert csr.public_key().public_numbers() == key.public_key().public_numbers()  # type: ignore[union-attr]
    assert key_path.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")


def test_servizio_chiave_cifrata_e_csr_der(tmp_path: Path) -> None:
    key_path, csr_path = tmp_path / "k.pem", tmp_path / "r.der"
    result = generate_key_and_csr(
        KeyAlgorithm.EC_P384, _request(), "pw-chiave", key_path, csr_path, OutputFormat.DER
    )
    assert result.key_encrypted
    assert key_path.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert load_private_key(key_path.read_bytes(), b"pw-chiave")
    assert x509.load_der_x509_csr(csr_path.read_bytes()).is_signature_valid


def test_servizio_dati_non_validi_non_scrive_nulla(tmp_path: Path) -> None:
    key_path, csr_path = tmp_path / "k.pem", tmp_path / "r.csr"
    with pytest.raises(CsrBuildError):
        generate_key_and_csr(KeyAlgorithm.EC_P256, _request(subject=()), None, key_path, csr_path)
    assert list(tmp_path.iterdir()) == []


def test_servizio_stesso_file_per_chiave_e_csr(tmp_path: Path) -> None:
    path = tmp_path / "x.pem"
    with pytest.raises(CerToolError, match="file diversi"):
        generate_key_and_csr(KeyAlgorithm.EC_P256, _request(), None, path, path)


def test_servizio_se_la_csr_non_si_scrive_la_chiave_viene_rimossa(tmp_path: Path) -> None:
    key_path = tmp_path / "k.pem"
    with pytest.raises(CerToolError):
        generate_key_and_csr(
            KeyAlgorithm.EC_P256, _request(), None, key_path, tmp_path / "manca" / "r.csr"
        )
    assert not key_path.exists()


def test_servizio_non_cancella_una_chiave_preesistente(tmp_path: Path) -> None:
    key_path = tmp_path / "k.pem"
    key_path.write_bytes(b"gia' qui")
    with pytest.raises(CerToolError):
        generate_key_and_csr(
            KeyAlgorithm.EC_P256, _request(), None, key_path, tmp_path / "manca" / "r.csr"
        )
    assert key_path.exists()


def test_la_csr_generata_si_apre_con_il_lettore(tmp_path: Path, rsa_key: rsa.RSAPrivateKey) -> None:
    from certool.services.csr import inspect_csr_file

    csr_path = tmp_path / "r.csr"
    generate_key_and_csr(KeyAlgorithm.EC_P256, _request(), None, tmp_path / "k.pem", csr_path)
    inspection = inspect_csr_file(csr_path)
    assert inspection.source_format == "PEM"
    assert inspection.info.subject == "CN=Mario Rossi"
