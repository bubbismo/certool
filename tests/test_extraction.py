from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from certool.core.errors import Pkcs12PasswordError
from certool.core.export import (
    OutputFormat,
    UnsupportedFormatError,
    serialize_chain,
    serialize_private_key,
)
from certool.infrastructure.files import FileAccessError, write_file
from certool.services.extraction import (
    ExtractItem,
    ExtractRequest,
    NothingToExtractError,
    allowed_formats,
    available_items,
    extract_to_file,
    suggested_name,
)
from certool.services.inspection import inspect_file

PW = "password-p12"


def _cert(cn: str, key: Any, issuer_cn: str, issuer_key: Any) -> x509.Certificate:
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=100))
        .sign(issuer_key, hashes.SHA256())
    )


@pytest.fixture(scope="module")
def material() -> dict[str, Any]:
    ca_key = rsa.generate_private_key(65537, 2048)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    return {
        "key": leaf_key,
        "ca": _cert("CA", ca_key, "CA", ca_key),
        "leaf": _cert("Foglia", leaf_key, "CA", ca_key),
    }


@pytest.fixture
def p12_path(material: dict[str, Any], tmp_path: Path) -> Path:
    path = tmp_path / "prova.p12"
    path.write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"x",
            material["key"],
            material["leaf"],
            [material["ca"]],
            serialization.BestAvailableEncryption(PW.encode()),
        )
    )
    return path


def _extract(path: Path, password: str | None, request: ExtractRequest, tmp_path: Path) -> bytes:
    out = tmp_path / "out.bin"
    extract_to_file(path, password, request, out)
    return out.read_bytes()


def _req(item: ExtractItem, fmt: OutputFormat = OutputFormat.PEM, **kw: Any) -> ExtractRequest:
    return ExtractRequest(item, fmt, **kw)


def test_certificato_pem_e_der(p12_path: Path, material: dict[str, Any], tmp_path: Path) -> None:
    pem = _extract(p12_path, PW, _req(ExtractItem.CERTIFICATE), tmp_path)
    der = _extract(p12_path, PW, _req(ExtractItem.CERTIFICATE, OutputFormat.DER), tmp_path)
    assert x509.load_pem_x509_certificate(pem) == material["leaf"]
    assert x509.load_der_x509_certificate(der) == material["leaf"]


def test_certificato_scelto_per_indice(
    p12_path: Path, material: dict[str, Any], tmp_path: Path
) -> None:
    data = _extract(p12_path, PW, _req(ExtractItem.CERTIFICATE, cert_index=1), tmp_path)
    assert x509.load_pem_x509_certificate(data) == material["ca"]


def test_chiave_pubblica(p12_path: Path, material: dict[str, Any], tmp_path: Path) -> None:
    data = _extract(p12_path, PW, _req(ExtractItem.PUBLIC_KEY), tmp_path)
    assert data.startswith(b"-----BEGIN PUBLIC KEY-----")
    loaded = serialization.load_pem_public_key(data)
    assert loaded.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) == material["key"].public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def test_chiave_privata_in_chiaro(p12_path: Path, material: dict[str, Any], tmp_path: Path) -> None:
    data = _extract(p12_path, PW, _req(ExtractItem.PRIVATE_KEY), tmp_path)
    assert data.startswith(b"-----BEGIN PRIVATE KEY-----")
    key = serialization.load_pem_private_key(data, None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    assert key.private_numbers() == material["key"].private_numbers()


def test_chiave_privata_cifrata(p12_path: Path, tmp_path: Path) -> None:
    request = _req(ExtractItem.PRIVATE_KEY, key_password="nuova")
    data = _extract(p12_path, PW, request, tmp_path)
    assert data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    with pytest.raises(TypeError):
        serialization.load_pem_private_key(data, None)
    assert serialization.load_pem_private_key(data, b"nuova")


def test_chiave_privata_der(p12_path: Path, tmp_path: Path) -> None:
    data = _extract(p12_path, PW, _req(ExtractItem.PRIVATE_KEY, OutputFormat.DER), tmp_path)
    assert serialization.load_der_private_key(data, None)


def test_catena(p12_path: Path, material: dict[str, Any], tmp_path: Path) -> None:
    data = _extract(p12_path, PW, _req(ExtractItem.CHAIN), tmp_path)
    assert x509.load_pem_x509_certificates(data) == [material["ca"]]


def test_catena_in_der_non_supportata(material: dict[str, Any]) -> None:
    with pytest.raises(UnsupportedFormatError):
        serialize_chain([material["ca"]], OutputFormat.DER)
    assert allowed_formats(ExtractItem.CHAIN) == (OutputFormat.PEM,)


def test_password_p12_sbagliata_non_scrive_nulla(p12_path: Path, tmp_path: Path) -> None:
    out = tmp_path / "out.pem"
    with pytest.raises(Pkcs12PasswordError):
        extract_to_file(p12_path, "no", _req(ExtractItem.PRIVATE_KEY), out)
    assert not out.exists()


def test_pem_senza_chiave_privata(material: dict[str, Any], tmp_path: Path) -> None:
    src = tmp_path / "a.pem"
    src.write_bytes(material["leaf"].public_bytes(serialization.Encoding.PEM))
    with pytest.raises(NothingToExtractError, match="chiave privata"):
        _extract(src, None, _req(ExtractItem.PRIVATE_KEY), tmp_path)
    with pytest.raises(NothingToExtractError, match="CA"):
        _extract(src, None, _req(ExtractItem.CHAIN), tmp_path)


def test_pem_con_piu_certificati_catena_dal_secondo(
    material: dict[str, Any], tmp_path: Path
) -> None:
    src = tmp_path / "a.pem"
    src.write_bytes(
        material["leaf"].public_bytes(serialization.Encoding.PEM)
        + material["ca"].public_bytes(serialization.Encoding.PEM)
    )
    data = _extract(src, None, _req(ExtractItem.CHAIN), tmp_path)
    assert x509.load_pem_x509_certificates(data) == [material["ca"]]


def test_indice_fuori_intervallo(p12_path: Path, tmp_path: Path) -> None:
    with pytest.raises(NothingToExtractError):
        _extract(p12_path, PW, _req(ExtractItem.CERTIFICATE, cert_index=9), tmp_path)


def test_elementi_disponibili(p12_path: Path, material: dict[str, Any], tmp_path: Path) -> None:
    assert available_items(inspect_file(p12_path, PW)) == set(ExtractItem)
    src = tmp_path / "a.pem"
    src.write_bytes(material["leaf"].public_bytes(serialization.Encoding.PEM))
    assert available_items(inspect_file(src)) == {ExtractItem.CERTIFICATE, ExtractItem.PUBLIC_KEY}


def test_nome_suggerito(p12_path: Path) -> None:
    result = inspect_file(p12_path, PW)
    assert suggested_name(result, _req(ExtractItem.PRIVATE_KEY)) == "prova-key.pem"


def test_scrittura_sostituisce_e_non_lascia_temporanei(tmp_path: Path) -> None:
    target = tmp_path / "x.pem"
    target.write_bytes(b"vecchio")
    write_file(target, b"nuovo")
    assert target.read_bytes() == b"nuovo"
    assert [p.name for p in tmp_path.iterdir()] == ["x.pem"]


def test_scrittura_in_cartella_inesistente(tmp_path: Path) -> None:
    with pytest.raises(FileAccessError):
        write_file(tmp_path / "manca" / "x.pem", b"dati")


def test_password_vuota_significa_chiave_in_chiaro(material: dict[str, Any]) -> None:
    assert b"ENCRYPTED" not in serialize_private_key(material["key"], OutputFormat.PEM, b"")
