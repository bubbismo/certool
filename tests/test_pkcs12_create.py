import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from certool.core.errors import (
    FormatNotRecognizedError,
    Pkcs12PasswordError,
    PrivateKeyPasswordError,
    PrivateKeyPasswordRequiredError,
)
from certool.core.keys import load_private_key
from certool.core.pkcs12 import Pkcs12Profile, load_pkcs12
from certool.core.verification import order_chain
from certool.services.pkcs12_create import KeyCertificateMismatchError, create_pkcs12

PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER
PKCS8 = serialization.PrivateFormat.PKCS8
NOENC = serialization.NoEncryption()
NEW_PW = "password-nuova"


def _issue(cn: str, key: Any, issuer_cn: str, issuer_key: Any) -> x509.Certificate:
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=100))
        .sign(issuer_key, hashes.SHA256())
    )


@pytest.fixture(scope="module")
def pki() -> dict[str, Any]:
    root_key, inter_key = (
        rsa.generate_private_key(65537, 2048),
        rsa.generate_private_key(65537, 2048),
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    return {
        "key": leaf_key,
        "root": _issue("Root", root_key, "Root", root_key),
        "inter": _issue("Intermedia", inter_key, "Root", root_key),
        "leaf": _issue("Mario Rossi", leaf_key, "Intermedia", inter_key),
    }


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _key_pem(key: Any, password: bytes | None = None) -> bytes:
    enc = serialization.BestAvailableEncryption(password) if password else NOENC
    return key.private_bytes(PEM, PKCS8, enc)


def _create(tmp_path: Path, key_path: Path, cert_path: Path, chain: list[Path], **kw: Any) -> Path:
    dest = tmp_path / "out.p12"
    create_pkcs12(
        key_path,
        kw.pop("key_password", None),
        cert_path,
        chain,
        NEW_PW,
        kw.pop("profile", Pkcs12Profile.MODERN),
        dest,
        **kw,
    )
    return dest


# --- creazione ---


def test_creazione_completa(pki: dict[str, Any], tmp_path: Path) -> None:
    key = _write(tmp_path, "k.pem", _key_pem(pki["key"]))
    cert = _write(tmp_path, "c.pem", pki["leaf"].public_bytes(PEM))
    chain = _write(
        tmp_path, "ca.pem", pki["inter"].public_bytes(PEM) + pki["root"].public_bytes(PEM)
    )
    dest = tmp_path / "out.p12"
    result = create_pkcs12(key, None, cert, [chain], NEW_PW, Pkcs12Profile.MODERN, dest)
    bundle = load_pkcs12(dest.read_bytes(), NEW_PW.encode())
    assert bundle.certificate == pki["leaf"]
    assert bundle.chain == [pki["inter"], pki["root"]]
    assert bundle.friendly_name == "Mario Rossi"
    assert bundle.private_key is not None
    assert result.chain_length == 2
    assert result.chain_complete
    assert result.protection is not None
    assert not result.protection.legacy


def test_catena_in_file_separati_e_in_disordine(pki: dict[str, Any], tmp_path: Path) -> None:
    key = _write(tmp_path, "k.pem", _key_pem(pki["key"]))
    cert = _write(tmp_path, "c.pem", pki["leaf"].public_bytes(PEM))
    root = _write(tmp_path, "root.pem", pki["root"].public_bytes(PEM))
    inter = _write(tmp_path, "inter.pem", pki["inter"].public_bytes(PEM))
    dest = _create(tmp_path, key, cert, [root, inter, root])  # radice per prima e duplicata
    bundle = load_pkcs12(dest.read_bytes(), NEW_PW.encode())
    assert bundle.chain == [pki["inter"], pki["root"]]


def test_senza_catena(pki: dict[str, Any], tmp_path: Path) -> None:
    key = _write(tmp_path, "k.pem", _key_pem(pki["key"]))
    cert = _write(tmp_path, "c.pem", pki["leaf"].public_bytes(PEM))
    dest = tmp_path / "out.p12"
    result = create_pkcs12(key, None, cert, [], NEW_PW, Pkcs12Profile.COMPATIBLE, dest)
    assert load_pkcs12(dest.read_bytes(), NEW_PW.encode()).chain == []
    assert result.chain_length == 0
    assert not result.chain_complete
    assert result.protection is not None
    assert result.protection.legacy


def test_catena_incompleta_viene_segnalata(pki: dict[str, Any], tmp_path: Path) -> None:
    key = _write(tmp_path, "k.pem", _key_pem(pki["key"]))
    cert = _write(tmp_path, "c.pem", pki["leaf"].public_bytes(PEM))
    inter = _write(tmp_path, "i.pem", pki["inter"].public_bytes(PEM))
    result = create_pkcs12(
        key, None, cert, [inter], NEW_PW, Pkcs12Profile.MODERN, tmp_path / "o.p12"
    )
    assert result.chain_length == 1
    assert not result.chain_complete


def test_tutto_in_un_unico_pem(pki: dict[str, Any], tmp_path: Path) -> None:
    combined = _write(
        tmp_path,
        "tutto.pem",
        _key_pem(pki["key"])
        + pki["inter"].public_bytes(PEM)
        + pki["leaf"].public_bytes(PEM)
        + pki["root"].public_bytes(PEM),
    )
    bundle = load_pkcs12(_create(tmp_path, combined, combined, []).read_bytes(), NEW_PW.encode())
    assert bundle.certificate == pki["leaf"]  # sceglie quello che corrisponde alla chiave
    assert bundle.chain == [pki["inter"], pki["root"]]


def test_formati_der_e_base64(pki: dict[str, Any], tmp_path: Path) -> None:
    key = _write(tmp_path, "k.der", pki["key"].private_bytes(DER, PKCS8, NOENC))
    cert = _write(tmp_path, "c.b64", base64.b64encode(pki["leaf"].public_bytes(DER)))
    chain = _write(tmp_path, "i.cer", pki["inter"].public_bytes(DER))
    bundle = load_pkcs12(_create(tmp_path, key, cert, [chain]).read_bytes(), NEW_PW.encode())
    assert bundle.certificate == pki["leaf"]
    assert bundle.chain == [pki["inter"]]


def test_nome_personalizzato(pki: dict[str, Any], tmp_path: Path) -> None:
    key = _write(tmp_path, "k.pem", _key_pem(pki["key"]))
    cert = _write(tmp_path, "c.pem", pki["leaf"].public_bytes(PEM))
    dest = _create(tmp_path, key, cert, [], friendly_name="  Firma 2026 ")
    assert load_pkcs12(dest.read_bytes(), NEW_PW.encode()).friendly_name == "Firma 2026"


# --- errori ---


def test_chiave_non_corrispondente(pki: dict[str, Any], tmp_path: Path) -> None:
    other = rsa.generate_private_key(65537, 2048)
    key = _write(tmp_path, "k.pem", _key_pem(other))
    cert = _write(tmp_path, "c.pem", pki["leaf"].public_bytes(PEM))
    dest = tmp_path / "out.p12"
    with pytest.raises(KeyCertificateMismatchError, match="non corrisponde"):
        create_pkcs12(key, None, cert, [], NEW_PW, Pkcs12Profile.MODERN, dest)
    assert not dest.exists()


def test_password_chiave_richiesta_ed_errata(pki: dict[str, Any], tmp_path: Path) -> None:
    key = _write(tmp_path, "k.pem", _key_pem(pki["key"], b"segreta"))
    cert = _write(tmp_path, "c.pem", pki["leaf"].public_bytes(PEM))
    with pytest.raises(PrivateKeyPasswordRequiredError):
        _create(tmp_path, key, cert, [])
    with pytest.raises(PrivateKeyPasswordError):
        _create(tmp_path, key, cert, [], key_password="sbagliata")
    dest = _create(tmp_path, key, cert, [], key_password="segreta")
    assert load_pkcs12(dest.read_bytes(), NEW_PW.encode()).private_key is not None


def test_nuova_password_vuota(pki: dict[str, Any], tmp_path: Path) -> None:
    key = _write(tmp_path, "k.pem", _key_pem(pki["key"]))
    cert = _write(tmp_path, "c.pem", pki["leaf"].public_bytes(PEM))
    dest = tmp_path / "out.p12"
    with pytest.raises(Pkcs12PasswordError, match="vuota"):
        create_pkcs12(key, None, cert, [], "", Pkcs12Profile.MODERN, dest)
    assert not dest.exists()


def test_file_che_non_e_una_chiave(pki: dict[str, Any], tmp_path: Path) -> None:
    cert = _write(tmp_path, "c.pem", pki["leaf"].public_bytes(PEM))
    with pytest.raises(FormatNotRecognizedError):
        _create(tmp_path, cert, cert, [])


def test_file_che_non_e_un_certificato(pki: dict[str, Any], tmp_path: Path) -> None:
    key = _write(tmp_path, "k.pem", _key_pem(pki["key"]))
    with pytest.raises(FormatNotRecognizedError):
        _create(tmp_path, key, key, [])


def test_file_inesistente(pki: dict[str, Any], tmp_path: Path) -> None:
    from certool.infrastructure.files import FileAccessError

    cert = _write(tmp_path, "c.pem", pki["leaf"].public_bytes(PEM))
    with pytest.raises(FileAccessError):
        _create(tmp_path, tmp_path / "manca.pem", cert, [])


# --- lettura chiavi ---


@pytest.mark.parametrize(
    "fmt", [serialization.PrivateFormat.TraditionalOpenSSL, serialization.PrivateFormat.PKCS8]
)
def test_load_private_key_vecchio_e_nuovo_formato_cifrati(fmt: Any) -> None:
    key = rsa.generate_private_key(65537, 2048)
    pem = key.private_bytes(PEM, fmt, serialization.BestAvailableEncryption(b"pw"))
    with pytest.raises(PrivateKeyPasswordRequiredError):
        load_private_key(pem)
    with pytest.raises(PrivateKeyPasswordError):
        load_private_key(pem, b"no")
    loaded = load_private_key(pem, b"pw")
    assert isinstance(loaded, rsa.RSAPrivateKey)
    assert loaded.private_numbers() == key.private_numbers()


def test_load_private_key_ignora_password_su_chiave_in_chiaro() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    assert load_private_key(_key_pem(key), b"inutile")


def test_load_private_key_der_cifrata() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    der = key.private_bytes(DER, PKCS8, serialization.BestAvailableEncryption(b"pw"))
    with pytest.raises(PrivateKeyPasswordRequiredError):
        load_private_key(der)
    assert load_private_key(der, b"pw")


def test_load_private_key_dati_non_validi() -> None:
    for data in (b"", b"ciao", b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"):
        with pytest.raises(FormatNotRecognizedError):
            load_private_key(data)


# --- ordine della catena ---


def test_order_chain_toglie_duplicati_e_il_principale(pki: dict[str, Any]) -> None:
    ordered = order_chain(
        pki["leaf"], [pki["root"], pki["leaf"], pki["inter"], pki["root"], pki["inter"]]
    )
    assert ordered == [pki["inter"], pki["root"]]


def test_order_chain_mette_in_coda_i_non_collegati(pki: dict[str, Any]) -> None:
    stranger_key = rsa.generate_private_key(65537, 2048)
    stranger = _issue("Estraneo", stranger_key, "Estraneo", stranger_key)
    assert order_chain(pki["leaf"], [stranger, pki["inter"]]) == [pki["inter"], stranger]


def test_password_errata_su_pem_vecchio_stile_e_sempre_un_errore_di_password() -> None:
    """Nel vecchio PEM cifrato 1 volta su ~256 una password sbagliata dà un riempimento
    valido: l'errore non deve diventare «file non valido». Si ripete per renderlo certo."""
    key = rsa.generate_private_key(65537, 2048)
    fmt = serialization.PrivateFormat.TraditionalOpenSSL
    for attempt in range(600):
        pem = key.private_bytes(PEM, fmt, serialization.BestAvailableEncryption(b"giusta"))
        with pytest.raises(PrivateKeyPasswordError):
            load_private_key(pem, f"sbagliata-{attempt}".encode())
