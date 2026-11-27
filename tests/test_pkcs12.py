import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from certool.core.errors import (
    FormatNotRecognizedError,
    Pkcs12PasswordError,
    Pkcs12PasswordRequiredError,
)
from certool.core.pkcs12 import load_pkcs12, looks_like_pkcs12

PASSWORD = b"password-di-prova"


def _cert(cn: str, key: rsa.RSAPrivateKey, issuer_key: rsa.RSAPrivateKey, issuer_cn: str):  # type: ignore[no-untyped-def]
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(issuer_key, hashes.SHA256())
    )


@pytest.fixture(scope="module")
def pki():  # type: ignore[no-untyped-def]
    ca_key = rsa.generate_private_key(65537, 2048)
    leaf_key = rsa.generate_private_key(65537, 2048)
    return {
        "ca": _cert("CA Prova", ca_key, ca_key, "CA Prova"),
        "leaf": _cert("Foglia Prova", leaf_key, ca_key, "CA Prova"),
        "leaf_key": leaf_key,
    }


def _build(pki, encryption):  # type: ignore[no-untyped-def]
    return pkcs12.serialize_key_and_certificates(
        b"foglia", pki["leaf_key"], pki["leaf"], [pki["ca"]], encryption
    )


@pytest.fixture
def modern_p12(pki) -> bytes:  # type: ignore[no-untyped-def]
    return _build(pki, serialization.BestAvailableEncryption(PASSWORD))


@pytest.fixture
def legacy_3des_p12(pki) -> bytes:  # type: ignore[no-untyped-def]
    enc = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(2048)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(PASSWORD)
    )
    return _build(pki, enc)


def test_p12_moderno(modern_p12: bytes, pki) -> None:  # type: ignore[no-untyped-def]
    bundle = load_pkcs12(modern_p12, PASSWORD)
    assert bundle.certificate == pki["leaf"]
    assert bundle.chain == [pki["ca"]]
    assert bundle.friendly_name == "foglia"
    assert bundle.private_key is not None
    assert bundle.all_certificates() == [pki["leaf"], pki["ca"]]


def test_p12_vecchio_3des(legacy_3des_p12: bytes, pki) -> None:  # type: ignore[no-untyped-def]
    bundle = load_pkcs12(legacy_3des_p12, PASSWORD)
    assert bundle.certificate == pki["leaf"]
    assert bundle.private_key is not None


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl non disponibile")
def test_p12_vecchio_rc2(tmp_path: Path, pki) -> None:  # type: ignore[no-untyped-def]
    """P12 con RC2-40 e 3DES, come quelli prodotti da software datato.

    cryptography non sa scrivere RC2, quindi il file si genera con la CLI openssl
    (solo nel test, in una cartella temporanea). La CLI usa la password da variabile
    d'ambiente, non da argomento.
    """
    key_pem = tmp_path / "k.pem"
    cert_pem = tmp_path / "c.pem"
    out = tmp_path / "old.p12"
    key_pem.write_bytes(
        pki["leaf_key"].private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_pem.write_bytes(pki["leaf"].public_bytes(serialization.Encoding.PEM))
    env = {**os.environ, "P12PW": PASSWORD.decode()}
    cmd = ["openssl", "pkcs12", "-export", "-inkey", str(key_pem), "-in", str(cert_pem)]
    cmd += ["-out", str(out), "-passout", "env:P12PW", "-legacy"]
    cmd += ["-certpbe", "PBE-SHA1-RC2-40", "-keypbe", "PBE-SHA1-3DES"]
    result = subprocess.run(cmd, env=env, capture_output=True)
    if result.returncode != 0:
        pytest.skip("openssl senza supporto legacy")
    bundle = load_pkcs12(out.read_bytes(), PASSWORD)
    assert bundle.certificate == pki["leaf"]
    assert bundle.private_key is not None


def test_password_errata(modern_p12: bytes) -> None:
    with pytest.raises(Pkcs12PasswordError):
        load_pkcs12(modern_p12, b"sbagliata")


def test_password_mancante(modern_p12: bytes) -> None:
    with pytest.raises(Pkcs12PasswordRequiredError):
        load_pkcs12(modern_p12)


def test_p12_senza_password(pki) -> None:  # type: ignore[no-untyped-def]
    data = _build(pki, serialization.NoEncryption())
    assert load_pkcs12(data).certificate == pki["leaf"]


def test_p12_solo_certificati(pki) -> None:  # type: ignore[no-untyped-def]
    data = pkcs12.serialize_key_and_certificates(
        None, None, pki["ca"], None, serialization.NoEncryption()
    )
    bundle = load_pkcs12(data)
    assert bundle.private_key is None
    assert bundle.all_certificates() == [pki["ca"]]


def test_file_danneggiato(modern_p12: bytes) -> None:
    with pytest.raises(Pkcs12PasswordError):
        load_pkcs12(modern_p12[:-40] + b"\x00" * 40, PASSWORD)


@pytest.mark.parametrize("data", [b"", b"testo qualsiasi", b"\x30\x03\x01\x01\x00"])
def test_non_e_un_p12(data: bytes) -> None:
    assert not looks_like_pkcs12(data)
    with pytest.raises(FormatNotRecognizedError):
        load_pkcs12(data, PASSWORD)


def test_un_certificato_der_non_e_un_p12(pki) -> None:  # type: ignore[no-untyped-def]
    assert not looks_like_pkcs12(pki["leaf"].public_bytes(serialization.Encoding.DER))
