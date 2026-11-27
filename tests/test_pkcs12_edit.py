import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from certool.core.errors import (
    FormatNotRecognizedError,
    Pkcs12PasswordError,
    Pkcs12PasswordRequiredError,
)
from certool.core.pkcs12 import (
    Pkcs12Bundle,
    Pkcs12Profile,
    load_pkcs12,
    serialize_pkcs12,
)
from certool.core.pkcs12_info import analyze_protection
from certool.services import pkcs12_edit
from certool.services.inspection import inspect_bytes
from certool.services.pkcs12_edit import Pkcs12VerificationError, rewrite_pkcs12

OLD_PW = "vecchia"
NEW_PW = "nuova-password"


def _cert(cn: str, key: Any, issuer_cn: str, issuer_key: Any) -> x509.Certificate:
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
def material() -> dict[str, Any]:
    ca_key = rsa.generate_private_key(65537, 2048)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    return {
        "key": leaf_key,
        "ca": _cert("CA", ca_key, "CA", ca_key),
        "leaf": _cert("Foglia", leaf_key, "CA", ca_key),
    }


def _legacy_p12(material: dict[str, Any], password: str = OLD_PW) -> bytes:
    enc = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(2048)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(password.encode())
    )
    ca = pkcs12.PKCS12Certificate(material["ca"], b"nome-ca")
    return pkcs12.serialize_key_and_certificates(
        b"mio-nome", material["key"], material["leaf"], [ca], enc
    )


@pytest.fixture
def legacy_path(material: dict[str, Any], tmp_path: Path) -> Path:
    path = tmp_path / "vecchio.p12"
    path.write_bytes(_legacy_p12(material))
    return path


# --- analisi della protezione ---


def test_analisi_p12_3des(material: dict[str, Any]) -> None:
    info = analyze_protection(_legacy_p12(material))
    assert info is not None
    assert info.legacy
    assert info.key_encryption == "3DES-168 (PBE-SHA1)"
    assert info.cert_encryption == "3DES-168 (PBE-SHA1)"
    assert info.mac == "HMAC-SHA-1, 2048 iterazioni"


def test_analisi_p12_moderno(material: dict[str, Any]) -> None:
    data = serialize_pkcs12(
        Pkcs12Bundle(material["key"], material["leaf"], [material["ca"]]),
        b"pw",
        Pkcs12Profile.MODERN,
    )
    info = analyze_protection(data)
    assert info is not None
    assert not info.legacy
    assert info.key_encryption is not None
    assert info.key_encryption.startswith("AES-256-CBC, PBKDF2-HMAC-SHA-256")
    assert info.mac is not None
    assert info.mac.startswith("HMAC-SHA-256")


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl non disponibile")
def test_analisi_p12_rc2(material: dict[str, Any], tmp_path: Path) -> None:
    key_pem = tmp_path / "k.pem"
    cert_pem = tmp_path / "c.pem"
    out = tmp_path / "rc2.p12"
    key_pem.write_bytes(
        material["key"].private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_pem.write_bytes(material["leaf"].public_bytes(serialization.Encoding.PEM))
    env = {**os.environ, "P12PW": OLD_PW}
    cmd = ["openssl", "pkcs12", "-export", "-inkey", str(key_pem), "-in", str(cert_pem)]
    cmd += ["-out", str(out), "-passout", "env:P12PW", "-legacy"]
    cmd += ["-certpbe", "PBE-SHA1-RC2-40", "-keypbe", "PBE-SHA1-3DES"]
    if subprocess.run(cmd, env=env, capture_output=True).returncode != 0:
        pytest.skip("openssl senza supporto legacy")
    info = analyze_protection(out.read_bytes())
    assert info is not None
    assert info.legacy
    assert info.cert_encryption == "RC2-40 (PBE-SHA1)"
    assert info.key_encryption == "3DES-168 (PBE-SHA1)"


@pytest.mark.parametrize("data", [b"", b"\x30\x00", b"\x30\x05\x02\x01\x03\x30\x00", b"abc"])
def test_analisi_di_dati_illeggibili_non_solleva(data: bytes) -> None:
    assert analyze_protection(data) is None


def test_inspection_riporta_la_protezione(material: dict[str, Any]) -> None:
    result = inspect_bytes(_legacy_p12(material), "a.p12", OLD_PW)
    assert result.protection is not None
    assert result.protection.legacy


# --- scrittura ---


@pytest.mark.parametrize("profile", list(Pkcs12Profile))
def test_roundtrip_conserva_tutto(material: dict[str, Any], profile: Pkcs12Profile) -> None:
    original = load_pkcs12(_legacy_p12(material), OLD_PW.encode())
    data = serialize_pkcs12(original, NEW_PW.encode(), profile)
    again = load_pkcs12(data, NEW_PW.encode())
    assert again.certificate == material["leaf"]
    assert again.chain == [material["ca"]]
    assert again.friendly_name == "mio-nome"
    assert again.chain_names == ["nome-ca"]
    assert again.private_key is not None
    with pytest.raises(Pkcs12PasswordError):
        load_pkcs12(data, OLD_PW.encode())


def test_profili_producono_algoritmi_diversi(material: dict[str, Any]) -> None:
    bundle = Pkcs12Bundle(material["key"], material["leaf"], [material["ca"]])
    modern = analyze_protection(serialize_pkcs12(bundle, b"pw", Pkcs12Profile.MODERN))
    compat = analyze_protection(serialize_pkcs12(bundle, b"pw", Pkcs12Profile.COMPATIBLE))
    assert modern is not None
    assert compat is not None
    assert not modern.legacy
    assert compat.legacy


def test_password_vuota_rifiutata(material: dict[str, Any]) -> None:
    bundle = Pkcs12Bundle(material["key"], material["leaf"])
    with pytest.raises(Pkcs12PasswordError, match="vuota"):
        serialize_pkcs12(bundle, b"", Pkcs12Profile.MODERN)


def test_p12_con_soli_certificati(material: dict[str, Any]) -> None:
    bundle = Pkcs12Bundle(None, material["leaf"], [material["ca"]])
    again = load_pkcs12(serialize_pkcs12(bundle, b"pw", Pkcs12Profile.MODERN), b"pw")
    assert again.private_key is None
    assert again.all_certificates() == [material["leaf"], material["ca"]]


# --- servizio ---


def test_servizio_ricifra_da_vecchio_a_moderno(legacy_path: Path, tmp_path: Path) -> None:
    dest = tmp_path / "nuovo.p12"
    protection = rewrite_pkcs12(legacy_path, OLD_PW, NEW_PW, Pkcs12Profile.MODERN, dest)
    assert protection is not None
    assert not protection.legacy
    assert inspect_bytes(dest.read_bytes(), "nuovo.p12", NEW_PW).has_private_key
    with pytest.raises(Pkcs12PasswordError):
        inspect_bytes(dest.read_bytes(), "nuovo.p12", OLD_PW)
    assert inspect_bytes(legacy_path.read_bytes(), "v.p12", OLD_PW).protection is not None


def test_servizio_puo_sovrascrivere_l_originale(legacy_path: Path) -> None:
    rewrite_pkcs12(legacy_path, OLD_PW, NEW_PW, Pkcs12Profile.MODERN, legacy_path)
    result = inspect_bytes(legacy_path.read_bytes(), "v.p12", NEW_PW)
    assert result.protection is not None
    assert not result.protection.legacy
    assert result.friendly_name == "mio-nome"


def test_servizio_password_sorgente_sbagliata_non_scrive(legacy_path: Path, tmp_path: Path) -> None:
    dest = tmp_path / "nuovo.p12"
    with pytest.raises(Pkcs12PasswordError):
        rewrite_pkcs12(legacy_path, "sbagliata", NEW_PW, Pkcs12Profile.MODERN, dest)
    with pytest.raises(Pkcs12PasswordRequiredError):
        rewrite_pkcs12(legacy_path, None, NEW_PW, Pkcs12Profile.MODERN, dest)
    assert not dest.exists()


def test_servizio_nuova_password_vuota_non_scrive(legacy_path: Path, tmp_path: Path) -> None:
    dest = tmp_path / "nuovo.p12"
    with pytest.raises(Pkcs12PasswordError):
        rewrite_pkcs12(legacy_path, OLD_PW, "", Pkcs12Profile.MODERN, dest)
    assert not dest.exists()


def test_servizio_non_p12(tmp_path: Path, material: dict[str, Any]) -> None:
    src = tmp_path / "a.pem"
    src.write_bytes(material["leaf"].public_bytes(serialization.Encoding.PEM))
    with pytest.raises(FormatNotRecognizedError):
        rewrite_pkcs12(src, None, NEW_PW, Pkcs12Profile.MODERN, tmp_path / "x.p12")


def test_verifica_fallita_non_scrive(
    legacy_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, material: dict[str, Any]
) -> None:
    # Simula un risultato che non coincide con l'originale (certificato diverso)
    other = _cert("Altro", material["key"], "CA", material["key"])

    def broken(bundle: Pkcs12Bundle, password: bytes, profile: Pkcs12Profile) -> bytes:
        return serialize_pkcs12(Pkcs12Bundle(bundle.private_key, other), password, profile)

    monkeypatch.setattr(pkcs12_edit, "serialize_pkcs12", broken)
    dest = tmp_path / "nuovo.p12"
    with pytest.raises(Pkcs12VerificationError):
        rewrite_pkcs12(legacy_path, OLD_PW, NEW_PW, Pkcs12Profile.MODERN, dest)
    assert not dest.exists()


@pytest.mark.real_kdf
def test_profilo_moderno_usa_le_iterazioni_raccomandate(material: dict[str, Any]) -> None:
    bundle = Pkcs12Bundle(material["key"], material["leaf"])
    info = analyze_protection(serialize_pkcs12(bundle, b"pw", Pkcs12Profile.MODERN))
    assert info is not None
    assert info.key_encryption is not None
    assert "600000 iterazioni" in info.key_encryption
