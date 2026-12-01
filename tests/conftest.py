"""Fixture: certificati e chiavi di prova generati al volo, mai reali."""

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


@pytest.fixture(scope="session")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def self_signed_cert(rsa_key: rsa.RSAPrivateKey) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Cert")])
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(rsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(rsa_key, hashes.SHA256())
    )


@pytest.fixture(autouse=True)
def _fast_kdf(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Riduce le iterazioni PBKDF2 dei P12 nei test (600.000 rallentano molto la suite)."""
    if request.node.get_closest_marker("real_kdf") is None:
        monkeypatch.setattr("certool.core.pkcs12.MODERN_ITERATIONS", 1000)


@pytest.fixture(autouse=True)
def _isolated_app_data(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """I test non devono mai leggere o scrivere i log e le impostazioni reali dell'utente."""
    monkeypatch.setenv("CERTOOL_HOME", str(tmp_path_factory.mktemp("appdata")))


@pytest.fixture(autouse=True)
def _no_global_stylesheet():  # type: ignore[no-untyped-def]
    """Il foglio di stile (tema) rallenta molto i test: non resta tra un test e l'altro."""
    yield
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:  # pragma: no cover
        return
    app = QApplication.instance()
    if app is not None and app.styleSheet():
        app.setStyleSheet("")
