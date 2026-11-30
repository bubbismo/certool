import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from certool.core.export import OutputFormat
from certool.core.pkcs12 import Pkcs12Profile
from certool.infrastructure import logging_setup
from certool.infrastructure.appdata import ENV_OVERRIDE, app_data_directory
from certool.infrastructure.logging_setup import (
    LOG_FILE_NAME,
    configure_logging,
    describe_exception_safely,
)
from certool.infrastructure.settings import Settings, load_settings, save_settings
from certool.services.csr_generation import (
    CsrRequest,
    KeyAlgorithm,
    SubjectEntry,
    generate_key_and_csr,
)
from certool.services.extraction import ExtractItem, ExtractRequest, extract_to_file
from certool.services.inspection import inspect_file
from certool.services.pkcs12_create import create_pkcs12
from certool.services.pkcs12_edit import rewrite_pkcs12

# --- cartella dei dati ---


def test_cartella_dati_da_variabile_d_ambiente(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV_OVERRIDE, str(tmp_path / "x"))
    assert app_data_directory() == tmp_path / "x"


def test_cartella_dati_predefinita_in_localappdata(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV_OVERRIDE)
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Utenti\x\AppData\Local")
    assert app_data_directory() == Path(r"C:\Utenti\x\AppData\Local") / "CerTool"


# --- impostazioni ---


def test_impostazioni_predefinite_se_il_file_manca(tmp_path: Path) -> None:
    assert load_settings(tmp_path / "manca.json") == Settings()


def test_salvataggio_e_rilettura(tmp_path: Path) -> None:
    path = tmp_path / "sotto" / "settings.json"
    assert save_settings(Settings(dark_theme=True, warning_days=60), path)
    assert load_settings(path) == Settings(dark_theme=True, warning_days=60)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["dark_theme"] is True and saved["warning_days"] == 60
    assert set(saved) == {
        "dark_theme", "warning_days", "etsi_edition", "etsi_expected_qualified", "etsi_ca_crl",
        "etsi_ca_ocsp", "etsi_subject", "etsi_policy_map", "etsi_cps_delay_hours",
    }  # fmt: skip
    assert "password" not in path.read_text(encoding="utf-8").lower()


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("non è json", Settings()),
        ("[1, 2]", Settings()),
        ('{"dark_theme": "sì", "warning_days": "tanti"}', Settings()),
        ('{"warning_days": 0}', Settings()),
        ('{"warning_days": 9999}', Settings()),
        ('{"warning_days": true}', Settings()),
        ('{"warning_days": 45}', Settings(warning_days=45)),
        ('{"dark_theme": true, "sconosciuto": 1}', Settings(dark_theme=True)),
    ],
)
def test_file_rovinato_o_modificato_a_mano(
    tmp_path: Path, content: str, expected: Settings
) -> None:
    path = tmp_path / "settings.json"
    path.write_text(content, encoding="utf-8")
    assert load_settings(path) == expected


def test_salvataggio_impossibile_non_solleva(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("occupa il nome della cartella")
    assert not save_settings(Settings(), blocker / "settings.json")


# --- logging ---


@pytest.fixture
def log_file() -> Any:
    path = configure_logging()
    assert path is not None
    yield path
    logger = logging.getLogger(logging_setup.LOGGER_NAME)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()


def test_il_log_viene_scritto_nella_cartella_dati(log_file: Path) -> None:
    logging.getLogger("certool.test").info("prova")
    assert log_file.name == LOG_FILE_NAME
    assert "prova" in log_file.read_text(encoding="utf-8")


def test_configurare_due_volte_non_duplica_le_righe(log_file: Path) -> None:
    configure_logging()
    logging.getLogger("certool.test").info("una-sola-volta")
    assert log_file.read_text(encoding="utf-8").count("una-sola-volta") == 1


def test_log_non_scrivibile_non_solleva(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setenv(ENV_OVERRIDE, str(blocker / "sotto"))
    assert configure_logging() is None
    logging.getLogger("certool.test").info("va nel nulla")  # non deve sollevare


def test_descrizione_sicura_dell_eccezione() -> None:
    try:
        password = "SEGRETISSIMA"  # noqa: F841 - compare tra le variabili locali
        raise ValueError("messaggio con dati: SEGRETISSIMA")
    except ValueError:
        exc_type, _, tb = sys.exc_info()
    assert exc_type is not None
    text = describe_exception_safely(exc_type, tb)
    assert text.startswith("ValueError in test_settings_and_logging.py:")
    assert "SEGRETISSIMA" not in text
    assert "messaggio" not in text


# --- i log non contengono dati sensibili ---

SECRETS = ("Pa55-SEGRETA-p12", "Nuova-SEGRETA-p12", "Chiave-SEGRETA-pem", "NomeFileRiservato")


def _cert_and_key() -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Mario Rossi Riservato")])
    from datetime import UTC, datetime, timedelta

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x5EC12E7)
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert, key


def test_nessun_dato_sensibile_nei_log(
    tmp_path: Path, log_file: Path, caplog: pytest.LogCaptureFixture
) -> None:
    cert, key = _cert_and_key()
    p12 = tmp_path / "NomeFileRiservato.p12"
    p12.write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"nome-riservato",
            key,
            cert,
            None,
            serialization.BestAvailableEncryption(SECRETS[0].encode()),
        )
    )
    with caplog.at_level(logging.DEBUG, logger="certool"):
        inspect_file(p12, SECRETS[0])
        extract_to_file(
            p12,
            SECRETS[0],
            ExtractRequest(ExtractItem.PRIVATE_KEY, OutputFormat.PEM, key_password=SECRETS[2]),
            tmp_path / "NomeFileRiservato-key.pem",
        )
        rewrite_pkcs12(p12, SECRETS[0], SECRETS[1], Pkcs12Profile.MODERN, tmp_path / "nuovo.p12")
        key_pem = tmp_path / "NomeFileRiservato-key.pem"
        cert_pem = tmp_path / "NomeFileRiservato.pem"
        cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        create_pkcs12(
            key_pem, SECRETS[2], cert_pem, [], SECRETS[1], Pkcs12Profile.MODERN, tmp_path / "c.p12"
        )
        request = CsrRequest(subject=(SubjectEntry("2.5.4.3", "Mario Rossi Riservato"),))
        generate_key_and_csr(
            KeyAlgorithm.EC_P256, request, SECRETS[2], tmp_path / "k.pem", tmp_path / "r.csr"
        )
    assert caplog.records, "i servizi dovrebbero registrare qualcosa"
    written = log_file.read_text(encoding="utf-8")
    everything = caplog.text + written
    for secret in (*SECRETS, "Mario Rossi", "nome-riservato", "5EC12E7"):
        assert secret not in everything, f"«{secret}» è finito nei log"
    assert str(tmp_path) not in everything
    assert "Aperto un file P12 con 1 certificati" in everything


def test_variabile_ambiente_non_lasciata_in_giro() -> None:
    assert os.environ[ENV_OVERRIDE]  # la fixture automatica isola sempre i test
