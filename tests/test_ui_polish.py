import logging
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from certool.infrastructure.settings import Settings, load_settings, save_settings  # noqa: E402
from certool.ui import app as app_module  # noqa: E402
from certool.ui.icon import ICON_SIZES, app_icon, draw_icon  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def _cert_expiring_in(days: int, key: rsa.RSAPrivateKey, path: Path) -> Path:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Scadenza")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days, hours=1))
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


# --- icona ---


def test_icona_disegnata_a_tutte_le_dimensioni(qapp: QApplication) -> None:
    for size in ICON_SIZES:
        pixmap = draw_icon(size)
        assert (pixmap.width(), pixmap.height()) == (size, size)
        assert pixmap.toImage().pixelColor(size // 2, size // 2).alpha() == 255  # non è vuota
    assert not app_icon().isNull()


def test_il_file_ico_ha_le_dimensioni_attese() -> None:
    ico = Path(__file__).parent.parent / "assets" / "icon.ico"
    data = ico.read_bytes()
    reserved, kind, count = int.from_bytes(data[0:2], "little"), data[2], data[4]
    assert (reserved, kind, count) == (0, 1, len(ICON_SIZES))
    assert data[6 + 16 * (count - 1)] == 0  # l'ultima immagine è 256 x 256 (codificata come 0)


# --- impostazioni nella finestra ---


@pytest.fixture(autouse=True)
def _no_restyle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Questi test controllano il salvataggio del tema, non l'aspetto (ristilare è lento)."""
    monkeypatch.setattr("certool.ui.main_window.apply_theme", lambda app, dark: None)


def test_il_tema_scelto_viene_salvato_e_riletto(qapp: QApplication) -> None:
    window = MainWindow()
    window._set_dark(True)
    assert load_settings() == Settings(dark_theme=True)
    reopened = MainWindow()
    toggle = next(
        a
        for a in reopened.menuBar().actions()[-2].menu().actions()
        if a.isCheckable()  # type: ignore[union-attr]
    )
    assert toggle.isChecked()
    window._set_dark(False)  # ripristina il tema chiaro per gli altri test


def test_la_soglia_di_scadenza_si_applica_al_file_aperto(
    qapp: QApplication, rsa_key: rsa.RSAPrivateKey, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = MainWindow()
    window.open_path(_cert_expiring_in(45, rsa_key, tmp_path / "c.pem"))
    assert window._result is not None
    assert window._result.expiry[0].status.value == "valid"  # 45 giorni > soglia 30

    monkeypatch.setattr("certool.ui.main_window.QInputDialog.getInt", lambda *a, **k: (60, True))
    window._set_warning_days()
    assert load_settings().warning_days == 60
    assert window._result.expiry[0].status.value == "expiring"  # ora 45 giorni <= soglia 60


def test_soglia_annullata_non_cambia_nulla(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = MainWindow()
    monkeypatch.setattr("certool.ui.main_window.QInputDialog.getInt", lambda *a, **k: (99, False))
    window._set_warning_days()
    assert load_settings().warning_days == Settings().warning_days


def test_impostazione_non_salvabile_non_blocca_l_app(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setenv("CERTOOL_HOME", str(blocker / "sotto"))
    window = MainWindow()
    window._set_dark(True)  # il salvataggio fallisce in silenzio
    assert window._settings.dark_theme
    window._set_dark(False)


def test_titolo_dell_elenco_cambia_per_le_csr(
    qapp: QApplication, rsa_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "R")]))
        .sign(rsa_key, hashes.SHA256())
    )
    csr_path = tmp_path / "r.csr"
    csr_path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    window = MainWindow()
    window.open_path(csr_path)
    assert "Richiesta" in window._list_title.text()
    window.open_path(_cert_expiring_in(100, rsa_key, tmp_path / "c.pem"))
    assert "Certificati" in window._list_title.text()


def test_informazioni_non_rivelano_dati(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    shown: list[str] = []
    monkeypatch.setattr(QMessageBox, "about", lambda parent, title, text: shown.append(text))
    MainWindow()._about()
    assert "0.13.0" in shown[0]
    assert "telemetria" in shown[0]
    assert os.environ["CERTOOL_HOME"] in shown[0]


# --- errori imprevisti ---


def test_errore_imprevisto_si_registra_senza_dati_e_avvisa(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    dialogs: list[str] = []
    monkeypatch.setattr(QMessageBox, "critical", lambda parent, title, text: dialogs.append(text))
    try:
        raise ValueError("contenuto-riservato-123")
    except ValueError:
        exc_type, exc, tb = sys.exc_info()
    assert exc_type is not None
    assert exc is not None
    with caplog.at_level(logging.ERROR, logger="certool.ui"):
        app_module.handle_unexpected_error(exc_type, exc, tb)
    assert "ValueError" in caplog.text
    assert "contenuto-riservato-123" not in caplog.text
    assert dialogs
    assert "ValueError" in dialogs[0]
    assert "contenuto-riservato-123" not in dialogs[0]


def test_errore_dentro_il_gestore_non_si_propaga(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object) -> None:
        raise RuntimeError("finestra non disponibile")

    monkeypatch.setattr(QMessageBox, "critical", broken)
    seen: list[type[BaseException]] = []
    monkeypatch.setattr(sys, "__excepthook__", lambda t, e, tb: seen.append(t))
    try:
        raise KeyError("x")
    except KeyError:
        exc_type, exc, tb = sys.exc_info()
    assert exc_type is not None
    assert exc is not None
    app_module.handle_unexpected_error(exc_type, exc, tb)  # non deve sollevare
    assert seen == [KeyError]


def test_ctrl_c_non_viene_intercettato(qapp: QApplication, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[type[BaseException]] = []
    monkeypatch.setattr(sys, "__excepthook__", lambda t, e, tb: seen.append(t))
    app_module.handle_unexpected_error(KeyboardInterrupt, KeyboardInterrupt(), None)
    assert seen == [KeyboardInterrupt]


def test_impostazioni_salvate_a_mano_sono_lette_all_avvio(qapp: QApplication) -> None:
    save_settings(Settings(dark_theme=True, warning_days=90))
    window = MainWindow()
    assert window._settings == Settings(dark_theme=True, warning_days=90)
