"""Aspetto: schermata iniziale, scheda del certificato, tema e barra di stato."""

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from PySide6.QtCore import QCoreApplication, QEvent  # noqa: E402
from PySide6.QtWidgets import QApplication, QPushButton  # noqa: E402

from certool.ui.cert_header import CertHeader  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.theme import DARK, LIGHT, apply_theme, status_icon, stylesheet  # noqa: E402
from certool.ui.welcome_view import WelcomeView  # noqa: E402


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def test_schermata_iniziale_ha_le_azioni_principali(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = MainWindow()
    assert isinstance(window._placeholder, WelcomeView)
    called: list[str] = []
    monkeypatch.setattr(MainWindow, "_choose_file", lambda self: called.append("apri"))
    monkeypatch.setattr(MainWindow, "_generate_csr", lambda self: called.append("csr"))
    monkeypatch.setattr(MainWindow, "_convert", lambda self: called.append("converti"))
    window = MainWindow()  # le connessioni si fanno alla creazione: ricreo dopo il patch
    welcome = window._placeholder
    for button in (welcome.open_button, welcome.csr_button, welcome.convert_button):
        assert isinstance(button, QPushButton)
        button.click()
    assert called == ["apri", "csr", "converti"]
    assert "Pronto" in window.statusBar().currentMessage()


def test_scheda_del_certificato_e_barra_di_stato(
    qapp: QApplication, rsa_key: object, self_signed_cert: x509.Certificate, tmp_path: Path
) -> None:
    path = tmp_path / "c.pem"
    path.write_bytes(self_signed_cert.public_bytes(serialization.Encoding.PEM))
    window = MainWindow()
    window.open_path(path)
    header = window._detail.summary.header
    assert not header.isHidden()
    assert header.title.text() == "Test Cert"
    assert header.subtitle.text() == "Certificato autofirmato"
    assert any(t.startswith("Scade tra") for t in header.chip_texts())
    assert "c.pem" in window.statusBar().currentMessage()
    assert "1 certificato" in window.statusBar().currentMessage()
    assert not window._chain.item(0).icon().isNull()
    window._detail.clear()
    assert header.isHidden()


def test_scheda_vuota_si_nasconde() -> None:
    header = CertHeader()
    header.show_card("Titolo", "", [("uno", None), ("due", "#d93025")])
    assert header.chip_texts() == ["uno", "due"] and header.subtitle.isHidden()
    header.clear()
    assert header.isHidden() and header.chip_texts() == []


def test_tema_chiaro_e_scuro(qapp: QApplication) -> None:
    # applicare il foglio di stile ristila ogni finestra viva: si tolgono quelle degli altri test
    for widget in QApplication.topLevelWidgets():
        widget.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    for dark, colors in ((False, LIGHT), (True, DARK)):
        apply_theme(qapp, dark)
        assert colors.accent in qapp.styleSheet()
        assert "QTabBar::tab" in stylesheet(colors)
    apply_theme(qapp, False)
    qapp.setStyleSheet("")  # non lasciare il foglio di stile agli altri test
    assert not status_icon("#1e8e3e").isNull()


def test_pulsanti_standard_di_qt_in_italiano(qapp: QApplication) -> None:
    from PySide6.QtWidgets import QDialogButtonBox

    from certool.ui.app import _install_italian_qt_texts

    translator = _install_italian_qt_texts(qapp)
    assert translator is not None
    try:
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        assert (
            buttons.button(QDialogButtonBox.StandardButton.Close).text().replace("&", "")
            == "Chiudi"
        )
    finally:
        qapp.removeTranslator(translator)
