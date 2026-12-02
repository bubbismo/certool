"""Struttura del menu: le voci sono raggruppate per argomento."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PySide6.QtWidgets import QApplication, QMenu  # noqa: E402

from certool.ui.main_window import MainWindow  # noqa: E402


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def _labels(menu: QMenu) -> list[str]:
    return [("-" if a.isSeparator() else a.text()) for a in menu.actions()]


def _menus(window: MainWindow) -> dict[str, QMenu]:
    return {a.text(): a.menu() for a in window.menuBar().actions() if a.menu() is not None}  # type: ignore[misc]


def test_i_menu_sono_per_argomento(qapp: QApplication) -> None:
    menus = _menus(MainWindow())
    assert list(menus) == [
        "File",
        "Crea e converti",
        "Estrai dal file aperto",
        "Verifica",
        "Qualificazione UE",
        "Fiducia",
        "Visualizza",
        "?",
    ]
    assert "Strumenti" not in menus


def test_contenuto_dei_gruppi(qapp: QApplication) -> None:
    menus = _menus(MainWindow())
    assert _labels(menus["Crea e converti"]) == [
        "Genera chiave privata e CSR...",
        "Crea P12 da chiave e certificato...",
        "-",
        "Converti formato (PEM / DER / Base64)...",
        "P12: cambia password o ricifra...",
    ]
    verify = _labels(menus["Verifica"])
    assert verify[0] == "Valida il percorso di certificazione..."
    assert "Stato di revoca" in verify and "Confronta due certificati..." in verify
    revocation = next(
        a.menu() for a in menus["Verifica"].actions() if a.text() == "Stato di revoca"
    )
    assert _labels(revocation) == [
        "Con la CRL...",
        "Con l'OCSP...",
        "Con l'OCSP da CA e numero di serie...",
    ]
    assert _labels(menus["Qualificazione UE"]) == [
        "Rapporto di qualificazione...",
        "Verifica l'emittente nelle liste di fiducia UE...",
        "-",
        "Opzioni di conformità ETSI...",
    ]
    assert _labels(menus["Fiducia"]) == ["Ancore di fiducia...", "Liste di fiducia UE..."]


def test_ogni_voce_e_in_un_solo_menu(qapp: QApplication) -> None:
    seen: list[str] = []
    for menu in _menus(MainWindow()).values():
        for action in menu.actions():
            if action.menu() is not None:
                seen += [a.text() for a in action.menu().actions()]  # type: ignore[union-attr]
            elif not action.isSeparator():
                seen.append(action.text())
    assert len(seen) == len(set(seen))
