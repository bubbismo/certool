"""Liste di fiducia importate: archivio, ricerca dell'emittente e finestre."""

import os
from datetime import UTC, datetime
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox  # noqa: E402

from certool.core.errors import CerToolError, FormatNotRecognizedError  # noqa: E402
from certool.infrastructure import trustlist_store  # noqa: E402
from certool.services import trustlist as service_module  # noqa: E402
from certool.services.trustlist import (  # noqa: E402
    Verdict,
    import_trust_list,
    list_trust_lists,
    lookup_issuer,
    lookup_text,
    remove_trust_list,
    save_lookup_text,
)
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.trustlist_dialog import IssuerDialog, TrustListDialog  # noqa: E402
from test_trustlist import (  # noqa: E402
    GRANTED,
    WITHDRAWN,
    Ca,
    identity,
    make_ca,
    make_leaf,
    provider,
    service,
    tsl,
)

PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    service_module._CACHE.clear()


@pytest.fixture
def ca() -> Ca:
    return make_ca()


def write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


# --- archivio ---


def test_importazione_elenco_e_rimozione(tmp_path: Path, ca: Ca) -> None:
    assert list_trust_lists() == ()
    data = tsl(provider(service(identity(ca))), territory="IT")
    info, replaced = import_trust_list(write(tmp_path / "it.xml", data))
    assert replaced is None
    assert (info.territory, info.operator, info.providers, info.services) == ("IT", "Agency", 1, 1)
    assert info.qualified_cas == 1 and info.signed and not info.is_list_of_lists
    stored = trustlist_store.list_files()
    assert len(stored) == 1 and stored[0].read_bytes() == data
    assert [i.territory for i in list_trust_lists()] == ["IT"]
    # lo stesso file di nuovo: nessun doppione e nessuna sostituzione
    again, replaced = import_trust_list(write(tmp_path / "it2.xml", data))
    assert replaced is None and again.sha256 == info.sha256
    assert len(trustlist_store.list_files()) == 1
    assert remove_trust_list(info.sha256) is True
    assert remove_trust_list(info.sha256) is False and list_trust_lists() == ()


def test_una_sola_versione_per_paese_la_piu_recente(tmp_path: Path, ca: Ca) -> None:
    old = tsl(provider(service(identity(ca))), issued="2026-01-01T00:00:00Z")
    new = tsl(provider(service(identity(ca), name="Nuovo")), issued="2026-05-01T00:00:00Z")
    import_trust_list(write(tmp_path / "old.xml", old))
    info, replaced = import_trust_list(write(tmp_path / "new.xml", new))
    assert replaced is not None and replaced.issued == datetime(2026, 1, 1, tzinfo=UTC)
    assert len(trustlist_store.list_files()) == 1 and list_trust_lists()[0].sha256 == info.sha256
    with pytest.raises(CerToolError, match="più recente"):
        import_trust_list(write(tmp_path / "old2.xml", old))
    assert list_trust_lists()[0].sha256 == info.sha256  # quella vecchia non è tornata
    spain = tsl(provider(service(identity(ca))), territory="ES")
    import_trust_list(write(tmp_path / "es.xml", spain))
    assert sorted(i.territory for i in list_trust_lists()) == ["ES", "IT"]


def test_file_non_validi_non_si_importano(tmp_path: Path) -> None:
    for name, data in (("a.xml", b"non xml"), ("b.xml", b"<html/>"), ("c.xml", tsl())):
        with pytest.raises(FormatNotRecognizedError):
            import_trust_list(write(tmp_path / name, data))
    assert trustlist_store.list_files() == []
    with pytest.raises(CerToolError):
        import_trust_list(tmp_path / "manca.xml")


def test_la_lista_principale_si_archivia_ma_non_si_cerca(tmp_path: Path, ca: Ca) -> None:
    pointers = (
        "<PointersToOtherTSL><OtherTSLPointer><TSLLocation>https://x.test/it.xml</TSLLocation>"
        "<AdditionalInformation><OtherInformation><SchemeTerritory>IT</SchemeTerritory>"
        "</OtherInformation></AdditionalInformation></OtherTSLPointer></PointersToOtherTSL>"
    )
    data = tsl(territory="EU", pointers=pointers)
    info, _ = import_trust_list(write(tmp_path / "lotl.xml", data))
    assert info.is_list_of_lists and info.providers == 0
    report = lookup_issuer(make_leaf(ca).public_bytes(DER), at=NOW)
    assert report.lookup.lists_used == 0 and report.lists == ()
    assert any("Nessuna lista" in w for w in report.warnings)


def test_archivio_con_file_estranei_o_rovinati(tmp_path: Path, ca: Ca) -> None:
    import_trust_list(write(tmp_path / "it.xml", tsl(provider(service(identity(ca))))))
    directory = trustlist_store.store_directory()
    (directory / "appunti.txt").write_text("estraneo")
    (directory / ("0" * 64 + ".xml")).write_bytes(b"<rotto")
    assert len(list_trust_lists()) == 1


# --- ricerca ---


def test_senza_liste_la_ricerca_lo_dice(ca: Ca) -> None:
    report = lookup_issuer(make_leaf(ca).public_bytes(DER), at=NOW)
    assert report.lookup.verdict is Verdict.NOT_FOUND
    assert report.warnings and "Nessuna lista di fiducia importata" in report.warnings[0]


def test_ricerca_qualificato_con_le_avvertenze(tmp_path: Path, ca: Ca) -> None:
    import_trust_list(write(tmp_path / "it.xml", tsl(provider(service(identity(ca))))))
    report = lookup_issuer(make_leaf(ca).public_bytes(DER), at=NOW)
    assert report.lookup.verdict is Verdict.QUALIFIED and report.lookup.lists_used == 1
    assert report.lists[0].territory == "IT"
    assert any("firma XML delle liste non è stata verificata" in w for w in report.warnings)
    assert not any("scadute" in w for w in report.warnings)
    late = lookup_issuer(make_leaf(ca).public_bytes(DER), at=datetime(2027, 1, 1, tzinfo=UTC))
    assert any("Liste scadute" in w and "IT" in w for w in late.warnings)


def test_ricerca_non_trovato_dice_quali_paesi_si_sono_consultati(tmp_path: Path, ca: Ca) -> None:
    other = make_ca("Un'altra CA")
    import_trust_list(write(tmp_path / "it.xml", tsl(provider(service(identity(other))))))
    report = lookup_issuer(make_leaf(ca).public_bytes(DER), at=NOW)
    assert report.lookup.verdict is Verdict.NOT_FOUND
    assert any("può mancare la lista del suo Paese" in w and "IT" in w for w in report.warnings)


def test_ricerca_con_i_certificati_dell_emittente(tmp_path: Path, ca: Ca) -> None:
    ident = identity(ca, name=False, ski=False)  # solo il certificato
    import_trust_list(write(tmp_path / "it.xml", tsl(provider(service(ident)))))
    renamed = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Altro nome")])
    leaf = make_leaf(ca, aki=False, issuer_name=renamed)  # né AKI né nome corrispondono
    assert lookup_issuer(leaf.public_bytes(DER), at=NOW).lookup.verdict is Verdict.NOT_FOUND
    found = lookup_issuer(leaf.public_bytes(DER), [ca.cert.public_bytes(DER)], NOW)
    assert found.lookup.verdict is Verdict.QUALIFIED


def _withdrawn(ca: Ca) -> bytes:
    return tsl(
        provider(
            service(
                identity(ca),
                status=WITHDRAWN,
                start="2025-06-01T00:00:00Z",
                history=[(GRANTED, "2020-01-01T00:00:00Z")],
            )
        )
    )


def test_testo_dell_esito_e_salvataggio(tmp_path: Path, ca: Ca) -> None:
    import_trust_list(write(tmp_path / "it.xml", _withdrawn(ca)))
    report = lookup_issuer(make_leaf(ca).public_bytes(DER), at=NOW)
    text = lookup_text(report)
    assert text.startswith(
        "Ricerca dell'emittente nelle liste di fiducia UE\nEsito: qualificato in passato"
    )
    assert "Prestatore: Esempio QTSP S.p.A. (IT)" in text
    assert "Stato alla data di riferimento: ritirato" in text
    assert "Stato all'emissione del certificato: concesso (qualificato)" in text
    assert "Avvertenze:" in text
    out = tmp_path / "e.txt"
    save_lookup_text(report, out)
    assert out.read_text(encoding="utf-8") == text


# --- finestre ---


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def test_finestra_delle_liste(
    qapp: QApplication, tmp_path: Path, ca: Ca, monkeypatch: pytest.MonkeyPatch
) -> None:
    dialog = TrustListDialog(MainWindow())
    assert dialog.table.rowCount() == 0
    seen: list[tuple[str, str]] = []
    monkeypatch.setattr(QMessageBox, "warning", lambda p, t, x: seen.append((t, x)))
    monkeypatch.setattr(QMessageBox, "information", lambda p, t, x: seen.append((t, x)))
    expired = tsl(provider(service(identity(ca))), next_update="2020-01-01T00:00:00Z")
    good = write(tmp_path / "it.xml", expired)
    bad = write(tmp_path / "x.xml", b"non xml")
    monkeypatch.setattr(
        QFileDialog, "getOpenFileNames", staticmethod(lambda *a, **k: ([str(good), str(bad)], ""))
    )
    dialog._import()
    assert seen[-1][0] == "Impossibile importare" and "x.xml" in seen[-1][1]
    assert dialog.territories() == ["IT"] and dialog.table.rowCount() == 1
    assert dialog.table.item(0, 1).text() == "Agency" and dialog.table.item(0, 4).text() == "1"
    assert "(scaduta)" in dialog.table.item(0, 3).text()  # NextUpdate nel 2020
    assert dialog.table.item(0, 6).text() == "presente, non verificata"
    newer = write(
        tmp_path / "it2.xml", tsl(provider(service(identity(ca))), issued="2026-09-01T00:00:00Z")
    )
    monkeypatch.setattr(
        QFileDialog, "getOpenFileNames", staticmethod(lambda *a, **k: ([str(newer)], ""))
    )
    dialog._import()
    assert seen[-1][0] == "Liste di fiducia" and "aggiornata" in seen[-1][1]
    dialog.table.selectRow(0)
    no = staticmethod(lambda *a, **k: QMessageBox.StandardButton.No)
    monkeypatch.setattr(QMessageBox, "question", no)
    dialog._remove()
    assert dialog.table.rowCount() == 1
    yes = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(QMessageBox, "question", yes)
    dialog._remove()
    assert dialog.table.rowCount() == 0


def test_finestra_dell_esito(
    qapp: QApplication, tmp_path: Path, ca: Ca, monkeypatch: pytest.MonkeyPatch
) -> None:
    import_trust_list(write(tmp_path / "it.xml", _withdrawn(ca)))
    report = lookup_issuer(make_leaf(ca).public_bytes(DER), at=NOW)
    dialog = IssuerDialog(MainWindow(), report, "Mario Rossi")
    assert dialog.verdict.text().startswith("Qualificato in passato")
    assert dialog.table.rowCount() == 1
    assert dialog.table.item(0, 0).text() == "Esempio QTSP S.p.A."
    assert dialog.table.item(0, 1).text() == "IT"
    assert "Emissione di certificati qualificati" in dialog.table.item(0, 2).text()
    assert dialog.table.item(0, 4).text() == "ritirato"
    assert dialog.table.item(0, 5).text() == "concesso (qualificato)"
    assert dialog.table.item(0, 4).background().color().alpha() > 0  # lo stato di oggi non è attivo
    out = tmp_path / "e.txt"
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out), ""))
    )
    dialog._save()
    assert out.read_text(encoding="utf-8").startswith("Ricerca dell'emittente")
    seen: list[str] = []
    missing = str(tmp_path / "no" / "x.txt")
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (missing, "")))
    monkeypatch.setattr(QMessageBox, "warning", lambda p, t, x: seen.append(t))
    dialog._save()
    assert seen == ["Impossibile salvare"]


def test_menu_cerca_l_emittente_del_certificato_selezionato(
    qapp: QApplication, tmp_path: Path, ca: Ca, monkeypatch: pytest.MonkeyPatch
) -> None:
    import_trust_list(write(tmp_path / "it.xml", tsl(provider(service(identity(ca))))))
    leaf = make_leaf(ca)
    path = write(tmp_path / "catena.pem", leaf.public_bytes(PEM) + ca.cert.public_bytes(PEM))
    window = MainWindow()
    assert not window._issuer_action.isEnabled()
    window.open_path(path)
    assert window._issuer_action.isEnabled()
    shown: list[IssuerDialog] = []
    monkeypatch.setattr(IssuerDialog, "exec", lambda self: shown.append(self) or 0)
    window._chain.setCurrentRow(0)
    window._lookup_issuer()
    assert shown[0].verdict.text() == "Qualificato"
    # selezionando la CA stessa (presente nella lista) si riconosce il certificato
    window._chain.setCurrentRow(1)
    window._lookup_issuer()
    assert shown[1].report.lookup.hits[0].via.value == "stesso certificato"
    window.show_downloaded_ocsp(b"\x30\x03\x0a\x01\x06", "r")
    assert not window._issuer_action.isEnabled()
