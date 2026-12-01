"""Firma delle liste di fiducia: firmatari fidati, catena lista principale -> Paesi."""

import base64
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from PySide6.QtWidgets import (  # noqa: E402
    QApplication,
    QFileDialog,
    QMessageBox,
    QTableWidgetItem,
)

from certool.core.errors import CerToolError  # noqa: E402
from certool.infrastructure import signerstore  # noqa: E402
from certool.services import trustlist as tl_service  # noqa: E402
from certool.services import trustlist_signature as sig_service  # noqa: E402
from certool.services.trustlist import (  # noqa: E402
    import_trust_list,
    list_trust_lists,
    lists_signature_note,
    lookup_issuer,
    service_certificates,
)
from certool.services.trustlist_signature import (  # noqa: E402
    SignatureStatus,
    import_signers,
    list_signers,
    remove_signer,
)
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.trustlist_dialog import SignersDialog, TrustListDialog  # noqa: E402
from test_trustlist import Ca, identity, make_ca, make_leaf, provider, service, tsl  # noqa: E402
from test_trustlist_download import pointer  # noqa: E402
from xmlsign import make_signer, sign  # noqa: E402

PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _fresh_caches() -> None:
    tl_service._CACHE.clear()
    sig_service._CHECKS.clear()


@pytest.fixture
def ca() -> Ca:
    return make_ca()


def pem_file(path: Path, cert: x509.Certificate) -> Path:
    path.write_bytes(cert.public_bytes(PEM))
    return path


def national(ca: Ca, key: object, cert: x509.Certificate, territory: str = "IT") -> bytes:
    unsigned = tsl(provider(service(identity(ca))), territory=territory, signature=False)
    return sign(unsigned, key, cert)


def pointer_with_signer(territory: str, cert: x509.Certificate) -> str:
    b64 = base64.b64encode(cert.public_bytes(DER)).decode()
    identity_xml = (
        "<ServiceDigitalIdentities><ServiceDigitalIdentity><DigitalId>"
        f"<X509Certificate>{b64}</X509Certificate></DigitalId></ServiceDigitalIdentity>"
        "</ServiceDigitalIdentities>"
    )
    return pointer(f"https://{territory.lower()}.example.invalid/tl.xml", territory).replace(
        "</OtherTSLPointer>", identity_xml + "</OtherTSLPointer>"
    )


def signed_lotl(key: object, cert: x509.Certificate, *pointers: str) -> bytes:
    body = "<PointersToOtherTSL>" + "".join(pointers) + "</PointersToOtherTSL>"
    return sign(tsl(territory="EU", pointers=body, signature=False), key, cert)


def status_of(territory: str) -> SignatureStatus:
    infos = [i for i in list_trust_lists() if i.territory == territory]
    assert infos and infos[0].signature is not None
    return infos[0].signature.status


def put(tmp_path: Path, name: str, data: bytes) -> None:
    path = tmp_path / name
    path.write_bytes(data)
    import_trust_list(path)


# --- firmatari fidati ---


def test_firmatari_importazione_rimozione_e_file_non_validi(tmp_path: Path) -> None:
    _, cert = make_signer("Commissione")
    path = pem_file(tmp_path / "s.pem", cert)
    assert list_signers() == ()
    added = import_signers(path)
    assert len(added) == 1 and "Commissione" in added[0].subject
    assert import_signers(path) == ()  # già presente
    assert len(signerstore.list_signer_files()) == 1
    assert remove_signer(added[0].sha256) is True
    assert remove_signer(added[0].sha256) is False and list_signers() == ()
    (tmp_path / "vuoto.pem").write_bytes(b"niente")
    with pytest.raises(CerToolError):
        import_signers(tmp_path / "vuoto.pem")
    assert signerstore.delete_signer("zz") is False


# --- stati ---


def test_senza_firmatari_fidati_la_firma_e_corretta_ma_non_riconosciuta(
    tmp_path: Path, ca: Ca
) -> None:
    key, cert = make_signer()
    put(tmp_path, "it.xml", national(ca, key, cert))
    info = list_trust_lists()[0]
    assert info.signature is not None
    assert info.signature.status is SignatureStatus.UNTRUSTED_SIGNER
    assert "firmatari fidati" in info.signature.detail


def test_firmatario_fidato_verifica_la_lista(tmp_path: Path, ca: Ca) -> None:
    key, cert = make_signer()
    put(tmp_path, "it.xml", national(ca, key, cert))
    import_signers(pem_file(tmp_path / "s.pem", cert))
    assert status_of("IT") is SignatureStatus.VERIFIED


def test_altro_firmatario_fidato_non_basta(tmp_path: Path, ca: Ca) -> None:
    key, cert = make_signer("Uno")
    put(tmp_path, "it.xml", national(ca, key, cert))
    import_signers(pem_file(tmp_path / "s.pem", make_signer("Altro")[1]))
    info = list_trust_lists()[0]
    assert info.signature is not None
    assert info.signature.status is SignatureStatus.UNTRUSTED_SIGNER
    assert "non è tra quelli fidati" in info.signature.detail


def test_lista_manomessa_non_ha_firma_valida(tmp_path: Path, ca: Ca) -> None:
    key, cert = make_signer()
    data = national(ca, key, cert).replace(b"<TSLSequenceNumber>12<", b"<TSLSequenceNumber>13<")
    put(tmp_path, "it.xml", data)
    import_signers(pem_file(tmp_path / "s.pem", cert))
    assert status_of("IT") is SignatureStatus.INVALID


def test_lista_senza_firma(tmp_path: Path, ca: Ca) -> None:
    put(tmp_path, "it.xml", tsl(provider(service(identity(ca))), signature=False))
    assert status_of("IT") is SignatureStatus.UNSIGNED


# --- catena: lista principale verificata -> liste dei Paesi ---


def test_i_paesi_si_verificano_tramite_la_lista_principale(tmp_path: Path, ca: Ca) -> None:
    eu_key, eu_cert = make_signer("Commissione")
    it_key, it_cert = make_signer("AgID")
    put(tmp_path, "eu.xml", signed_lotl(eu_key, eu_cert, pointer_with_signer("IT", it_cert)))
    put(tmp_path, "it.xml", national(ca, it_key, it_cert))
    assert status_of("IT") is SignatureStatus.UNTRUSTED_SIGNER  # lista principale non fidata
    assert status_of("EU") is SignatureStatus.UNTRUSTED_SIGNER
    import_signers(pem_file(tmp_path / "eu.pem", eu_cert))
    assert status_of("EU") is SignatureStatus.VERIFIED
    assert status_of("IT") is SignatureStatus.VERIFIED  # ereditata dal puntatore


def test_un_firmatario_indicato_per_un_altro_paese_non_vale(tmp_path: Path, ca: Ca) -> None:
    eu_key, eu_cert = make_signer("Commissione")
    it_key, it_cert = make_signer("AgID")
    put(tmp_path, "eu.xml", signed_lotl(eu_key, eu_cert, pointer_with_signer("FR", it_cert)))
    put(tmp_path, "it.xml", national(ca, it_key, it_cert))
    import_signers(pem_file(tmp_path / "eu.pem", eu_cert))
    assert status_of("IT") is SignatureStatus.UNTRUSTED_SIGNER


def test_lista_principale_non_verificata_non_trasmette_fiducia(tmp_path: Path, ca: Ca) -> None:
    eu_key, eu_cert = make_signer("Falso")
    it_key, it_cert = make_signer("AgID")
    put(tmp_path, "eu.xml", signed_lotl(eu_key, eu_cert, pointer_with_signer("IT", it_cert)))
    put(tmp_path, "it.xml", national(ca, it_key, it_cert))
    import_signers(pem_file(tmp_path / "altro.pem", make_signer("Altro")[1]))
    assert status_of("EU") is SignatureStatus.UNTRUSTED_SIGNER
    assert status_of("IT") is SignatureStatus.UNTRUSTED_SIGNER


# --- effetti sui risultati ---


def test_ricerca_e_ancore_tengono_conto_della_firma(tmp_path: Path, ca: Ca) -> None:
    key, cert = make_signer()
    put(tmp_path, "it.xml", national(ca, key, cert))
    leaf = make_leaf(ca).public_bytes(DER)
    before = lookup_issuer(leaf, at=NOW)
    assert any("firma XML non è verificata per 1 liste su 1: IT" in w for w in before.warnings)
    assert "non è verificata" in lists_signature_note()
    assert len(service_certificates(NOW)) == 1
    assert service_certificates(NOW, only_verified=True) == ()
    import_signers(pem_file(tmp_path / "s.pem", cert))
    after = lookup_issuer(leaf, at=NOW)
    assert not any("firma XML" in w for w in after.warnings)
    assert "verificata rispetto ai firmatari" in lists_signature_note()
    assert len(service_certificates(NOW, only_verified=True)) == 1


# --- finestre ---


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def cell(dialog: Any, row: int, column: int) -> QTableWidgetItem:
    item = dialog.table.item(row, column)
    assert item is not None
    return item  # type: ignore[no-any-return]


def test_finestra_delle_liste_mostra_la_firma(
    qapp: QApplication, tmp_path: Path, ca: Ca, monkeypatch: pytest.MonkeyPatch
) -> None:
    key, cert = make_signer()
    put(tmp_path, "it.xml", national(ca, key, cert))
    dialog = TrustListDialog(MainWindow())
    assert cell(dialog, 0, 6).text() == SignatureStatus.UNTRUSTED_SIGNER.value
    import_signers(pem_file(tmp_path / "s.pem", cert))
    dialog.refresh()
    assert cell(dialog, 0, 6).text() == SignatureStatus.VERIFIED.value
    assert "Firmatario" in cell(dialog, 0, 6).toolTip()


def test_finestra_dei_firmatari(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, cert = make_signer("Commissione")
    path = pem_file(tmp_path / "s.pem", cert)
    dialog = SignersDialog(MainWindow())
    assert dialog.table.rowCount() == 0
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(path), ""))
    )
    dialog._import()
    assert dialog.table.rowCount() == 1 and "Commissione" in cell(dialog, 0, 0).text()
    infos: list[str] = []
    monkeypatch.setattr(QMessageBox, "information", lambda p, t, x: infos.append(x))
    dialog._import()  # già presente
    assert infos and "Già presente" in infos[0]
    warned: list[str] = []
    monkeypatch.setattr(QMessageBox, "warning", lambda p, t, x: warned.append(t))
    bad = tmp_path / "vuoto.pem"
    bad.write_bytes(b"niente")
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(bad), ""))
    )
    dialog._import()
    assert warned == ["Impossibile importare"]
    dialog.table.selectRow(0)
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    dialog._remove()
    assert dialog.table.rowCount() == 0


def test_fidarsi_del_firmatario_di_una_lista_gia_importata(
    qapp: QApplication, tmp_path: Path, ca: Ca, monkeypatch: pytest.MonkeyPatch
) -> None:
    key, cert = make_signer("Commissione")
    put(tmp_path, "it.xml", national(ca, key, cert))
    dialog = TrustListDialog(MainWindow())
    infos: list[str] = []
    monkeypatch.setattr(QMessageBox, "information", lambda p, t, x: infos.append(x))
    dialog._trust_signer()  # nessuna riga selezionata
    assert infos == ["Seleziona prima una lista."]
    dialog.table.selectRow(0)
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.No)
    dialog._trust_signer()
    assert list_signers() == ()  # «No» non memorizza nulla
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    dialog._trust_signer()
    assert [s.subject for s in list_signers()] == ["CN=Commissione"]
    assert cell(dialog, 0, 6).text() == SignatureStatus.VERIFIED.value


def test_non_ci_si_fida_di_una_firma_non_valida(
    qapp: QApplication, tmp_path: Path, ca: Ca, monkeypatch: pytest.MonkeyPatch
) -> None:
    key, cert = make_signer()
    data = national(ca, key, cert).replace(b"<TSLSequenceNumber>12<", b"<TSLSequenceNumber>13<")
    put(tmp_path, "it.xml", data)
    dialog = TrustListDialog(MainWindow())
    dialog.table.selectRow(0)
    warned: list[str] = []
    monkeypatch.setattr(QMessageBox, "warning", lambda p, t, x: warned.append(t))
    dialog._trust_signer()
    assert warned == ["Firmatario"] and list_signers() == ()
    with pytest.raises(CerToolError):
        sig_service.trust_list_signer(list_trust_lists()[0].sha256)


def test_la_nota_e_compatta_e_suggerisce_la_lista_principale(tmp_path: Path) -> None:
    for code in ("AT", "BE", "BG", "CZ", "DE", "DK", "EL", "FI"):
        ca = make_ca(f"CA {code}")
        key, cert = make_signer(f"Firmatario {code}")
        unsigned = tsl(provider(service(identity(ca))), territory=code, signature=False)
        put(tmp_path, f"{code}.xml", sign(unsigned, key, cert))
    note = lists_signature_note()
    assert "non è verificata per 8 liste su 8" in note
    assert "e altre 2" in note and note.count("firmatario non riconosciuto") == 1
    assert "Manca la lista principale" in note
    assert "Scarica dalla rete" in note
