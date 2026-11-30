"""Ancore di fiducia, servizio di validazione e finestre del percorso di certificazione."""

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox  # noqa: E402

from certool.core.errors import FormatNotRecognizedError  # noqa: E402
from certool.core.pathval import PathStatus, State  # noqa: E402
from certool.infrastructure import truststore  # noqa: E402
from certool.services.inspection import inspect_file  # noqa: E402
from certool.services.pathvalidation import (  # noqa: E402
    import_anchors,
    list_anchors,
    path_report_text,
    remove_anchor,
    save_path_report,
    validate_certificate,
)
from certool.ui import path_flow  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.path_flow import PathOptionsDialog, PathResultDialog  # noqa: E402
from certool.ui.trust_dialog import TrustDialog  # noqa: E402
from test_pathval import NOW, Node, issue, leaf  # noqa: E402

PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER


def der(node: Node) -> bytes:
    return node.cert.public_bytes(DER)


def write_pem(path: Path, *nodes: Node) -> Path:
    path.write_bytes(b"".join(n.cert.public_bytes(PEM) for n in nodes))
    return path


@pytest.fixture
def pki() -> tuple[Node, Node, Node]:
    root = issue("Radice")
    inter = issue("Intermedia", root)
    return root, inter, leaf(inter)


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


# --- archivio delle ancore ---


def test_archivio_vuoto_e_importazione(tmp_path: Path, pki: tuple[Node, Node, Node]) -> None:
    root, inter, _ = pki
    assert list_anchors() == () and truststore.list_anchor_files() == []
    added = import_anchors(write_pem(tmp_path / "ca.pem", root))
    assert len(added) == 1 and added[0].subject == "CN=Radice"
    assert added[0].self_signed and added[0].is_ca
    assert added[0].sha256.count(":") == 31
    stored = truststore.list_anchor_files()
    assert len(stored) == 1 and stored[0].parent == truststore.trust_directory()
    assert stored[0].read_bytes() == root.cert.public_bytes(PEM)
    # di nuovo lo stesso file: niente doppioni
    assert import_anchors(write_pem(tmp_path / "ca2.pem", root)) == ()
    both = import_anchors(write_pem(tmp_path / "bundle.pem", root, inter))
    assert [a.subject for a in both] == ["CN=Intermedia"]
    assert {a.subject for a in list_anchors()} == {"CN=Radice", "CN=Intermedia"}


def test_importazione_da_der_e_da_file_non_validi(
    tmp_path: Path, pki: tuple[Node, Node, Node]
) -> None:
    root, _, end = pki
    der_file = tmp_path / "ca.cer"
    der_file.write_bytes(der(root))
    assert len(import_anchors(der_file)) == 1
    not_ca = import_anchors(write_pem(tmp_path / "foglia.pem", end))
    assert not_ca[0].is_ca is False
    junk = tmp_path / "x.pem"
    junk.write_bytes(b"niente")
    with pytest.raises(FormatNotRecognizedError):
        import_anchors(junk)


def test_i_p12_non_si_importano_come_ancore(tmp_path: Path, pki: tuple[Node, Node, Node]) -> None:
    root, _, end = pki
    data = pkcs12.serialize_key_and_certificates(
        b"x",
        end.key,
        end.cert,
        [root.cert],
        serialization.BestAvailableEncryption(b"pw"),  # type: ignore[arg-type]
    )
    path = tmp_path / "x.p12"
    path.write_bytes(data)
    with pytest.raises(FormatNotRecognizedError, match="chiavi private"):
        import_anchors(path)
    assert list_anchors() == ()


def test_rimozione_e_file_estranei_ignorati(tmp_path: Path, pki: tuple[Node, Node, Node]) -> None:
    root, _, _ = pki
    (info,) = import_anchors(write_pem(tmp_path / "ca.pem", root))
    (truststore.trust_directory() / "appunti.txt").write_text("non è un'ancora")
    (truststore.trust_directory() / "rotto.pem").write_text("nome non valido")
    assert len(list_anchors()) == 1
    assert remove_anchor(info.sha256) is True
    assert remove_anchor(info.sha256) is False
    assert remove_anchor("non è un'impronta") is False
    assert list_anchors() == ()


def test_l_archivio_contiene_solo_parte_pubblica(
    tmp_path: Path, pki: tuple[Node, Node, Node]
) -> None:
    root, _, _ = pki
    import_anchors(write_pem(tmp_path / "ca.pem", root))
    content = truststore.list_anchor_files()[0].read_text()
    assert "PRIVATE KEY" not in content and content.startswith("-----BEGIN CERTIFICATE-----")


def test_archivio_rovinato_non_ferma_le_verifiche(
    tmp_path: Path, pki: tuple[Node, Node, Node]
) -> None:
    root, inter, end = pki
    import_anchors(write_pem(tmp_path / "ca.pem", root))
    bad = truststore.trust_directory() / ("0" * 64 + ".pem")
    bad.write_bytes(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    report = validate_certificate(der(end), [der(inter)], at=NOW)
    assert report.status is PathStatus.VALID


# --- servizio ---


def test_validazione_con_le_ancore_dell_archivio(
    tmp_path: Path, pki: tuple[Node, Node, Node]
) -> None:
    root, inter, end = pki
    assert validate_certificate(der(end), [der(inter)], at=NOW).status is PathStatus.NO_ANCHOR
    import_anchors(write_pem(tmp_path / "ca.pem", root))
    report = validate_certificate(der(end), [der(inter)], at=NOW)
    assert report.status is PathStatus.VALID and len(report.links) == 3
    # l'archivio si può ignorare per una singola verifica
    assert (
        validate_certificate(der(end), [der(inter)], at=NOW, use_store=False).status
        is PathStatus.NO_ANCHOR
    )


def test_validazione_con_file_scelti_per_la_sola_verifica(
    tmp_path: Path, pki: tuple[Node, Node, Node]
) -> None:
    root, inter, end = pki
    ca_file = write_pem(tmp_path / "radice.pem", root)
    report = validate_certificate(der(end), [der(inter)], [ca_file], NOW)
    assert report.status is PathStatus.VALID
    assert list_anchors() == ()  # niente è stato memorizzato
    junk = tmp_path / "junk.pem"
    junk.write_bytes(b"niente")
    with pytest.raises(FormatNotRecognizedError):
        validate_certificate(der(end), [der(inter)], [junk], NOW)


def test_data_di_verifica_e_intermedie_dal_file(
    tmp_path: Path, pki: tuple[Node, Node, Node]
) -> None:
    root, inter, end = pki
    ca_file = write_pem(tmp_path / "radice.pem", root)
    later = NOW + timedelta(days=500)
    assert (
        validate_certificate(der(end), [der(inter)], [ca_file], later).status is PathStatus.INVALID
    )
    assert validate_certificate(der(end), [], [ca_file], NOW).status is PathStatus.NO_ANCHOR


def test_rapporto_in_testo(tmp_path: Path, pki: tuple[Node, Node, Node]) -> None:
    root, inter, end = pki
    expired = leaf(inter, not_after=NOW - timedelta(days=1))
    ca_file = write_pem(tmp_path / "radice.pem", root)
    report = validate_certificate(der(expired), [der(inter)], [ca_file], NOW)
    text = path_report_text(report)
    assert text.startswith("Validazione del percorso di certificazione\nEsito: percorso NON valido")
    assert "Data della verifica: 01/06/2026 12:00 UTC" in text
    assert "1. certificato finale: CN=foglia" in text and "3. ancora di fiducia: CN=Radice" in text
    assert "[NON RIUSCITO] Validità alla data della verifica: scaduto il" in text
    assert "Motivi dell'esito negativo:" in text and "Non valutato:" in text
    out = tmp_path / "percorso.txt"
    save_path_report(report, out)
    assert out.read_text(encoding="utf-8") == text
    good = path_report_text(validate_certificate(der(end), [der(inter)], [ca_file], NOW))
    assert "Motivi dell'esito negativo:" not in good and "[ok] Firma" in good


# --- finestre ---


def _open_chain(window: MainWindow, tmp_path: Path, *nodes: Node) -> None:
    path = write_pem(tmp_path / "catena.pem", *nodes)
    window.open_path(path)


def test_le_voci_di_menu_dipendono_dal_file(
    qapp: QApplication, tmp_path: Path, pki: tuple[Node, Node, Node]
) -> None:
    root, inter, end = pki
    window = MainWindow()
    assert not window._path_action.isEnabled()
    _open_chain(window, tmp_path, end, inter)
    assert window._path_action.isEnabled()
    window.show_downloaded_ocsp(b"\x30\x03\x0a\x01\x06", "r")
    assert not window._path_action.isEnabled()


def test_il_menu_apre_la_finestra_per_il_certificato_selezionato(
    qapp: QApplication,
    tmp_path: Path,
    pki: tuple[Node, Node, Node],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root, inter, end = pki
    window = MainWindow()
    _open_chain(window, tmp_path, end, inter)
    window._chain.setCurrentRow(1)
    seen: list[tuple[int, str]] = []
    monkeypatch.setattr(
        "certool.ui.main_window.run_path_validation",
        lambda parent, result, row, subject: seen.append((row, subject)),
    )
    window._validate_path()
    assert seen == [(1, "Intermedia")]


def test_finestra_delle_opzioni_valida_con_le_intermedie_del_file(
    qapp: QApplication,
    tmp_path: Path,
    pki: tuple[Node, Node, Node],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root, inter, end = pki
    path = write_pem(tmp_path / "catena.pem", end, inter)
    result = inspect_file(path)
    dialog = PathOptionsDialog(MainWindow(), result, 0, "foglia")
    shown: list[PathResultDialog] = []
    monkeypatch.setattr(PathResultDialog, "exec", lambda self: shown.append(self) or 0)
    dialog.when.setDateTime(dialog.when.dateTime())  # la data predefinita è «adesso»
    # il certificato è scaduto/valido rispetto ad adesso: lo si rende certo scegliendo la data
    from PySide6.QtCore import QDateTime

    dialog.when.setDateTime(QDateTime(2026, 6, 1, 12, 0, 0))
    assert dialog.validation_time() == NOW
    dialog._run()  # nessuna ancora: l'esito è «nessuna ancora»
    assert shown[-1].report.status is PathStatus.NO_ANCHOR
    ca_file = write_pem(tmp_path / "radice.pem", root)
    dialog.files.addItem(str(ca_file))
    assert dialog.chosen_files() == [ca_file]
    dialog._run()
    assert dialog.last_report is not None and dialog.last_report.status is PathStatus.VALID
    dialog.use_store.setChecked(False)
    dialog.files.item(0).setSelected(True)
    dialog._remove_file()
    assert dialog.chosen_files() == []
    dialog._run()
    assert dialog.last_report.status is PathStatus.NO_ANCHOR


def test_finestra_delle_opzioni_usa_le_ancore_importate(
    qapp: QApplication,
    tmp_path: Path,
    pki: tuple[Node, Node, Node],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root, inter, end = pki
    import_anchors(write_pem(tmp_path / "radice.pem", root))
    result = inspect_file(write_pem(tmp_path / "catena.pem", end, inter))
    dialog = PathOptionsDialog(MainWindow(), result, 0, "foglia")
    assert "(1)" in dialog.use_store.text()
    monkeypatch.setattr(PathResultDialog, "exec", lambda self: 0)
    from PySide6.QtCore import QDateTime

    dialog.when.setDateTime(QDateTime(2026, 6, 1, 12, 0, 0))
    dialog._run()
    assert dialog.last_report is not None and dialog.last_report.status is PathStatus.VALID


def test_finestra_dell_esito(
    qapp: QApplication,
    tmp_path: Path,
    pki: tuple[Node, Node, Node],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root, inter, _ = pki
    expired = leaf(inter, not_after=NOW - timedelta(days=1))
    report = validate_certificate(
        der(expired), [der(inter)], [write_pem(tmp_path / "r.pem", root)], NOW
    )
    dialog = PathResultDialog(MainWindow(), report, "foglia")
    assert dialog.verdict.text() == "Percorso NON valido"
    assert dialog.tree.topLevelItemCount() == 3
    leaf_item = dialog.tree.topLevelItem(0)
    assert leaf_item is not None and leaf_item.text(0).startswith(
        "1. certificato finale: CN=foglia"
    )
    texts = [
        (leaf_item.child(i).text(0), leaf_item.child(i).text(1))
        for i in range(leaf_item.childCount())
    ]
    assert ("Validità alla data della verifica", "✘ non riuscito") in texts
    failed_item = next(
        leaf_item.child(i)
        for i in range(leaf_item.childCount())
        if leaf_item.child(i).text(1).startswith("✘")
    )
    assert failed_item.background(0).color().alpha() > 0
    out = tmp_path / "r.txt"
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out), ""))
    )
    dialog._save()
    assert out.read_text(encoding="utf-8").startswith("Validazione del percorso")
    seen: list[str] = []
    monkeypatch.setattr(
        QFileDialog,
        "getSaveFileName",
        staticmethod(lambda *a, **k: (str(tmp_path / "no" / "x.txt"), "")),
    )
    monkeypatch.setattr(QMessageBox, "warning", lambda parent, title, text: seen.append(title))
    dialog._save()
    assert seen == ["Impossibile salvare"]


def test_finestra_dell_esito_valido_e_senza_ancora(
    qapp: QApplication, tmp_path: Path, pki: tuple[Node, Node, Node]
) -> None:
    root, inter, end = pki
    good = validate_certificate(der(end), [der(inter)], [write_pem(tmp_path / "r.pem", root)], NOW)
    assert PathResultDialog(MainWindow(), good, "x").verdict.text() == "Percorso valido"
    none = validate_certificate(der(end), [der(inter)], [], NOW)
    assert PathResultDialog(MainWindow(), none, "x").verdict.text().startswith("Nessuna ancora")
    assert State.OK.value == "ok"


def test_finestra_delle_ancore(
    qapp: QApplication,
    tmp_path: Path,
    pki: tuple[Node, Node, Node],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root, inter, end = pki
    dialog = TrustDialog(MainWindow())
    assert dialog.table.rowCount() == 0
    messages: list[tuple[str, str]] = []
    monkeypatch.setattr(QMessageBox, "warning", lambda p, t, x: messages.append((t, x)))
    monkeypatch.setattr(QMessageBox, "information", lambda p, t, x: messages.append((t, x)))
    ca_file = write_pem(tmp_path / "radice.pem", root)
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(ca_file), ""))
    )
    dialog._import()
    assert dialog.anchor_subjects() == ["CN=Radice"] and dialog.table.rowCount() == 1
    assert dialog.table.item(0, 2).text() == "sì" and dialog.table.item(0, 3).text() == "sì"
    dialog._import()  # già presente
    assert messages[-1][0] == "Ancore di fiducia" and "già tutte" in messages[-1][1]
    foglia = write_pem(tmp_path / "foglia.pem", end)
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(foglia), ""))
    )
    dialog._import()
    assert "non è una CA" in messages[-1][1] and dialog.table.rowCount() == 2
    junk = tmp_path / "x.pem"
    junk.write_bytes(b"niente")
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(junk), ""))
    )
    dialog._import()
    assert messages[-1][0] == "Impossibile importare"
    dialog.table.selectRow(0)
    monkeypatch.setattr(
        QMessageBox, "question", staticmethod(lambda *a, **k: QMessageBox.StandardButton.No)
    )
    dialog._remove()
    assert dialog.table.rowCount() == 2
    monkeypatch.setattr(
        QMessageBox, "question", staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
    )
    dialog._remove()
    assert dialog.table.rowCount() == 1
    assert (
        datetime.now(UTC).year >= 2026
    )  # il test non dipende dall'orologio, solo la scadenza delle ancore
    assert path_flow.PathOptionsDialog is PathOptionsDialog
    assert isinstance(end.cert, x509.Certificate)
