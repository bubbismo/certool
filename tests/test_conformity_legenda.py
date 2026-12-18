"""Scheda Conformità: l'ID si spiega (tooltip) e rimanda al riferimento normativo."""

import os
from dataclasses import replace
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from PySide6.QtWidgets import QApplication, QTableWidget  # noqa: E402

from certool.core.conformity.model import GROUP_TITLES, Group  # noqa: E402
from certool.ui.conformity_view import id_tooltip, reference_rows  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from test_conformity import make_cert  # noqa: E402

PEM = serialization.Encoding.PEM


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


@pytest.fixture
def view(qapp: QApplication, tmp_path: Path):  # type: ignore[no-untyped-def]
    window = MainWindow()
    path = tmp_path / "c.pem"
    path.write_bytes(make_cert(ku=("digital_signature",)).public_bytes(PEM))
    window.open_path(path)
    window._detail.conformity.filter.setCurrentIndex(8)  # tutti
    return window._detail.conformity


def row_of(view, check_id: str) -> int:  # type: ignore[no-untyped-def]
    return view.shown_ids().index(check_id)


def test_ogni_gruppo_ha_un_nome() -> None:
    assert set(GROUP_TITLES) == set(Group)
    assert all(GROUP_TITLES[g].strip() for g in Group)


def test_il_tooltip_dell_id_spiega_gruppo_controllo_e_norma(view) -> None:  # type: ignore[no-untyped-def]
    row = row_of(view, "C-05")
    finding = view._shown[row]
    tip = view.table.item(row, 0).toolTip()
    assert tip == id_tooltip(finding)
    assert tip.startswith("C-05 · Estensioni standard")
    assert finding.title in tip and "Norma: ETSI EN 319 412" in tip
    assert "riferimento normativo" in tip


def test_l_id_ha_l_aspetto_di_un_collegamento(view) -> None:  # type: ignore[no-untyped-def]
    item = view.table.item(0, 0)
    assert item.font().underline()
    assert not view.table.item(0, 2).font().underline()  # le altre colonne no


def test_la_tabella_dei_riferimenti_ha_titolo_e_requisito(view) -> None:  # type: ignore[no-untyped-def]
    rows = reference_rows(view._shown)
    ids = {r[0] for r in rows}
    assert {f.check_id for f in view._shown} <= ids  # nessun controllo senza riga
    c05 = next(r for r in rows if r[0] == "C-05")
    assert c05[1] == "C · Estensioni standard"
    assert c05[3].startswith("ETSI EN 319 412") and c05[4] and c05[5] != "—"
    assert view.references.rowCount() == len(rows)
    assert [view.references.horizontalHeaderItem(c).text() for c in range(6)][3:5] == [
        "Norma",
        "Titolo della norma",
    ]


def test_nessun_doppione_nei_riferimenti(view) -> None:  # type: ignore[no-untyped-def]
    rows = reference_rows(view._shown + view._shown)  # stessa lista due volte
    assert len(rows) == len(set(rows)) == len(reference_rows(view._shown))


def test_un_controllo_senza_fonti_ha_comunque_una_riga(view) -> None:  # type: ignore[no-untyped-def]
    bare = replace(view._shown[0], sources=())
    rows = reference_rows([bare])
    assert len(rows) == 1 and rows[0][3:] == ("—", "—", "—")


def test_il_clic_sull_id_apre_il_riferimento(view) -> None:  # type: ignore[no-untyped-def]
    row = row_of(view, "C-05")
    assert view.bottom_tabs.currentWidget() is view.details
    view._id_clicked(row, 0)
    assert view.bottom_tabs.currentWidget() is view.references
    selected = view.references.selectionModel().selectedRows()
    assert view.references.item(selected[0].row(), 0).text() == "C-05"


def test_il_clic_su_un_altra_colonna_non_cambia_scheda(view) -> None:  # type: ignore[no-untyped-def]
    view._id_clicked(0, 2)
    assert view.bottom_tabs.currentWidget() is view.details


def test_dai_riferimenti_si_torna_al_controllo(view) -> None:  # type: ignore[no-untyped-def]
    target = next(
        r for r in range(view.references.rowCount()) if view.references.item(r, 0).text() == "C-05"
    )
    view.bottom_tabs.setCurrentWidget(view.references)
    view._reference_clicked(target, 0)
    assert view.bottom_tabs.currentWidget() is view.details
    selected = view.table.selectionModel().selectedRows()
    assert view._shown[selected[0].row()].check_id == "C-05"


def test_il_filtro_aggiorna_anche_i_riferimenti(view) -> None:  # type: ignore[no-untyped-def]
    everything = view.references.rowCount()
    view.filter.setCurrentIndex(2)  # solo non conformi
    assert view.references.rowCount() < everything
    assert {view.references.item(r, 0).text() for r in range(view.references.rowCount())} == set(
        view.shown_ids()
    )


def test_senza_rapporto_non_restano_righe(view) -> None:  # type: ignore[no-untyped-def]
    view.clear()
    assert view.references.rowCount() == 0 and view.table.rowCount() == 0


def test_le_tabelle_non_sono_modificabili(view) -> None:  # type: ignore[no-untyped-def]
    no_edit = QTableWidget.EditTrigger.NoEditTriggers
    assert view.references.editTriggers() == no_edit and view.table.editTriggers() == no_edit
