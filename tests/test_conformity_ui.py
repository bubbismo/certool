"""Verifica di conformità: servizio, impostazioni e scheda nella finestra."""

import json
import os
from dataclasses import replace
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox  # noqa: E402

from certool.core.conformity import CATALOG, EditionBasis, SubjectKind, Verdict  # noqa: E402
from certool.infrastructure.settings import Settings, load_settings, save_settings  # noqa: E402
from certool.services.conformity import (  # noqa: E402
    config_from_settings,
    evaluate_certificate,
    format_policy_map,
    parse_policy_map,
    report_text,
    save_report,
)
from certool.services.inspection import inspect_bytes  # noqa: E402
from certool.ui.conformity_options import ConformityOptionsDialog  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from test_conformity import (  # noqa: E402
    ESI4,
    GOOD_QC,
    NOW,
    QCP_N,
    TSP_POLICY,
    make_cert,
    stmt,
)

PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def _open(window: MainWindow, tmp_path: Path, cert_pem: bytes, name: str = "c.pem") -> None:
    path = tmp_path / name
    path.write_bytes(cert_pem)
    window.open_path(path)


# --- impostazioni ---


def test_impostazioni_predefinite_e_configurazione() -> None:
    config = config_from_settings(Settings())
    assert config.edition_basis is EditionBasis.REGULATION
    assert config.expected_qualified and config.ca_supports_crl and config.ca_supports_ocsp
    assert config.subject_override is None and config.policy_map == ()


def test_impostazioni_si_salvano_e_si_rileggono(tmp_path: Path) -> None:
    settings = Settings(
        etsi_edition="entrambe",
        etsi_subject="legal",
        etsi_expected_qualified=False,
        etsi_ca_crl=False,
        etsi_policy_map={"1.2.3.4": "QCP-l"},
    )
    path = tmp_path / "s.json"
    assert save_settings(settings, path)
    assert load_settings(path) == settings
    config = config_from_settings(settings)
    assert config.edition_basis is EditionBasis.BOTH
    assert config.subject_override is SubjectKind.LEGAL
    assert not config.expected_qualified and not config.ca_supports_crl
    assert config.policy_map == (("1.2.3.4", "QCP-l"),)


def test_valori_non_validi_nel_file_tornano_ai_predefiniti(tmp_path: Path) -> None:
    path = tmp_path / "s.json"
    path.write_text(
        json.dumps(
            {
                "etsi_edition": "qualsiasi",
                "etsi_subject": 5,
                "etsi_expected_qualified": "si",
                "etsi_policy_map": {"1.2.3": "QCP-x", "": "QCP-n", "1.2.4": "QCP-n", "1.2.5": 7},
            }
        ),
        encoding="utf-8",
    )
    loaded = load_settings(path)
    assert loaded.etsi_edition == "regolamento" and loaded.etsi_subject == "auto"
    assert loaded.etsi_expected_qualified is True
    assert loaded.etsi_policy_map == {"1.2.4": "QCP-n"}
    path.write_text(json.dumps({"etsi_policy_map": [1, 2]}), encoding="utf-8")
    assert load_settings(path).etsi_policy_map == {}


def test_mappa_delle_policy() -> None:
    text = "# commento\n\n1.3.6.1.4.1.99999.1.1 = QCP-n-qscd\n 1.2.3 =QCP-l \n"
    assert parse_policy_map(text) == {"1.3.6.1.4.1.99999.1.1": "QCP-n-qscd", "1.2.3": "QCP-l"}
    assert parse_policy_map(format_policy_map({"1.2.3": "QCP-l"})) == {"1.2.3": "QCP-l"}
    for bad, fragment in (
        ("1.2.3", "Riga 1"),
        ("abc = QCP-n", "Riga 1"),
        ("1.2.3 = QCP-x", "classe"),
        ("1.2.3 = QCP-n\n4.5 = nulla", "Riga 2"),
    ):
        with pytest.raises(ValueError, match=fragment):
            parse_policy_map(bad)


# --- servizio ---


def test_servizio_valuta_da_der_e_scrive_il_rapporto(tmp_path: Path) -> None:
    cert = make_cert(ku=("digital_signature",))
    report = evaluate_certificate(cert.public_bytes(DER), config_from_settings(Settings()), NOW)
    assert report.count(Verdict.FAIL) >= 1
    text = report_text(report)
    assert text.startswith("Verifica di conformità ETSI EN 319 412")
    assert (
        "[C-05] NON CONFORME" in text
        and "Norma: ETSI EN 319 412-2 V2.4.1 – Certificate profile for natural persons" in text
    )
    assert "[C-02] CONFORME" in text
    problems = report_text(report, only_problems=True)
    assert "[C-05]" in problems and "[C-02]" not in problems
    out = tmp_path / "rapporto.txt"
    save_report(report, out, only_problems=True)
    assert out.read_text(encoding="utf-8") == problems
    assert evaluate_certificate(cert.public_bytes(DER), config_from_settings(Settings())).findings


def test_il_risultato_dell_ispezione_porta_i_certificati_in_der() -> None:
    cert = make_cert()
    result = inspect_bytes(cert.public_bytes(PEM), "c.pem")
    assert result.cert_der == (cert.public_bytes(DER),)


# --- finestra ---


def test_scheda_conformita_per_un_certificato(qapp: QApplication, tmp_path: Path) -> None:
    window = MainWindow()
    _open(window, tmp_path, make_cert(ku=("digital_signature",)).public_bytes(PEM))
    panel = window._detail
    index = panel.indexOf(panel.conformity)
    assert panel.isTabVisible(index) and panel.tabText(index) == "Conformità"
    view = panel.conformity
    assert "persona fisica" in view.summary.text() and "non conformi" in view.summary.text()
    assert "C-05" in view.shown_ids() and "P-01" in view.shown_ids()
    assert "C-12" not in view.shown_ids()  # non applicabile: nascosto dal filtro predefinito
    view.filter.setCurrentIndex(1)  # solo problemi
    ids = view.shown_ids()
    assert "C-05" in ids and "C-02" not in ids
    view.filter.setCurrentIndex(7)  # non applicabili
    assert "C-12" in view.shown_ids()
    view.filter.setCurrentIndex(8)  # tutti
    assert len(view.shown_ids()) == len(CATALOG)
    view.filter.setCurrentIndex(2)
    view.table.selectRow(0)
    assert "[C-05]" in view.details.toPlainText() and "Base: derivata" in view.details.toPlainText()


def test_la_scheda_sparisce_per_gli_altri_tipi_di_file(qapp: QApplication, tmp_path: Path) -> None:
    window = MainWindow()
    _open(window, tmp_path, make_cert().public_bytes(PEM))
    panel = window._detail
    index = panel.indexOf(panel.conformity)
    assert panel.isTabVisible(index)
    panel.setCurrentIndex(index)
    window.show_downloaded_ocsp(b"\x30\x03\x0a\x01\x06", "r")  # risposta senza successo
    assert not panel.isTabVisible(index)
    assert panel.currentIndex() != index


def test_cambiando_le_opzioni_il_rapporto_si_ricalcola(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert = make_cert(qc=[*GOOD_QC, stmt(ESI4 + "1")])  # QcCompliance ripetuto: E-04 solo ultima ed.
    window = MainWindow()
    _open(window, tmp_path, cert.public_bytes(PEM))
    view = window._detail.conformity
    view.filter.setCurrentIndex(8)
    assert view.shown_ids().count("E-04") == 1
    dialog_settings = replace(window._settings, etsi_edition="entrambe")

    class _Fake:
        class DialogCode:
            Accepted = 1

        def __init__(self, parent: object, settings: Settings) -> None:
            pass

        def exec(self) -> int:
            return 1

        def result_settings(self) -> Settings:
            return dialog_settings

    monkeypatch.setattr("certool.ui.main_window.ConformityOptionsDialog", _Fake)
    window._conformity_options()
    assert window._settings.etsi_edition == "entrambe"
    view = window._detail.conformity
    view.filter.setCurrentIndex(8)
    assert view.shown_ids().count("E-04") == 2  # Regolamento e ultima edizione, affiancate
    assert load_settings().etsi_edition == "entrambe"  # salvato


def test_opzioni_non_valide_restano_nel_dialogo(qapp: QApplication) -> None:
    dialog = ConformityOptionsDialog(MainWindow(), Settings())
    dialog.policy_map.setPlainText("1.2.3 = QCP-x")
    dialog._accept()
    assert dialog.result() == 0 and "classe" in dialog.error.text()
    dialog.policy_map.setPlainText(f"{TSP_POLICY} = QCP-n-qscd")
    dialog.edition.setCurrentIndex(2)
    dialog.subject.setCurrentIndex(1)
    dialog.qualified.setChecked(False)
    dialog.crl.setChecked(False)
    dialog._accept()
    result = dialog.result_settings()
    assert result.etsi_edition == "entrambe" and result.etsi_subject == "natural"
    assert not result.etsi_expected_qualified and not result.etsi_ca_crl and result.etsi_ca_ocsp
    assert result.etsi_policy_map == {TSP_POLICY: "QCP-n-qscd"}


def test_la_mappa_delle_policy_cambia_l_esito(qapp: QApplication, tmp_path: Path) -> None:
    window = MainWindow()
    cert = make_cert(pols=(TSP_POLICY,))
    _open(window, tmp_path, cert.public_bytes(PEM))
    window._settings = replace(window._settings, etsi_policy_map={TSP_POLICY: "QCP-n-qscd"})
    window._show_selected(0)
    report = window._conformity_report(0)
    assert report is not None
    f06 = next(f for f in report.findings if f.check_id == "E-06")
    assert f06.verdict is Verdict.PASS
    assert QCP_N in {QCP_N}  # le costanti di prova restano raggiungibili


def test_salvataggio_del_rapporto_dalla_scheda(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = MainWindow()
    _open(window, tmp_path, make_cert(ku=("digital_signature",)).public_bytes(PEM))
    out = tmp_path / "r.txt"
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out), ""))
    )
    window._detail.conformity._save()
    assert out.read_text(encoding="utf-8").startswith("Verifica di conformità ETSI")
    bad = tmp_path / "manca" / "r.txt"
    seen: list[str] = []
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(bad), ""))
    )
    monkeypatch.setattr(QMessageBox, "warning", lambda parent, title, text: seen.append(title))
    window._detail.conformity._save()
    assert seen == ["Impossibile salvare"]


def test_vecchia_etichetta_interna_nelle_impostazioni_si_riconduce(tmp_path: Path) -> None:
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"etsi_edition": "B04"}), encoding="utf-8")
    assert load_settings(path).etsi_edition == "regolamento"


def test_descrizione_delle_edizioni_e_rapporto_con_i_titoli_estesi() -> None:
    from certool.services.conformity import edition_description

    for edition, expected in (
        ("regolamento", "Reg. di esecuzione (UE) 2025/1943"),
        ("ultima", "ultima edizione ETSI"),
        ("entrambe", "affiancate"),
    ):
        config = config_from_settings(Settings(etsi_edition=edition))
        assert expected in edition_description(config)
    report = evaluate_certificate(
        make_cert().public_bytes(DER), config_from_settings(Settings()), NOW
    )
    text = report_text(report)
    assert "Edizioni: edizioni richiamate dal Reg. di esecuzione (UE) 2025/1943" in text
    assert (
        "Fonte: ETSI EN 319 412-5 – Electronic Signatures and Trust Infrastructures (ESI)" in text
    )
    assert "B04" not in text


def test_ritardo_di_revoca_del_cps_nelle_opzioni(qapp: QApplication, tmp_path: Path) -> None:
    assert config_from_settings(Settings()).cps_max_revocation_delay_hours is None
    assert (
        config_from_settings(Settings(etsi_cps_delay_hours=12.0)).cps_max_revocation_delay_hours
        == 12.0
    )
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"etsi_cps_delay_hours": 12.5}), encoding="utf-8")
    assert load_settings(path).etsi_cps_delay_hours == 12.5
    for bad in ("tanto", -3, 500, True, None):
        path.write_text(json.dumps({"etsi_cps_delay_hours": bad}), encoding="utf-8")
        assert load_settings(path).etsi_cps_delay_hours == 0.0
    dialog = ConformityOptionsDialog(MainWindow(), Settings(etsi_cps_delay_hours=6.0))
    assert dialog.cps_delay.value() == 6.0
    dialog.cps_delay.setValue(0)
    dialog._accept()
    assert dialog.result_settings().etsi_cps_delay_hours == 0.0


def test_filtro_da_verificare_con_evidenze_esterne(qapp: QApplication, tmp_path: Path) -> None:
    from certool.ui.conformity_view import EXTERNAL_FILTER

    window = MainWindow()
    _open(window, tmp_path, make_cert().public_bytes(PEM))
    view = window._detail.conformity
    view.filter.setCurrentIndex(EXTERNAL_FILTER)
    ids = view.shown_ids()
    assert ids and all(i.startswith("I-") for i in ids)
    assert "I-01" in ids and "I-08" not in ids  # I-08 non si applica senza QcIdentMethod
    view.table.selectRow(0)
    assert "Servirebbe" in view.details.toPlainText() or "servirebbe" in view.details.toPlainText()
