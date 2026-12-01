"""Rapporto di qualificazione: unione dei controlli, conclusione, HTML sicuro, finestre."""

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox  # noqa: E402

from certool.core.pathval import PathReport  # noqa: E402
from certool.core.qualification import (  # noqa: E402
    Conclusion,
    CrossCheck,
    Level,
    QualificationReport,
    Section,
    _conclude,
    render_html,
    render_text,
)
from certool.services import trustlist as tl_service  # noqa: E402
from certool.services.errors import CerToolError  # noqa: E402
from certool.services.path_revocation import PathRevocationResult  # noqa: E402
from certool.services.pathvalidation import validate_certificate  # noqa: E402
from certool.services.qualification import assemble_qualification, save_qualification  # noqa: E402
from certool.services.settings import load_settings  # noqa: E402
from certool.services.trustlist import import_trust_list  # noqa: E402
from certool.ui import qualification_flow  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.qualification_flow import (  # noqa: E402
    QualificationOptionsDialog,
    QualificationResultDialog,
)
from test_trustlist import Ca, identity, make_ca, make_leaf, provider, service, tsl  # noqa: E402

PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER
NOW = datetime(2025, 6, 1, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    tl_service._CACHE.clear()


@pytest.fixture
def ca() -> Ca:
    return make_ca()


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def _path(ca: Ca, tmp_path: Path) -> tuple[bytes, PathReport]:
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(ca.cert.public_bytes(PEM))
    leaf = make_leaf(ca).public_bytes(DER)
    return leaf, validate_certificate(leaf, [], [anchor], NOW, use_store=False)


def test_senza_liste_ne_revoca_il_rapporto_e_non_determinabile(tmp_path: Path, ca: Ca) -> None:
    leaf, path = _path(ca, tmp_path)
    report = assemble_qualification(leaf, [], path, load_settings(), None, NOW)
    assert report.sections[1].level is Level.OK  # percorso valido
    assert report.sections[2].level is Level.MISSING  # nessuna lista importata
    assert report.sections[3].level is Level.MISSING  # revoca non eseguita
    # un certificato di prova non conforme ai profili ETSI: l'esito è negativo, e dice perché
    assert report.conclusion is Conclusion.NEGATIVE
    assert any("Conformità" in r for r in report.reasons)


def test_emittente_qualificato_nelle_liste(tmp_path: Path, ca: Ca) -> None:
    (tmp_path / "it.xml").write_bytes(tsl(provider(service(identity(ca)))))
    import_trust_list(tmp_path / "it.xml")
    leaf, path = _path(ca, tmp_path)
    report = assemble_qualification(leaf, [], path, load_settings(), None, NOW)
    trust = report.sections[2]
    assert trust.level is Level.OK and "qualificato" in trust.summary
    assert report.sections[3].level is Level.MISSING  # revoca non eseguita


def test_percorso_non_raggiunto_non_da_esito_positivo(tmp_path: Path, ca: Ca) -> None:
    leaf = make_leaf(ca).public_bytes(DER)
    anchor = tmp_path / "x.pem"
    anchor.write_bytes(make_ca("Altra CA").cert.public_bytes(PEM))
    path = validate_certificate(leaf, [], [anchor], NOW, use_store=False)
    report = assemble_qualification(leaf, [], path, load_settings(), None, NOW)
    assert report.sections[1].level in (Level.PROBLEM, Level.WARNING)
    assert report.conclusion is not Conclusion.POSITIVE


def test_revoca_inclusa_compare_nel_rapporto(tmp_path: Path, ca: Ca) -> None:
    leaf, path = _path(ca, tmp_path)
    report = assemble_qualification(leaf, [], path, load_settings(), PathRevocationResult(()), NOW)
    assert report.sections[3].level is Level.WARNING  # nessun anello controllato


def _concl(levels: tuple[Level, ...], cross: tuple[CrossCheck, ...] = ()) -> Conclusion:
    sections = tuple(Section(f"Sez {i}", lv, "x") for i, lv in enumerate(levels))
    return _conclude(sections, cross)[0]


def test_conclusione() -> None:
    assert _concl((Level.OK, Level.OK)) is Conclusion.POSITIVE
    assert _concl((Level.OK, Level.PROBLEM)) is Conclusion.NEGATIVE
    assert _concl((Level.WARNING, Level.OK)) is Conclusion.POSITIVE
    assert _concl((Level.OK, Level.MISSING)) is Conclusion.INCOMPLETE
    assert _concl((Level.OK,), (CrossCheck("c", Level.PROBLEM, "d"),)) is Conclusion.NEGATIVE
    # un problema prevale su ciò che manca
    assert _concl((Level.MISSING, Level.PROBLEM)) is Conclusion.NEGATIVE


def test_html_e_testo_proteggono_i_valori_e_dichiarano_i_limiti() -> None:
    hostile = '<script>alert("x")</script>'
    report = QualificationReport(
        hostile,
        NOW,
        NOW,
        (Section(hostile, Level.OK, hostile, (hostile,)),),
        (CrossCheck(hostile, Level.OK, hostile),),
        Conclusion.POSITIVE,
        (hostile,),
    )
    html = render_html(report)
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "http://" not in html and "https://" not in html and "src=" not in html
    text = render_text(report)
    assert "non è una certificazione" in text and "criteri (policy)" in text


def test_salvataggio_html_e_testo(tmp_path: Path, ca: Ca) -> None:
    leaf, path = _path(ca, tmp_path)
    report = assemble_qualification(leaf, [], path, load_settings(), None, NOW)
    save_qualification(report, tmp_path / "r.html")
    save_qualification(report, tmp_path / "r.txt")
    assert (tmp_path / "r.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert "RAPPORTO DI QUALIFICAZIONE" in (tmp_path / "r.txt").read_text(encoding="utf-8")
    with pytest.raises(CerToolError):
        save_qualification(report, tmp_path / "no" / "r.txt")


def _keep(box: list[Any], item: Any) -> int:
    box.append(item)
    return 0


def _chain(tmp_path: Path, ca: Ca) -> Path:
    chain = tmp_path / "catena.pem"
    chain.write_bytes(make_leaf(ca).public_bytes(PEM) + ca.cert.public_bytes(PEM))
    return chain


def test_finestre_e_menu(
    qapp: QApplication, tmp_path: Path, ca: Ca, monkeypatch: pytest.MonkeyPatch
) -> None:
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(ca.cert.public_bytes(PEM))
    window = MainWindow()
    assert not window._qualification_action.isEnabled()
    window.open_path(_chain(tmp_path, ca))
    assert window._qualification_action.isEnabled()
    opened: list[QualificationOptionsDialog] = []
    monkeypatch.setattr(QualificationOptionsDialog, "exec", lambda self: _keep(opened, self))
    window._chain.setCurrentRow(0)
    window._qualification_report()
    dialog = opened[0]
    assert dialog.run_button.text() == "Genera il rapporto"
    assert not dialog.check_revocation.isChecked()
    dialog.use_store.setChecked(False)
    dialog.files.addItem(str(anchor))
    shown: list[QualificationResultDialog] = []
    monkeypatch.setattr(QualificationResultDialog, "exec", lambda self: _keep(shown, self))
    dialog._run()
    result = shown[0]
    assert dialog.last_qualification is result.report
    assert "RAPPORTO DI QUALIFICAZIONE" in result.text.toPlainText()
    target = tmp_path / "out.html"
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(target), ""))
    )
    result._save()
    assert target.exists()
    warned: list[str] = []
    monkeypatch.setattr(QMessageBox, "warning", lambda p, t, x: warned.append(t))
    bad = tmp_path / "no" / "x.txt"
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(bad), ""))
    )
    result._save()
    assert warned == ["Impossibile salvare"]


def test_revoca_negata_non_produce_rapporto(
    qapp: QApplication, tmp_path: Path, ca: Ca, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = MainWindow()
    window.open_path(_chain(tmp_path, ca))
    assert window._result is not None
    dialog = QualificationOptionsDialog(window, window._result, 0, "x")
    dialog.check_revocation.setChecked(True)
    dialog.use_store.setChecked(False)
    dialog.files.addItem(str(tmp_path / "catena.pem"))
    monkeypatch.setattr(qualification_flow, "ask_path_revocation", lambda p, r: None)
    shown: list[object] = []
    monkeypatch.setattr(QualificationResultDialog, "exec", lambda self: _keep(shown, self))
    dialog._run()
    assert shown == [] and dialog.last_qualification is None


def _hit(*, then: bool, purposes: tuple[str, ...] = ()) -> Any:
    from types import SimpleNamespace

    service_ = SimpleNamespace(purposes=lambda: purposes)
    return SimpleNamespace(qualified_at_issuance=then, service=service_)


def _cross(qualified: bool, hits: tuple[Any, ...], subject: Any = None) -> list[CrossCheck]:
    from types import SimpleNamespace

    from certool.core.conformity.model import SubjectKind
    from certool.core.qualification import _cross_checks

    profile = SimpleNamespace(qualified=qualified, subject=subject or SubjectKind.NATURAL)
    lookup = SimpleNamespace(hits=hits, lists_used=1)
    return list(_cross_checks(SimpleNamespace(profile=profile), lookup))  # type: ignore[arg-type]


def test_controlli_incrociati() -> None:
    ok = _cross(True, (_hit(then=True, purposes=("firme elettroniche qualificate",)),))
    assert [c.level for c in ok] == [Level.OK, Level.OK]
    # dichiara QcCompliance ma l'emittente non era qualificato: problema
    assert _cross(True, (_hit(then=False),))[0].level is Level.PROBLEM
    # emittente qualificato ma certificato senza QcCompliance: avviso
    assert _cross(False, (_hit(then=True),))[0].level is Level.WARNING
    # persona fisica ma il servizio copre solo sigilli: avviso
    wrong = _cross(True, (_hit(then=True, purposes=("sigilli elettronici qualificati",)),))
    assert wrong[1].level is Level.WARNING
    # nessuna lista: non eseguito
    from types import SimpleNamespace

    from certool.core.qualification import _cross_checks

    none = _cross_checks(SimpleNamespace(profile=None), None)  # type: ignore[arg-type]
    assert none[0].level is Level.MISSING


def test_ancore_dalle_liste_di_fiducia(tmp_path: Path, ca: Ca) -> None:
    from certool.core.pathval import PathStatus
    from certool.services.trustlist import service_certificates

    leaf = make_leaf(ca).public_bytes(DER)
    assert service_certificates(NOW) == ()
    without = validate_certificate(leaf, [], [], NOW, use_store=False, use_trust_lists=True)
    assert without.status is PathStatus.NO_ANCHOR
    (tmp_path / "it.xml").write_bytes(tsl(provider(service(identity(ca)))))
    import_trust_list(tmp_path / "it.xml")
    assert len(service_certificates(NOW)) == 1
    off = validate_certificate(leaf, [], [], NOW, use_store=False)
    assert off.status is PathStatus.NO_ANCHOR  # senza la spunta le liste non contano
    on = validate_certificate(leaf, [], [], NOW, use_store=False, use_trust_lists=True)
    assert on.status is PathStatus.VALID
    assert any("liste di fiducia UE" in n and "non è verificata" in n for n in on.notes)


def test_servizio_ritirato_non_e_un_ancora(tmp_path: Path, ca: Ca) -> None:
    from certool.services.trustlist import service_certificates
    from test_trustlist import WITHDRAWN

    (tmp_path / "it.xml").write_bytes(tsl(provider(service(identity(ca), status=WITHDRAWN))))
    import_trust_list(tmp_path / "it.xml")
    assert service_certificates(NOW) == ()


def test_finestra_offre_le_liste(qapp: QApplication, tmp_path: Path, ca: Ca) -> None:
    window = MainWindow()
    window.open_path(_chain(tmp_path, ca))
    assert window._result is not None
    dialog = QualificationOptionsDialog(window, window._result, 0, "x")
    assert not dialog.use_lists.isEnabled()  # nessuna lista importata
    (tmp_path / "it.xml").write_bytes(tsl(provider(service(identity(ca)))))
    import_trust_list(tmp_path / "it.xml")
    dialog = QualificationOptionsDialog(window, window._result, 0, "x")
    assert dialog.use_lists.isEnabled() and "(1 certificati" in dialog.use_lists.text()


def test_confronto_chiavi_non_interpreta_la_chiave(ca: Ca, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regressione: un certificato delle liste con chiave non caricabile non blocca la ricerca."""
    from certool.core import trustlist as core_tl

    leaf = make_leaf(ca)
    expected = leaf.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert core_tl._spki(leaf) == expected  # stessa chiave, stessi byte di prima

    class Unreadable:
        def public_bytes(self, enc: object) -> bytes:
            return leaf.public_bytes(enc)  # type: ignore[arg-type]

        def public_key(self) -> None:
            raise ValueError("Could not deserialize key data")

    assert core_tl._spki(Unreadable()) == expected  # type: ignore[arg-type]


def test_certificato_delle_liste_con_nome_malformato_si_scarta(ca: Ca) -> None:
    """Regressione: «error parsing asn1 value ... location subject» bloccava il rapporto."""
    from certool.core.trustlist import load_service_certificate

    good = make_leaf(ca).public_bytes(DER)
    assert load_service_certificate(good) is not None
    assert b"Mario Rossi" in good
    broken = good.replace(b"Mario Rossi", b"Mario\xff\xfe\xfdssi")
    assert load_service_certificate(broken) is None
    assert load_service_certificate(b"non e un certificato") is None
