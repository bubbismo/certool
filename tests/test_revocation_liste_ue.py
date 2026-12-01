"""Verifica di revoca: la CA si cerca anche nelle liste di fiducia UE importate."""

# ruff: noqa: F811  (le fixture importate da test_revocation_service compaiono come argomenti)

import os
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from certool.core.revocation import RevocationStatus  # noqa: E402
from certool.services import trustlist as tl_service  # noqa: E402
from certool.services import trustlist_signature as sig_service  # noqa: E402
from certool.services.revocation import check_crl, plan_revocation_check  # noqa: E402
from certool.services.trustlist import import_trust_list_bytes  # noqa: E402
from certool.ui import revocation_flow  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.revocation_flow import IssuerChoice  # noqa: E402
from test_revocation_service import (  # noqa: E402
    NOW,
    URL1,
    FakeNetwork,
    _cert,
    _crl_bytes,
    _p12,
    pki,  # noqa: F401 - fixture
)
from test_trustlist import WITHDRAWN, Ca, identity, provider, service, tsl  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_caches() -> None:
    tl_service._CACHE.clear()
    sig_service._CHECKS.clear()


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def import_list(ca: Ca, **service_kw: Any) -> None:
    import_trust_list_bytes(tsl(provider(service(identity(ca), **service_kw)), territory="IT"))


def ca_of(pki: dict[str, Any]) -> Ca:
    return Ca(pki["ca_key"], pki["ca"])


# --- servizio ---


def test_la_ca_si_trova_nelle_liste_solo_se_richiesto(pki: dict[str, Any], tmp_path: Path) -> None:
    import_list(ca_of(pki))
    path = _p12(tmp_path, pki, with_ca=False)
    assert plan_revocation_check(path, "pw", 0).issuer_missing  # di default non si cerca
    plan = plan_revocation_check(path, "pw", 0, use_trust_lists=True)
    assert not plan.issuer_missing and plan.can_check_crl
    assert plan.issuer_origin.startswith("liste di fiducia UE, IT: Esempio QTSP S.p.A.")
    assert "Servizio di prova" in plan.issuer_origin


def test_verifica_completa_con_la_ca_delle_liste(pki: dict[str, Any], tmp_path: Path) -> None:
    import_list(ca_of(pki))
    path = _p12(tmp_path, pki, with_ca=False)
    plan = plan_revocation_check(path, "pw", 0, use_trust_lists=True)
    fake = FakeNetwork({URL1: _crl_bytes(pki["ca_key"], revoked=(77,))})
    outcome = check_crl(plan, path, "pw", 0, use_trust_lists=True, fetch=fake, now=NOW)
    assert outcome.check.status is RevocationStatus.REVOKED
    assert outcome.check.signature_valid  # firma della CRL verificata con la CA delle liste
    assert [call[0] for call in fake.calls] == [URL1]


def test_senza_il_permesso_la_verifica_non_usa_le_liste(
    pki: dict[str, Any], tmp_path: Path
) -> None:
    import_list(ca_of(pki))
    path = _p12(tmp_path, pki, with_ca=False)
    plan = plan_revocation_check(path, "pw", 0, use_trust_lists=True)
    fake = FakeNetwork({URL1: _crl_bytes(pki["ca_key"])})
    from certool.services.revocation import RevocationError

    with pytest.raises(RevocationError, match="non è nel file"):
        check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert fake.calls == []


def test_nome_uguale_ma_chiave_diversa_non_vale(pki: dict[str, Any], tmp_path: Path) -> None:
    other_key = rsa.generate_private_key(65537, 2048)
    impostor = _cert("CA", other_key, "CA", other_key, 1, [])
    import_list(Ca(other_key, impostor))
    plan = plan_revocation_check(_p12(tmp_path, pki, with_ca=False), "pw", 0, use_trust_lists=True)
    assert not plan.can_check_crl  # la firma del certificato non torna con quella chiave
    assert plan.issuer_origin == ""


def test_servizio_non_attivo_all_emissione_non_si_usa(pki: dict[str, Any], tmp_path: Path) -> None:
    import_list(ca_of(pki), status=WITHDRAWN, start="2020-01-01T00:00:00Z")
    plan = plan_revocation_check(_p12(tmp_path, pki, with_ca=False), "pw", 0, use_trust_lists=True)
    assert plan.issuer_missing and not plan.can_check_crl


def test_lista_con_firma_non_verificata_lo_dice(pki: dict[str, Any], tmp_path: Path) -> None:
    import_list(ca_of(pki))
    plan = plan_revocation_check(_p12(tmp_path, pki, with_ca=False), "pw", 0, use_trust_lists=True)
    assert "firma XML della lista non è verificata" in plan.issuer_origin


def test_la_ricerca_nelle_liste_non_usa_la_rete(
    pki: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import_list(ca_of(pki))

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("la ricerca non deve usare la rete")

    monkeypatch.setattr("certool.infrastructure.network.fetch", forbidden)
    plan_revocation_check(_p12(tmp_path, pki, with_ca=False), "pw", 0, use_trust_lists=True)


# --- interfaccia ---


class Spy:
    def __init__(self) -> None:
        self.requests: list[bool] = []  # use_trust_lists di ogni richiesta
        self.file_asked = 0
        self.confirmed_plans: list[Any] = []


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch, pki: dict[str, Any]) -> Spy:
    spy = Spy()

    def check(plan: Any, source: Any, password: Any, index: Any, **kwargs: Any) -> Any:
        spy.requests.append(bool(kwargs.get("use_trust_lists")))
        raise RuntimeError("fine della prova")

    def confirm(parent: Any, plan: Any, method: Any = None) -> bool:
        spy.confirmed_plans.append(plan)
        return True

    def ask_file(*args: Any) -> None:
        spy.file_asked += 1

    monkeypatch.setattr(revocation_flow, "check_crl", check)
    monkeypatch.setattr(revocation_flow, "_confirm", confirm)
    monkeypatch.setattr(revocation_flow, "_ask_issuer_file", ask_file)
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: None)
    return spy


def run_flow(tmp_path: Path, pki: dict[str, Any]) -> None:
    path = _p12(tmp_path, pki, with_ca=False)
    try:
        revocation_flow.run_revocation_check(MainWindow(), path, "pw", 0)
    except RuntimeError as exc:
        assert str(exc) == "fine della prova"  # la richiesta è partita (errore finto)


def test_si_chiede_se_usare_le_liste_e_la_scelta_arriva_alla_verifica(
    qapp: QApplication,
    tmp_path: Path,
    pki: dict[str, Any],
    spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import_list(ca_of(pki))
    asked: list[Any] = []

    def ask(parent: Any, plan: Any) -> IssuerChoice:
        asked.append(plan)
        return IssuerChoice.LISTS

    monkeypatch.setattr(revocation_flow, "_ask_issuer_from_lists", ask)
    run_flow(tmp_path, pki)
    assert "liste di fiducia UE, IT" in asked[0].issuer_origin  # la domanda dice da dove viene
    assert spy.confirmed_plans[0].can_check_crl
    assert spy.requests == [True]  # la verifica usa le liste
    assert spy.file_asked == 0


def test_scegliendo_il_file_si_passa_alla_scelta_del_file(
    qapp: QApplication,
    tmp_path: Path,
    pki: dict[str, Any],
    spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import_list(ca_of(pki))
    monkeypatch.setattr(
        revocation_flow, "_ask_issuer_from_lists", lambda parent, plan: IssuerChoice.FILE
    )
    run_flow(tmp_path, pki)
    assert spy.file_asked == 1 and spy.requests == []


def test_annullando_non_parte_nulla(
    qapp: QApplication,
    tmp_path: Path,
    pki: dict[str, Any],
    spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import_list(ca_of(pki))
    monkeypatch.setattr(
        revocation_flow, "_ask_issuer_from_lists", lambda parent, plan: IssuerChoice.CANCEL
    )
    run_flow(tmp_path, pki)
    assert spy.file_asked == 0 and spy.requests == [] and spy.confirmed_plans == []


def test_senza_liste_o_senza_la_ca_non_si_propone_nulla(
    qapp: QApplication,
    tmp_path: Path,
    pki: dict[str, Any],
    spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def never(parent: Any, plan: Any) -> IssuerChoice:
        raise AssertionError("non c'è nessuna CA da proporre")

    monkeypatch.setattr(revocation_flow, "_ask_issuer_from_lists", never)
    run_flow(tmp_path, pki)  # nessuna lista importata
    assert spy.file_asked == 1
    other = Ca(*_ca_pair("Altra CA"))
    import_list(other)  # liste importate, ma con un'altra CA
    run_flow(tmp_path, pki)
    assert spy.file_asked == 2


def _ca_pair(cn: str) -> tuple[Any, Any]:
    key = rsa.generate_private_key(65537, 2048)
    return key, _cert(cn, key, cn, key, 1, [])


def test_il_consenso_mostra_la_provenienza_della_ca(
    qapp: QApplication, pki: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import_list(ca_of(pki))
    plan = plan_revocation_check(_p12(tmp_path, pki, with_ca=False), "pw", 0, use_trust_lists=True)
    shown: list[str] = []

    class FakeBox:
        class Icon:
            pass

        def __init__(self, parent: Any) -> None:
            pass

        def setIcon(self, *a: Any) -> None: ...  # noqa: N802
        def setWindowTitle(self, *a: Any) -> None: ...  # noqa: N802
        def setText(self, text: str) -> None:  # noqa: N802
            shown.append(text)

        def addButton(self, *a: Any) -> object:  # noqa: N802
            return object()

        def setDefaultButton(self, *a: Any) -> None: ...  # noqa: N802
        def exec(self) -> None: ...
        def clickedButton(self) -> None:  # noqa: N802
            return None

    FakeBox.Icon = QMessageBox.Icon  # type: ignore[misc,assignment]
    FakeBox.ButtonRole = QMessageBox.ButtonRole  # type: ignore[attr-defined]
    monkeypatch.setattr(revocation_flow, "QMessageBox", FakeBox)
    assert revocation_flow._confirm(MainWindow(), plan) is False
    assert "liste di fiducia UE, IT" in shown[0]
