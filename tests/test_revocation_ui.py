import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from certool.core.revocation import (  # noqa: E402
    CrlCheck,
    Freshness,
    RevocationEntry,
    RevocationStatus,
)
from certool.infrastructure.network import NetworkTimeoutError  # noqa: E402
from certool.services.revocation import CrlOutcome, RevocationError, UrlAttempt  # noqa: E402
from certool.ui import revocation_flow  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.revocation_flow import crl_rows, status_text  # noqa: E402

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
CRL_URL = "http://crl.test/ca.crl"


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(cn: str, key: Any, issuer_cn: str, issuer_key: Any, urls: bool) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(issuer_cn))
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=100))
    )
    if urls:
        point = x509.DistributionPoint([x509.UniformResourceIdentifier(CRL_URL)], None, None, None)
        builder = builder.add_extension(x509.CRLDistributionPoints([point]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture
def p12_file(tmp_path: Path) -> Path:
    ca_key = rsa.generate_private_key(65537, 2048)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert("CA", ca_key, "CA", ca_key, urls=False)
    leaf = _cert("Mario Rossi", leaf_key, "CA", ca_key, urls=True)
    path = tmp_path / "c.p12"
    path.write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"x", None, leaf, [ca], serialization.BestAvailableEncryption(b"pw")
        )
    )
    return path


def _check(status: RevocationStatus, **kw: Any) -> CrlCheck:
    defaults: dict[str, Any] = {
        "status": status,
        "entry": None,
        "crl_issuer": "CN=CA",
        "this_update": NOW,
        "next_update": NOW + timedelta(days=3),
        "crl_number": 12,
        "is_delta": False,
        "signature_valid": True,
        "freshness": Freshness.FRESH,
        "warnings": (),
    }
    return CrlCheck(**{**defaults, **kw})


def _outcome(status: RevocationStatus = RevocationStatus.GOOD, **kw: Any) -> CrlOutcome:
    return CrlOutcome(CRL_URL, _check(status, **kw), ())


# --- testi ---


def test_testi_di_stato() -> None:
    assert status_text(RevocationStatus.GOOD)[0].startswith("Non risulta revocato")
    assert status_text(RevocationStatus.REVOKED)[0].startswith("REVOCATO")
    assert "SOSPESO" in status_text(RevocationStatus.ON_HOLD)[0]
    assert "NON DETERMINABILE" in status_text(RevocationStatus.UNKNOWN)[0]
    assert status_text(RevocationStatus.REVOKED)[1] == "#d93025"  # rosso
    assert status_text(RevocationStatus.GOOD)[1] == "#1e8e3e"  # verde


def test_righe_per_un_certificato_valido() -> None:
    assert dict(crl_rows(_outcome())) == {
        "CRL emessa da": "CN=CA",
        "Emessa il": "01/06/2026 12:00:00 UTC",
        "Prossimo aggiornamento": "04/06/2026 12:00:00 UTC",
        "Numero della CRL": "12",
        "Tipo": "completa",
        "Firma della CRL": "valida ✔",
        "Scaricata da": CRL_URL,
    }


def test_righe_per_un_certificato_revocato() -> None:
    entry = RevocationEntry(
        NOW - timedelta(days=2),
        "compromissione della chiave",
        "key_compromise",
        NOW - timedelta(days=5),
    )
    rows = dict(crl_rows(_outcome(RevocationStatus.REVOKED, entry=entry)))
    assert rows["Data di revoca"] == "30/05/2026 12:00:00 UTC"
    assert rows["Motivo"] == "compromissione della chiave"
    assert rows["Data di invalidità"] == "27/05/2026 12:00:00 UTC"


def test_righe_con_dati_mancanti_e_crl_delta() -> None:
    rows = dict(
        crl_rows(_outcome(next_update=None, crl_number=None, is_delta=True, signature_valid=False))
    )
    assert rows["Prossimo aggiornamento"] == "non indicato"
    assert rows["Numero della CRL"] == "non indicato"
    assert rows["Tipo"] == "differenziale (delta)"
    assert rows["Firma della CRL"] == "NON valida ✘"
    entry = RevocationEntry(NOW, None, None)
    assert dict(crl_rows(_outcome(RevocationStatus.REVOKED, entry=entry)))["Motivo"] == (
        "non indicato"
    )


# --- il menu ---


def test_voce_di_menu_abilitata_solo_con_un_file_aperto(qapp: QApplication, p12_file: Path) -> None:
    window = MainWindow()
    assert not window._revocation_action.isEnabled()
    window._show_result(
        __import__("certool.services.inspection", fromlist=["x"]).inspect_file(p12_file, "pw")
    )
    assert window._revocation_action.isEnabled()


# --- il flusso: nessuna richiesta senza conferma ---


class _Spy:
    def __init__(self) -> None:
        self.shown: list[tuple[str, CrlOutcome]] = []
        self.messages: list[tuple[str, str]] = []
        self.confirmations: list[Any] = []
        self.requests = 0


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> _Spy:
    spy = _Spy()
    monkeypatch.setattr(
        revocation_flow,
        "_show_outcome",
        lambda parent, subject, outcome: spy.shown.append((subject, outcome)),
    )
    monkeypatch.setattr(
        QMessageBox,
        "warning",
        lambda parent, title, text: spy.messages.append((title, text)),
    )
    monkeypatch.setattr(
        QMessageBox,
        "information",
        lambda parent, title, text: spy.messages.append((title, text)),
    )
    return spy


def _fake_check(spy: _Spy, outcome: CrlOutcome | Exception) -> Any:
    def check(plan: Any, source: Any, password: Any, index: Any) -> CrlOutcome:
        spy.requests += 1
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    return check


def test_senza_conferma_non_parte_nessuna_richiesta(
    qapp: QApplication, p12_file: Path, spy: _Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(revocation_flow, "_confirm", lambda parent, plan: False)
    monkeypatch.setattr(revocation_flow, "check_crl", _fake_check(spy, _outcome()))
    revocation_flow.run_revocation_check(MainWindow(), p12_file, "pw", 0)
    assert spy.requests == 0
    assert spy.shown == []


def test_con_conferma_la_richiesta_parte_e_si_mostra_l_esito(
    qapp: QApplication, p12_file: Path, spy: _Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    confirmed_plans: list[Any] = []

    def confirm(parent: Any, plan: Any) -> bool:
        confirmed_plans.append(plan)
        return True

    monkeypatch.setattr(revocation_flow, "_confirm", confirm)
    monkeypatch.setattr(revocation_flow, "check_crl", _fake_check(spy, _outcome()))
    revocation_flow.run_revocation_check(MainWindow(), p12_file, "pw", 0)
    assert spy.requests == 1
    assert confirmed_plans[0].crl_urls == (CRL_URL,)  # l'utente ha visto l'URL prima
    assert spy.shown[0][0] == "Mario Rossi"
    assert spy.shown[0][1].check.status is RevocationStatus.GOOD


def test_errore_di_rete_viene_spiegato(
    qapp: QApplication, p12_file: Path, spy: _Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    error = RevocationError("Impossibile ottenere una CRL utilizzabile.")
    monkeypatch.setattr(revocation_flow, "_confirm", lambda parent, plan: True)
    monkeypatch.setattr(revocation_flow, "check_crl", _fake_check(spy, error))
    revocation_flow.run_revocation_check(MainWindow(), p12_file, "pw", 0)
    assert spy.messages == [("Verifica non riuscita", "Impossibile ottenere una CRL utilizzabile.")]
    assert spy.shown == []


def test_errore_imprevisto_non_viene_inghiottito(
    qapp: QApplication, p12_file: Path, spy: _Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(revocation_flow, "_confirm", lambda parent, plan: True)
    monkeypatch.setattr(revocation_flow, "check_crl", _fake_check(spy, RuntimeError("bug")))
    with pytest.raises(RuntimeError, match="bug"):
        revocation_flow.run_revocation_check(MainWindow(), p12_file, "pw", 0)


def test_certificato_senza_url_o_senza_emittente_non_chiede_conferma(
    qapp: QApplication, tmp_path: Path, spy: _Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    ca_key = rsa.generate_private_key(65537, 2048)
    cert = _cert("Solo", key, "CA", ca_key, urls=True)  # emittente assente dal file
    path = tmp_path / "solo.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    asked: list[bool] = []
    monkeypatch.setattr(
        revocation_flow, "_confirm", lambda parent, plan: asked.append(True) or True
    )
    revocation_flow.run_revocation_check(MainWindow(), path, None, 0)
    assert asked == []
    assert spy.messages[0][0] == "Verifica non possibile"
    assert "emittente" in spy.messages[0][1]


def test_il_testo_di_conferma_elenca_gli_url_e_dice_cosa_non_viene_inviato(
    qapp: QApplication, p12_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from certool.services.revocation import plan_revocation_check

    captured: dict[str, Any] = {}

    class FakeBox(QMessageBox):
        def exec(self) -> int:
            captured["text"] = self.text()
            captured["default"] = self.defaultButton().text()
            return 0

    monkeypatch.setattr(revocation_flow, "QMessageBox", FakeBox)
    plan = plan_revocation_check(p12_file, "pw", 0)
    assert revocation_flow._confirm(MainWindow(), plan) is False  # nessun clic = nessuna conferma
    text = captured["text"]
    assert CRL_URL in text
    assert "Mario Rossi" in text
    assert "Non viene inviato nessun dato del certificato" in text
    assert "indirizzo IP" in text
    assert captured["default"] == "Annulla"


# --- la finestra dell'esito ---


def test_finestra_dell_esito_mostra_stato_e_avvisi(qapp: QApplication) -> None:
    from PySide6.QtWidgets import QLabel

    outcome = CrlOutcome(
        CRL_URL,
        _check(
            RevocationStatus.UNKNOWN,
            freshness=Freshness.EXPIRED,
            warnings=("La CRL è SCADUTA: il prossimo aggiornamento era previsto prima di adesso.",),
        ),
        (UrlAttempt("http://altro.test/x.crl", str(NetworkTimeoutError("lento"))),),
    )
    dialog = revocation_flow._ResultDialog(MainWindow(), "Mario Rossi", outcome)
    texts = [label.text() for label in dialog.findChildren(QLabel)]
    assert any("NON DETERMINABILE" in t for t in texts)
    assert any("⚠" in t and "SCADUTA" in t for t in texts)
    assert any("altro.test" in t for t in texts)
