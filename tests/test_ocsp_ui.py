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
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID  # noqa: E402
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox  # noqa: E402

from certool.core.ocsp import OcspCheck, ResponderRole  # noqa: E402
from certool.core.revocation import RevocationEntry, RevocationStatus  # noqa: E402
from certool.services.inspection import inspect_file  # noqa: E402
from certool.services.revocation import (  # noqa: E402
    CrlOutcome,
    OcspOutcome,
    RevocationMethod,
    UrlAttempt,
)
from certool.ui import revocation_flow  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.revocation_flow import ocsp_rows  # noqa: E402

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
OCSP_URL = "http://ocsp.test"
CRL_URL = "http://crl.test/ca.crl"


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    cn: str, key: Any, issuer_cn: str, issuer_key: Any, ocsp: bool, crl: bool
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(issuer_cn))
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=100))
    )
    if ocsp:
        access = x509.AccessDescription(
            AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(OCSP_URL)
        )
        builder = builder.add_extension(x509.AuthorityInformationAccess([access]), critical=False)
    if crl:
        point = x509.DistributionPoint([x509.UniformResourceIdentifier(CRL_URL)], None, None, None)
        builder = builder.add_extension(x509.CRLDistributionPoints([point]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _p12(tmp_path: Path, *, ocsp: bool, crl: bool, with_ca: bool = True) -> Path:
    ca_key = rsa.generate_private_key(65537, 2048)
    ca = _cert("CA", ca_key, "CA", ca_key, False, False)
    leaf = _cert("Mario Rossi", ec.generate_private_key(ec.SECP256R1()), "CA", ca_key, ocsp, crl)
    path = tmp_path / "c.p12"
    path.write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"x",
            None,
            leaf,
            [ca] if with_ca else None,
            serialization.BestAvailableEncryption(b"pw"),
        )
    )
    return path


def _check(status: RevocationStatus = RevocationStatus.GOOD, **kw: Any) -> OcspCheck:
    defaults: dict[str, Any] = {
        "status": status,
        "entry": None,
        "responder": "CN=CA",
        "responder_role": ResponderRole.ISSUER,
        "produced_at": NOW,
        "this_update": NOW - timedelta(hours=1),
        "next_update": NOW + timedelta(days=1),
        "signature_valid": True,
        "signature_algorithm": "sha256WithRSAEncryption",
        "warnings": (),
    }
    return OcspCheck(**{**defaults, **kw})


def _outcome(status: RevocationStatus = RevocationStatus.GOOD, **kw: Any) -> OcspOutcome:
    return OcspOutcome(OCSP_URL, _check(status, **kw), ())


# --- righe dell'esito ---


def test_righe_per_un_certificato_valido() -> None:
    assert dict(ocsp_rows(_outcome())) == {
        "Risponditore": "CN=CA",
        "Firmata da": "la CA emittente",
        "Risposta prodotta il": "01/06/2026 12:00:00 UTC",
        "Valida dal": "01/06/2026 11:00:00 UTC",
        "Valida fino al": "02/06/2026 12:00:00 UTC",
        "Firma della risposta": "valida ✔ (sha256WithRSAEncryption)",
        "Interrogato": OCSP_URL,
    }


def test_righe_per_un_certificato_revocato() -> None:
    entry = RevocationEntry(
        NOW - timedelta(days=2), "compromissione della chiave", "key_compromise"
    )
    rows = dict(ocsp_rows(_outcome(RevocationStatus.REVOKED, entry=entry)))
    assert rows["Data di revoca"] == "30/05/2026 12:00:00 UTC"
    assert rows["Motivo"] == "compromissione della chiave"


def test_righe_con_risponditore_delegato_e_firma_non_valida() -> None:
    rows = dict(
        ocsp_rows(
            _outcome(
                responder_role=ResponderRole.DELEGATED,
                signature_valid=False,
                next_update=None,
            )
        )
    )
    assert "delegato dalla CA" in rows["Firmata da"]
    assert rows["Valida fino al"] == "non indicato"
    assert rows["Firma della risposta"].startswith("NON valida ✘")


def test_la_finestra_dell_esito_ocsp(qapp: QApplication) -> None:
    outcome = OcspOutcome(
        OCSP_URL,
        _check(
            RevocationStatus.UNKNOWN,
            warnings=("La risposta è SCADUTA: il suo periodo di validità è terminato.",),
        ),
        (UrlAttempt("http://altro.test", "Il server non ha risposto in tempo."),),
    )
    dialog = revocation_flow._ResultDialog(MainWindow(), "Mario Rossi", outcome)
    assert dialog.windowTitle() == "Stato di revoca (OCSP)"
    texts = [label.text() for label in dialog.findChildren(QLabel)]
    assert any("NON DETERMINABILE" in t for t in texts)
    assert any("⚠" in t and "SCADUTA" in t for t in texts)
    assert any("altro.test" in t for t in texts)
    assert any("Risponditore" in t for t in texts)


def test_la_finestra_dell_esito_crl_ha_ancora_il_suo_titolo(qapp: QApplication) -> None:
    from certool.core.revocation import CrlCheck, Freshness

    crl = CrlOutcome(
        CRL_URL,
        CrlCheck(
            RevocationStatus.GOOD,
            None,
            "CN=CA",
            NOW,
            NOW + timedelta(days=1),
            3,
            False,
            True,
            Freshness.FRESH,
            (),
        ),  # fmt: skip
        (),
    )
    dialog = revocation_flow._ResultDialog(MainWindow(), "x", crl)
    assert dialog.windowTitle() == "Stato di revoca (CRL)"


# --- la conferma ---


class _FakeBox(QMessageBox):
    shown_text = ""
    default_text = ""

    def exec(self) -> int:
        type(self).shown_text = self.text()
        type(self).default_text = self.defaultButton().text()
        return 0


def _plan(tmp_path: Path, **kw: Any) -> Any:
    from certool.services.revocation import plan_revocation_check

    return plan_revocation_check(_p12(tmp_path, **kw), "pw", 0)


def test_la_conferma_ocsp_dice_che_il_server_sa_quale_certificato(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(revocation_flow, "QMessageBox", _FakeBox)
    plan = _plan(tmp_path, ocsp=True, crl=True)
    assert revocation_flow._confirm(MainWindow(), plan, RevocationMethod.OCSP) is False
    text = _FakeBox.shown_text
    assert OCSP_URL in text
    assert CRL_URL not in text  # elenca solo gli indirizzi del metodo scelto
    assert "tramite OCSP" in text
    assert "QUALE certificato" in text  # l'avviso di riservatezza più importante
    assert "numero di serie" in text
    assert "chiavi, password" in text
    assert "indirizzo IP" in text
    assert _FakeBox.default_text == "Annulla"


def test_la_conferma_crl_non_parla_di_identificativo(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(revocation_flow, "QMessageBox", _FakeBox)
    plan = _plan(tmp_path, ocsp=True, crl=True)
    revocation_flow._confirm(MainWindow(), plan, RevocationMethod.CRL)
    text = _FakeBox.shown_text
    assert CRL_URL in text
    assert OCSP_URL not in text
    assert "tramite CRL" in text
    assert "QUALE certificato" not in text


# --- il flusso ---


class _Spy:
    def __init__(self) -> None:
        self.messages: list[tuple[str, str]] = []
        self.shown: list[Any] = []
        self.calls: list[str] = []


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> _Spy:
    spy = _Spy()
    monkeypatch.setattr(
        QMessageBox, "information", lambda parent, title, text: spy.messages.append((title, text))
    )
    monkeypatch.setattr(
        QMessageBox, "warning", lambda parent, title, text: spy.messages.append((title, text))
    )
    monkeypatch.setattr(
        revocation_flow,
        "_show_outcome",
        lambda parent, subject, outcome, *rest: spy.shown.append(outcome),
    )

    def fake_ocsp(plan: Any, source: Any, password: Any, index: Any, **kw: Any) -> OcspOutcome:
        spy.calls.append("ocsp")
        return _outcome()

    def fake_crl(*args: Any, **kw: Any) -> None:
        spy.calls.append("crl")
        raise AssertionError("ha scelto OCSP: la CRL non deve partire")

    monkeypatch.setattr(revocation_flow, "check_ocsp", fake_ocsp)
    monkeypatch.setattr(revocation_flow, "check_crl", fake_crl)
    return spy


def test_il_metodo_ocsp_chiama_check_ocsp_dopo_la_conferma(
    qapp: QApplication, tmp_path: Path, spy: _Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    methods: list[Any] = []

    def confirm(parent: Any, plan: Any, method: Any = None) -> bool:
        methods.append(method)
        return True

    monkeypatch.setattr(revocation_flow, "_confirm", confirm)
    path = _p12(tmp_path, ocsp=True, crl=True)
    revocation_flow.run_revocation_check(MainWindow(), path, "pw", 0, RevocationMethod.OCSP)
    assert methods == [RevocationMethod.OCSP]
    assert spy.calls == ["ocsp"]
    assert isinstance(spy.shown[0], OcspOutcome)


def test_senza_conferma_l_ocsp_non_parte(
    qapp: QApplication, tmp_path: Path, spy: _Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(revocation_flow, "_confirm", lambda parent, plan, method=None: False)
    path = _p12(tmp_path, ocsp=True, crl=True)
    revocation_flow.run_revocation_check(MainWindow(), path, "pw", 0, RevocationMethod.OCSP)
    assert spy.calls == []
    assert spy.shown == []


def test_metodo_senza_indirizzi_suggerisce_l_altro_e_non_chiede_la_ca(
    qapp: QApplication, tmp_path: Path, spy: _Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked_ca: list[bool] = []
    monkeypatch.setattr(revocation_flow, "_ask_issuer_file", lambda *a: asked_ca.append(True))
    monkeypatch.setattr(revocation_flow, "_confirm", lambda parent, plan, method=None: True)
    # il certificato ha solo la CRL e manca anche l'emittente: l'OCSP non è possibile
    path = _p12(tmp_path, ocsp=False, crl=True, with_ca=False)
    revocation_flow.run_revocation_check(MainWindow(), path, "pw", 0, RevocationMethod.OCSP)
    assert asked_ca == []  # inutile chiedere la CA per un metodo che non ha indirizzi
    assert spy.calls == []
    assert spy.messages[0][0] == "Verifica non possibile"
    assert "nessun server OCSP" in spy.messages[0][1]
    assert "Puoi provare la verifica con la CRL" in spy.messages[0][1]


def test_emittente_mancante_con_ocsp_chiede_la_ca(
    qapp: QApplication, tmp_path: Path, spy: _Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    ca_key = rsa.generate_private_key(65537, 2048)
    ca = _cert("CA", ca_key, "CA", ca_key, False, False)
    leaf = _cert("Solo", ec.generate_private_key(ec.SECP256R1()), "CA", ca_key, True, False)
    path = tmp_path / "solo.pem"
    path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    ca_file = tmp_path / "ca.cer"
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.DER))
    asked: list[str] = []

    def ask(parent: Any, plan: Any, retry: Any) -> Path:
        asked.append(plan.issuer_name)
        return ca_file

    monkeypatch.setattr(revocation_flow, "_ask_issuer_file", ask)
    monkeypatch.setattr(revocation_flow, "_confirm", lambda parent, plan, method=None: True)
    revocation_flow.run_revocation_check(MainWindow(), path, None, 0, RevocationMethod.OCSP)
    assert asked == ["CN=CA"]
    assert spy.calls == ["ocsp"]


# --- il menu ---


def test_le_due_voci_di_menu(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = MainWindow()
    assert not window._revocation_action.isEnabled()
    assert not window._ocsp_action.isEnabled()
    assert window._revocation_action.text() == "Verifica stato di revoca (CRL)..."
    assert window._ocsp_action.text() == "Verifica stato di revoca (OCSP)..."
    assert "quale certificato" in window._ocsp_action.toolTip()  # avviso già nel suggerimento
    window._show_result(inspect_file(_p12(tmp_path, ocsp=True, crl=True), "pw"))
    assert window._revocation_action.isEnabled()
    assert window._ocsp_action.isEnabled()


def test_ogni_voce_avvia_il_proprio_metodo(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[Any] = []
    monkeypatch.setattr(
        "certool.ui.main_window.run_revocation_check",
        lambda parent, path, password, index, method, **kw: started.append(method),
    )
    path = _p12(tmp_path, ocsp=True, crl=True)
    window = MainWindow()
    window._show_result(inspect_file(path, "pw"))  # abilita le voci
    window._source = (path, "pw")
    window._revocation_action.trigger()
    window._ocsp_action.trigger()
    assert started == [RevocationMethod.CRL, RevocationMethod.OCSP]


def test_con_una_csr_aperta_le_due_voci_sono_disabilitate(
    qapp: QApplication, tmp_path: Path
) -> None:
    key = rsa.generate_private_key(65537, 2048)
    csr = (
        x509.CertificateSigningRequestBuilder().subject_name(_name("R")).sign(key, hashes.SHA256())
    )
    path = tmp_path / "r.csr"
    path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    window = MainWindow()
    window._show_result(inspect_file(_p12(tmp_path, ocsp=True, crl=True), "pw"))
    window.open_path(path)
    assert not window._revocation_action.isEnabled()
    assert not window._ocsp_action.isEnabled()
