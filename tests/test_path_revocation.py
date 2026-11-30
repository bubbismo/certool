"""Revoca lungo il percorso: piano, esito per anello, un solo consenso."""

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.x509 import ocsp  # noqa: E402
from cryptography.x509.oid import AuthorityInformationAccessOID  # noqa: E402
from PySide6.QtWidgets import (  # noqa: E402
    QApplication,
    QDialog,
    QFileDialog,
    QLabel,
    QMessageBox,
    QPushButton,
)

from certool.core.pathval import PathReport, PathStatus, validate_path  # noqa: E402
from certool.core.revocation import RevocationStatus  # noqa: E402
from certool.infrastructure.network import NetworkTimeoutError, Response  # noqa: E402
from certool.services.path_revocation import (  # noqa: E402
    LinkPlan,
    PathRevocationMode,
    PathRevocationPlan,
    check_path_revocation,
    plan_path_revocation,
    revocation_text,
    save_revocation_text,
)
from certool.ui import path_flow, path_revocation_flow  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.path_flow import PathResultDialog  # noqa: E402
from certool.ui.path_revocation_flow import ConsentDialog, ResultDialog, consent_text  # noqa: E402
from test_pathval import Node, issue, leaf  # noqa: E402

DER = serialization.Encoding.DER
# l'ora di produzione di una risposta OCSP la fissa la libreria: si usa l'ora reale
NOW = datetime.now(UTC).replace(microsecond=0)
OCSP_LEAF, OCSP_INTER = "http://ocsp.leaf.test", "http://ocsp.inter.test"
CRL_LEAF, CRL_INTER = "http://crl.leaf.test/l.crl", "http://crl.inter.test/i.crl"

M, R, A = PathRevocationMode, RevocationStatus, AuthorityInformationAccessOID


def _aia(url: str) -> x509.AuthorityInformationAccess:
    return x509.AuthorityInformationAccess(
        [x509.AccessDescription(A.OCSP, x509.UniformResourceIdentifier(url))]
    )


def _cdp(url: str) -> x509.CRLDistributionPoints:
    return x509.CRLDistributionPoints(
        [x509.DistributionPoint([x509.UniformResourceIdentifier(url)], None, None, None)]
    )


class Pki:
    def __init__(self) -> None:
        self.root = issue(
            "Radice", not_before=NOW - timedelta(days=100), not_after=NOW + timedelta(days=300)
        )
        self.inter = issue(
            "Intermedia",
            self.root,
            not_before=NOW - timedelta(days=50),
            not_after=NOW + timedelta(days=200),
            extra=[(_aia(OCSP_INTER), False), (_cdp(CRL_INTER), False)],
        )
        self.end = leaf(
            self.inter,
            not_before=NOW - timedelta(days=10),
            not_after=NOW + timedelta(days=100),
            extra=[(_aia(OCSP_LEAF), False), (_cdp(CRL_LEAF), False)],
        )

    def report(self) -> PathReport:
        return validate_path(self.end.cert, [self.inter.cert], [self.root.cert], NOW)


def ocsp_answer(
    cert: Node,
    issuer: Node,
    status: ocsp.OCSPCertStatus = ocsp.OCSPCertStatus.GOOD,
    reason: x509.ReasonFlags | None = None,
) -> bytes:
    revoked = status is ocsp.OCSPCertStatus.REVOKED
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=cert.cert,
        issuer=issuer.cert,
        algorithm=hashes.SHA1(),
        cert_status=status,
        this_update=NOW - timedelta(hours=1),
        next_update=NOW + timedelta(days=1),
        revocation_time=NOW - timedelta(days=2) if revoked else None,
        revocation_reason=reason if revoked else None,
    )
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.NAME, issuer.cert)
    return builder.sign(issuer.key, hashes.SHA256()).public_bytes(DER)  # type: ignore[arg-type]


def crl_answer(issuer: Node, revoked: tuple[int, ...] = ()) -> bytes:
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.cert.subject)
        .last_update(NOW - timedelta(hours=1))
        .next_update(NOW + timedelta(days=2))
    )
    for serial in revoked:
        entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(NOW - timedelta(days=1))
            .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False)
            .build()
        )
        builder = builder.add_revoked_certificate(entry)
    return builder.sign(issuer.key, hashes.SHA256()).public_bytes(DER)  # type: ignore[arg-type]


class FakeNetwork:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    def __call__(self, url: str, **kwargs: Any) -> Response:
        self.calls.append(url)
        result = self.responses[url]
        if isinstance(result, Exception):
            raise result
        return Response(result, None, url)


@pytest.fixture(scope="module")
def pki() -> Pki:
    return Pki()


def all_good(pki: Pki) -> dict[str, Any]:
    return {
        OCSP_LEAF: ocsp_answer(pki.end, pki.inter),
        OCSP_INTER: ocsp_answer(pki.inter, pki.root),
        CRL_LEAF: crl_answer(pki.inter),
        CRL_INTER: crl_answer(pki.root),
    }


def run(pki: Pki, responses: dict[str, Any], mode: PathRevocationMode = M.OCSP_THEN_CRL):  # type: ignore[no-untyped-def]
    report = pki.report()
    fake = FakeNetwork(responses)
    result = check_path_revocation(report, plan_path_revocation(report, mode), fetch=fake, now=NOW)
    return result, fake


# --- piano ---


def test_il_piano_elenca_ogni_indirizzo_e_non_usa_la_rete(
    pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*a: object, **k: object) -> None:
        raise AssertionError("il piano non deve toccare la rete")

    monkeypatch.setattr("certool.infrastructure.network.fetch", forbidden)
    plan = plan_path_revocation(pki.report(), M.OCSP_THEN_CRL)
    assert [p.position for p in plan.links] == [0, 1, 2]
    assert [p.subject for p in plan.links] == ["foglia", "Intermedia", "CN=Radice"]
    assert [(p.position, m.value, u) for p, m, u in plan.targets] == [
        (0, "OCSP", OCSP_LEAF),
        (0, "CRL", CRL_LEAF),
        (1, "OCSP", OCSP_INTER),
        (1, "CRL", CRL_INTER),
    ]
    assert plan.can_check and len(plan.distinct_urls) == 4
    anchor = plan.links[2]
    assert anchor.skip_reason is not None and "Ancora di fiducia" in anchor.skip_reason


def test_i_metodi_limitano_gli_indirizzi(pki: Pki) -> None:
    report = pki.report()
    ocsp_only = plan_path_revocation(report, M.OCSP_ONLY)
    assert {m.value for _, m, _ in ocsp_only.targets} == {"OCSP"} and len(ocsp_only.targets) == 2
    crl_only = plan_path_revocation(report, M.CRL_ONLY)
    assert {m.value for _, m, _ in crl_only.targets} == {"CRL"}


def test_certificato_senza_indirizzi_e_ldap_non_contattato() -> None:
    root = issue("Radice")
    ldap_cdp = x509.CRLDistributionPoints(
        [x509.DistributionPoint([x509.UniformResourceIdentifier("ldap://x/y")], None, None, None)]
    )
    end = leaf(root, extra=[(ldap_cdp, False)])
    report = validate_path(end.cert, [], [root.cert], NOW)
    plan = plan_path_revocation(report, M.OCSP_THEN_CRL)
    assert not plan.can_check
    assert plan.links[0].unsupported_urls == ("ldap://x/y",)
    assert plan.links[0].skip_reason is not None and "http/https" in plan.links[0].skip_reason
    assert "non contattati" in consent_text(plan) and "ldap://x/y" in consent_text(plan)


def test_percorso_incompleto_salta_l_ultimo_anello(pki: Pki) -> None:
    report = validate_path(pki.end.cert, [], [pki.root.cert], NOW)  # manca l'intermedia
    assert report.status is PathStatus.NO_ANCHOR
    plan = plan_path_revocation(report, M.OCSP_THEN_CRL)
    assert plan.links[0].skip_reason is not None
    assert "Manca il certificato dell'emittente" in plan.links[0].skip_reason
    assert not plan.can_check


def test_se_il_certificato_e_l_ancora_non_c_e_nulla_da_controllare(pki: Pki) -> None:
    report = validate_path(pki.root.cert, [], [pki.root.cert], NOW)
    plan = plan_path_revocation(report, M.OCSP_THEN_CRL)
    assert not plan.can_check
    result = check_path_revocation(report, plan, fetch=FakeNetwork({}), now=NOW)
    assert result.overall is None and "Nessun anello" in result.summary


# --- esito ---


def test_tutti_buoni_via_ocsp_senza_toccare_la_crl(pki: Pki) -> None:
    result, fake = run(pki, all_good(pki))
    assert [link.status for link in result.checked] == [R.GOOD, R.GOOD]
    assert result.overall is R.GOOD
    assert (
        result.summary
        == "Nessuno dei 2 certificati controllati risulta revocato. (1 anelli non controllati)"
    )
    assert sorted(fake.calls) == sorted([OCSP_LEAF, OCSP_INTER])  # la CRL non serve
    assert result.links[2].skipped is not None  # l'ancora
    first = result.links[0]
    assert first.method is not None and first.method.value == "OCSP" and first.url == OCSP_LEAF
    assert "Non risulta revocato (OCSP" in first.detail


def test_foglia_revocata(pki: Pki) -> None:
    responses = {
        **all_good(pki),
        OCSP_LEAF: ocsp_answer(
            pki.end, pki.inter, ocsp.OCSPCertStatus.REVOKED, x509.ReasonFlags.key_compromise
        ),
    }
    result, _ = run(pki, responses)
    assert result.overall is R.REVOKED and "REVOCATO" in result.summary
    assert result.links[0].status is R.REVOKED and result.links[1].status is R.GOOD
    assert (
        "REVOCATO il" in result.links[0].detail
        and "compromissione della chiave" in result.links[0].detail
    )


def test_intermedia_revocata_anche_se_la_foglia_e_buona(pki: Pki) -> None:
    responses = {
        **all_good(pki),
        OCSP_INTER: ocsp_answer(pki.inter, pki.root, ocsp.OCSPCertStatus.REVOKED),
    }
    result, _ = run(pki, responses)
    assert result.overall is R.REVOKED
    assert result.links[0].status is R.GOOD and result.links[1].status is R.REVOKED


def test_ripiego_sulla_crl_se_l_ocsp_non_risponde(pki: Pki) -> None:
    responses = {**all_good(pki), OCSP_LEAF: NetworkTimeoutError("tempo scaduto")}
    result, fake = run(pki, responses)
    link = result.links[0]
    assert link.status is R.GOOD and link.method is not None and link.method.value == "CRL"
    assert link.url == CRL_LEAF
    assert any("OCSP" in note and "tempo" in note for note in link.notes) or any(
        "OCSP" in n for n in link.notes
    )
    assert fake.calls.index(OCSP_LEAF) < fake.calls.index(CRL_LEAF)


def test_crl_con_il_certificato_revocato_dopo_il_ripiego(pki: Pki) -> None:
    responses = {
        **all_good(pki),
        OCSP_LEAF: NetworkTimeoutError("tempo scaduto"),
        CRL_LEAF: crl_answer(pki.inter, revoked=(pki.end.cert.serial_number,)),
    }
    result, _ = run(pki, responses)
    assert result.links[0].status is R.REVOKED and result.overall is R.REVOKED


def test_ocsp_sconosciuto_ripiega_sulla_crl(pki: Pki) -> None:
    responses = {
        **all_good(pki),
        OCSP_LEAF: ocsp_answer(pki.end, pki.inter, ocsp.OCSPCertStatus.UNKNOWN),
    }
    result, _ = run(pki, responses)
    assert result.links[0].status is R.GOOD and result.links[0].method.value == "CRL"  # type: ignore[union-attr]


def test_solo_ocsp_e_solo_crl(pki: Pki) -> None:
    result, fake = run(pki, all_good(pki), M.CRL_ONLY)
    assert sorted(fake.calls) == sorted([CRL_LEAF, CRL_INTER])
    assert result.overall is R.GOOD
    failing = {**all_good(pki), OCSP_LEAF: NetworkTimeoutError("no")}
    result, fake = run(pki, failing, M.OCSP_ONLY)
    assert CRL_LEAF not in fake.calls
    assert result.links[0].status is None and result.overall is R.UNKNOWN


def test_un_anello_che_fallisce_non_ferma_gli_altri(pki: Pki) -> None:
    broken = NetworkTimeoutError("irraggiungibile")
    responses = {**all_good(pki), OCSP_LEAF: broken, CRL_LEAF: broken}
    result, _ = run(pki, responses)
    assert result.links[0].status is None and "Nessuna risposta" in result.links[0].detail
    assert result.links[1].status is R.GOOD
    assert result.overall is R.UNKNOWN
    assert "non determinabile per 1 anelli su 2" in result.summary
    assert len(result.links[0].notes) == 2  # un errore per ciascun metodo tentato


def test_si_contattano_solo_gli_indirizzi_scritti_nel_certificato(pki: Pki) -> None:
    report = pki.report()
    plan = PathRevocationPlan(
        M.OCSP_THEN_CRL,
        (
            LinkPlan(
                0,
                "foglia",
                (CRL_LEAF, "http://altro.test/x.crl"),
                (OCSP_LEAF, "http://altro.test/ocsp"),
            ),
            LinkPlan(1, "Intermedia", skip_reason="prova"),
            LinkPlan(2, "Radice", skip_reason="ancora"),
        ),
    )
    fake = FakeNetwork(
        {**all_good(pki), "http://altro.test/x.crl": b"", "http://altro.test/ocsp": b""}
    )
    check_path_revocation(report, plan, fetch=fake, now=NOW)
    assert fake.calls == [OCSP_LEAF]
    assert not any("altro.test" in u for u in fake.calls)


def test_testo_dell_esito_e_salvataggio(pki: Pki, tmp_path: Path) -> None:
    result, _ = run(
        pki,
        {
            **all_good(pki),
            OCSP_INTER: ocsp_answer(pki.inter, pki.root, ocsp.OCSPCertStatus.REVOKED),
        },
    )
    text = revocation_text(result, M.OCSP_THEN_CRL)
    assert text.startswith("Verifica della revoca lungo il percorso di certificazione")
    assert "Metodo: OCSP, e la CRL se l'OCSP non dà una risposta utilizzabile" in text
    assert "Anello 2: Intermedia" in text and "REVOCATO" in text
    assert "Non controllato: Ancora di fiducia" in text
    assert "http://" not in text  # niente indirizzi nel file salvato
    out = tmp_path / "r.txt"
    save_revocation_text(result, M.OCSP_THEN_CRL, out)
    assert out.read_text(encoding="utf-8") == text


# --- interfaccia ---


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def test_il_consenso_elenca_tutto_e_di_predefinito_annulla(qapp: QApplication, pki: Pki) -> None:
    dialog = ConsentDialog(MainWindow(), pki.report())
    text = dialog.listing.toPlainText()
    for url in (OCSP_LEAF, CRL_LEAF, OCSP_INTER, CRL_INTER):
        assert url in text
    assert "Anello 3: CN=Radice" in text and "non controllato" in text
    assert dialog.cancel.isDefault() and not dialog.contact.isDefault()
    assert dialog.contact.isEnabled()
    dialog.mode.setCurrentIndex(2)  # solo CRL
    assert (
        OCSP_LEAF not in dialog.listing.toPlainText() and CRL_LEAF in dialog.listing.toPlainText()
    )
    assert dialog.plan().mode is M.CRL_ONLY
    assert any("QUALE certificato" in label.text() for label in dialog.findChildren(QLabel))


def test_senza_indirizzi_il_pulsante_e_disattivato(qapp: QApplication, pki: Pki) -> None:
    report = validate_path(pki.root.cert, [], [pki.root.cert], NOW)
    dialog = ConsentDialog(MainWindow(), report)
    assert not dialog.contact.isEnabled()


def test_annulla_non_contatta_la_rete(
    qapp: QApplication, pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*a: object, **k: object) -> None:
        raise AssertionError("nessuna richiesta senza consenso")

    monkeypatch.setattr(path_revocation_flow, "check_path_revocation", forbidden)
    monkeypatch.setattr(ConsentDialog, "exec", lambda self: QDialog.DialogCode.Rejected)
    path_revocation_flow.run_path_revocation(MainWindow(), pki.report())


def test_con_il_consenso_parte_la_verifica_e_si_vede_l_esito(
    qapp: QApplication, pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeNetwork(
        {**all_good(pki), OCSP_LEAF: ocsp_answer(pki.end, pki.inter, ocsp.OCSPCertStatus.REVOKED)}
    )
    monkeypatch.setattr(
        path_revocation_flow,
        "check_path_revocation",
        lambda report, plan: check_path_revocation(report, plan, fetch=fake, now=NOW),
    )
    monkeypatch.setattr(ConsentDialog, "exec", lambda self: QDialog.DialogCode.Accepted)
    shown: list[ResultDialog] = []
    monkeypatch.setattr(ResultDialog, "exec", lambda self: shown.append(self) or 0)
    path_revocation_flow.run_path_revocation(MainWindow(), pki.report())
    dialog = shown[0]
    assert "REVOCATO" in dialog.summary.text()
    assert dialog.table.rowCount() == 3
    assert (
        dialog.table.item(0, 1).text().startswith("REVOCATO")
        and dialog.table.item(0, 2).text() == "OCSP"
    )
    assert dialog.table.item(2, 1).text() == "non controllato"
    assert dialog.table.item(0, 1).background().color().alpha() > 0
    assert sorted(fake.calls) == sorted([OCSP_LEAF, OCSP_INTER])


def test_errore_di_rete_non_gestito_non_si_nasconde(
    qapp: QApplication, pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(report: object, plan: object) -> None:
        raise RuntimeError("difetto del programma")

    monkeypatch.setattr(path_revocation_flow, "check_path_revocation", broken)
    monkeypatch.setattr(ConsentDialog, "exec", lambda self: QDialog.DialogCode.Accepted)
    with pytest.raises(RuntimeError):
        path_revocation_flow.run_path_revocation(MainWindow(), pki.report())


def test_salvataggio_dall_esito(
    qapp: QApplication, pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, _ = run(pki, all_good(pki))
    dialog = ResultDialog(MainWindow(), result, M.OCSP_THEN_CRL)
    out = tmp_path / "r.txt"
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out), ""))
    )
    dialog._save()
    assert out.read_text(encoding="utf-8").startswith("Verifica della revoca")
    seen: list[str] = []
    monkeypatch.setattr(
        QFileDialog,
        "getSaveFileName",
        staticmethod(lambda *a, **k: (str(tmp_path / "no" / "x.txt"), "")),
    )
    monkeypatch.setattr(QMessageBox, "warning", lambda p, t, x: seen.append(t))
    dialog._save()
    assert seen == ["Impossibile salvare"]


def test_il_rapporto_del_percorso_ha_il_pulsante_della_revoca(
    qapp: QApplication, pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = pki.report()
    dialog = PathResultDialog(MainWindow(), report, "foglia")
    button = next(b for b in dialog.findChildren(QPushButton) if "revoca" in b.text().lower())
    called: list[PathReport] = []
    monkeypatch.setattr(path_flow, "run_path_revocation", lambda parent, rep: called.append(rep))
    button.click()
    assert called == [report]
    assert "conferma" in button.toolTip()
