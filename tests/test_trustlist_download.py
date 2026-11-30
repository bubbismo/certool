"""Scarico delle liste di fiducia UE: piano, esecuzione con rete simulata e finestre."""

import os
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication, QDialog  # noqa: E402

from certool.infrastructure.network import NetworkTimeoutError, Response  # noqa: E402
from certool.services import trustlist_download as dl  # noqa: E402
from certool.services.trustlist import import_trust_list_bytes, list_trust_lists  # noqa: E402
from certool.services.trustlist_download import (  # noqa: E402
    LOTL_URL,
    DownloadPlan,
    download_trust_lists,
    plan_download,
)
from certool.ui import trustlist_dialog  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.trustlist_dialog import (  # noqa: E402
    DownloadConsentDialog,
    DownloadResultDialog,
    TrustListDialog,
)
from test_trustlist import identity, make_ca, provider, service, tsl  # noqa: E402

IT_URL = "https://tsl.example.test/it.xml"
ES_URL = "http://tsl.example.test/es.xml"  # non cifrato
DE_URL = "https://tsl.example.test/de.xml"
PDF_URL = "https://tsl.example.test/it.pdf"


def pointer(url: str, territory: str, mime: str = "application/vnd.etsi.tsl+xml") -> str:
    mime_xml = (
        f"<OtherInformation><MimeType xmlns='http://uri.etsi.org/02231/v2/additionaltypes#'>"
        f"{mime}</MimeType></OtherInformation>"
        if mime
        else ""
    )
    return (
        f"<OtherTSLPointer><TSLLocation>{url}</TSLLocation><AdditionalInformation>"
        f"<OtherInformation><SchemeTerritory>{territory}</SchemeTerritory></OtherInformation>"
        f"<OtherInformation><SchemeOperatorName><Name xml:lang='en'>Operatore {territory}"
        f"</Name></SchemeOperatorName></OtherInformation>{mime_xml}"
        "</AdditionalInformation></OtherTSLPointer>"
    )


def lotl(*pointers: str, issued: str = "2026-05-01T00:00:00Z") -> bytes:
    body = "<PointersToOtherTSL>" + "".join(pointers) + "</PointersToOtherTSL>"
    return tsl(territory="EU", pointers=body, issued=issued)


def national(territory: str, issued: str = "2026-05-01T00:00:00Z") -> bytes:
    ca = make_ca(f"CA {territory}")
    return tsl(provider(service(identity(ca))), territory=territory, issued=issued)


class FakeFetch:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, url: str, **kwargs: Any) -> Response:
        self.calls.append((url, kwargs))
        result = self.responses[url]
        if isinstance(result, Exception):
            raise result
        return Response(result, "application/xml", url)

    @property
    def urls(self) -> list[str]:
        return [u for u, _ in self.calls]


STANDARD = lotl(
    pointer(ES_URL, "ES"),
    pointer(IT_URL, "IT"),
    pointer(PDF_URL, "IT", "application/pdf"),
    pointer(DE_URL, "DE"),
    pointer("ldap://x.test/y.xml", "FR"),
    pointer(IT_URL, "IT"),  # doppione
    pointer(LOTL_URL, "EU"),  # la lista principale tra i propri puntatori
)


# --- piano ---


def test_senza_lista_principale_il_piano_e_solo_la_lotl() -> None:
    plan = plan_download()
    assert [(i.url, i.is_lotl) for i in plan.items] == [(LOTL_URL, True)]
    assert not plan.lotl_known and plan.items[0].encrypted
    assert plan.urls == (LOTL_URL,)


def test_con_la_lista_principale_il_piano_elenca_i_paesi(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*a: object, **k: object) -> None:
        raise AssertionError("il piano non deve toccare la rete")

    monkeypatch.setattr("certool.infrastructure.network.fetch", forbidden)
    import_trust_list_bytes(STANDARD)
    plan = plan_download()
    assert plan.lotl_known
    assert [(i.territory, i.url) for i in plan.items] == [
        ("EU", LOTL_URL),
        ("DE", DE_URL),
        ("ES", ES_URL),
        ("IT", IT_URL),
    ]  # niente PDF, niente ldap, niente doppioni, ordine per Paese
    assert [i.encrypted for i in plan.items] == [True, True, False, True]


def test_puntatore_senza_tipo_si_riconosce_dall_estensione() -> None:
    import_trust_list_bytes(
        lotl(pointer("https://x.test/a.xml", "AT", ""), pointer("https://x.test/b.html", "BE", ""))
    )
    assert [i.territory for i in plan_download().items] == ["EU", "AT"]


def test_il_piano_si_puo_restringere() -> None:
    import_trust_list_bytes(STANDARD)
    plan = plan_download().restricted_to([IT_URL])
    assert [i.url for i in plan.items] == [IT_URL] and plan.lotl_known


# --- esecuzione ---


def test_scarica_la_lotl_poi_i_paesi_nell_ordine_del_piano() -> None:
    import_trust_list_bytes(STANDARD)
    plan = plan_download()
    fake = FakeFetch(
        {
            LOTL_URL: STANDARD,
            DE_URL: national("DE"),
            ES_URL: national("ES"),
            IT_URL: national("IT"),
        }
    )
    results = download_trust_lists(plan, fetch=fake)
    assert fake.urls == [LOTL_URL, DE_URL, ES_URL, IT_URL]
    assert all(r.ok for r in results)
    assert sorted(i.territory for i in list_trust_lists()) == ["DE", "ES", "EU", "IT"]
    first_kwargs = fake.calls[0][1]
    assert first_kwargs["max_bytes"] == dl.MAX_LIST_BYTES and first_kwargs["total_timeout"] > 30
    assert "xml" in first_kwargs["accept"]
    assert results[1].info is not None and results[1].info.territory == "DE"


def test_un_errore_non_ferma_gli_altri() -> None:
    import_trust_list_bytes(STANDARD)
    fake = FakeFetch(
        {
            LOTL_URL: STANDARD,
            DE_URL: NetworkTimeoutError("tempo scaduto"),
            ES_URL: b"non e' una lista",
            IT_URL: national("IT"),
        }
    )
    results = download_trust_lists(plan_download(), fetch=fake)
    by_territory = {r.item.territory: r for r in results}
    assert not by_territory["DE"].ok and "tempo scaduto" in by_territory["DE"].message
    assert not by_territory["ES"].ok and "XML" in by_territory["ES"].message
    assert by_territory["IT"].ok and by_territory["EU"].ok
    assert [i.territory for i in list_trust_lists()] == ["EU", "IT"]


def test_una_lista_piu_vecchia_di_quella_presente_non_la_sostituisce() -> None:
    import_trust_list_bytes(national("IT", issued="2026-09-01T00:00:00Z"))
    import_trust_list_bytes(STANDARD)
    fake = FakeFetch(
        {
            LOTL_URL: STANDARD,
            DE_URL: national("DE"),
            ES_URL: national("ES"),
            IT_URL: national("IT", issued="2026-01-01T00:00:00Z"),
        }
    )
    results = download_trust_lists(plan_download(), fetch=fake)
    italy = next(r for r in results if r.item.territory == "IT")
    assert not italy.ok and "più recente" in italy.message


def test_una_nuova_versione_sostituisce_la_vecchia_e_lo_dice() -> None:
    import_trust_list_bytes(national("IT", issued="2026-01-01T00:00:00Z"))
    import_trust_list_bytes(STANDARD)
    fake = FakeFetch(
        {LOTL_URL: STANDARD, DE_URL: national("DE"), ES_URL: national("ES"), IT_URL: national("IT")}
    )
    results = download_trust_lists(plan_download(), fetch=fake)
    italy = next(r for r in results if r.item.territory == "IT")
    assert italy.ok and italy.replaced is not None and "sostituisce" in italy.message


def test_si_contattano_solo_gli_indirizzi_del_piano_anche_se_la_lotl_ne_aggiunge() -> None:
    import_trust_list_bytes(lotl(pointer(IT_URL, "IT")))
    plan = plan_download()
    assert [i.url for i in plan.items] == [LOTL_URL, IT_URL]
    new_lotl = lotl(
        pointer(IT_URL, "IT"),
        pointer("https://nuovo.example.test/pl.xml", "PL"),
        issued="2026-09-01T00:00:00Z",
    )
    fake = FakeFetch(
        {
            LOTL_URL: new_lotl,
            IT_URL: national("IT"),
            "https://nuovo.example.test/pl.xml": national("PL"),
        }
    )
    results = download_trust_lists(plan, fetch=fake)
    assert "https://nuovo.example.test/pl.xml" not in fake.urls  # non confermato dall'utente
    assert len(results) == 2
    # al giro dopo (nuovo consenso) il nuovo indirizzo compare nel piano
    assert "https://nuovo.example.test/pl.xml" in plan_download().urls


def test_un_indirizzo_non_presente_nella_lista_principale_non_si_contatta() -> None:
    forged = DownloadPlan(
        (dl.DownloadItem("https://evil.example.test/x.xml", "XX", "Falso"),), False
    )
    fake = FakeFetch({})
    results = download_trust_lists(forged, fetch=fake)
    assert fake.calls == [] and not results[0].ok
    assert "non contattato" in results[0].message
    # nemmeno se la lista principale c'è ma non lo elenca
    import_trust_list_bytes(STANDARD)
    assert download_trust_lists(forged, fetch=fake)[0].ok is False and fake.calls == []


def test_la_lotl_e_sempre_e_solo_l_indirizzo_fisso() -> None:
    assert LOTL_URL == "https://ec.europa.eu/tools/lotl/eu-lotl.xml"
    fake = FakeFetch({LOTL_URL: STANDARD})
    results = download_trust_lists(plan_download(), fetch=fake)
    assert fake.urls == [LOTL_URL] and results[0].ok and results[0].info is not None
    assert results[0].info.is_list_of_lists


# --- interfaccia ---


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def test_il_consenso_elenca_gli_indirizzi_e_di_predefinito_annulla(qapp: QApplication) -> None:
    import_trust_list_bytes(STANDARD)
    dialog = DownloadConsentDialog(MainWindow(), plan_download())
    texts = [dialog.listing.item(i).text() for i in range(dialog.listing.count())]
    assert len(texts) == 4 and LOTL_URL in texts[0] and "NON cifrato" in texts[2]
    assert (
        dialog.cancel.isDefault() and not dialog.contact.isDefault() and dialog.contact.isEnabled()
    )
    assert set(dialog.selected_urls()) == {LOTL_URL, DE_URL, ES_URL, IT_URL}
    dialog.listing.item(2).setCheckState(Qt.CheckState.Unchecked)  # ES
    assert ES_URL not in dialog.chosen_plan().urls
    for i in range(dialog.listing.count()):
        dialog.listing.item(i).setCheckState(Qt.CheckState.Unchecked)
    assert not dialog.contact.isEnabled() and dialog.selected_urls() == []


def test_con_la_sola_lotl_il_testo_spiega_il_secondo_passo(qapp: QApplication) -> None:
    from PySide6.QtWidgets import QLabel

    dialog = DownloadConsentDialog(MainWindow(), plan_download())
    assert any("nuova conferma" in label.text() for label in dialog.findChildren(QLabel))
    assert any(
        "firma XML delle liste scaricate non viene verificata" in label.text()
        for label in dialog.findChildren(QLabel)
    )


def test_annulla_non_contatta_la_rete(qapp: QApplication, monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(plan: object) -> None:
        raise AssertionError("nessuna richiesta senza consenso")

    monkeypatch.setattr(trustlist_dialog, "download_trust_lists", forbidden)
    monkeypatch.setattr(DownloadConsentDialog, "exec", lambda self: QDialog.DialogCode.Rejected)
    TrustListDialog(MainWindow())._download()


def test_scarico_in_due_passi_con_due_consensi(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeFetch(
        {LOTL_URL: STANDARD, DE_URL: national("DE"), ES_URL: national("ES"), IT_URL: national("IT")}
    )
    monkeypatch.setattr(
        trustlist_dialog,
        "download_trust_lists",
        lambda plan: download_trust_lists(plan, fetch=fake),
    )
    consents: list[list[str]] = []

    def accept(self: DownloadConsentDialog) -> QDialog.DialogCode:
        consents.append(list(self._plan.urls))
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(DownloadConsentDialog, "exec", accept)
    shown: list[DownloadResultDialog] = []
    monkeypatch.setattr(DownloadResultDialog, "exec", lambda self: shown.append(self) or 0)
    dialog = TrustListDialog(MainWindow())
    dialog._download()
    assert consents[0] == [LOTL_URL]  # primo consenso: solo la lista principale
    assert consents[1] == [LOTL_URL, DE_URL, ES_URL, IT_URL]  # secondo: i Paesi, appena noti
    assert fake.urls == [LOTL_URL, LOTL_URL, DE_URL, ES_URL, IT_URL]
    assert len(shown) == 2 and shown[0].summary.text() == "1 liste su 1 scaricate e importate."
    assert shown[1].summary.text() == "4 liste su 4 scaricate e importate."
    assert dialog.territories() == ["DE", "ES", "EU", "IT"]


def test_se_il_primo_scarico_fallisce_non_si_chiede_il_secondo(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeFetch({LOTL_URL: NetworkTimeoutError("irraggiungibile")})
    monkeypatch.setattr(
        trustlist_dialog,
        "download_trust_lists",
        lambda plan: download_trust_lists(plan, fetch=fake),
    )
    consents: list[int] = []
    monkeypatch.setattr(
        DownloadConsentDialog,
        "exec",
        lambda self: consents.append(1) or QDialog.DialogCode.Accepted,
    )
    shown: list[DownloadResultDialog] = []
    monkeypatch.setattr(DownloadResultDialog, "exec", lambda self: shown.append(self) or 0)
    TrustListDialog(MainWindow())._download()
    assert len(consents) == 1 and len(shown) == 1
    assert (
        shown[0].table.item(0, 1).text() == "non riuscito"
        and "irraggiungibile" in shown[0].table.item(0, 2).text()
    )


def test_errore_imprevisto_non_si_nasconde(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(plan: object) -> None:
        raise RuntimeError("difetto del programma")

    monkeypatch.setattr(trustlist_dialog, "download_trust_lists", broken)
    monkeypatch.setattr(DownloadConsentDialog, "exec", lambda self: QDialog.DialogCode.Accepted)
    with pytest.raises(RuntimeError):
        TrustListDialog(MainWindow())._download()


def test_il_pulsante_di_scarico_avverte_della_rete(qapp: QApplication) -> None:
    dialog = TrustListDialog(MainWindow())
    assert "conferma" in dialog.download_button.toolTip()
    assert dialog.download_button.text() == "Scarica dalla rete..."
    assert isinstance(Path("."), Path)
