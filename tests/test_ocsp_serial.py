"""Verifica OCSP con la sola CA e il numero di serie (senza il certificato)."""

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from cryptography.x509 import ocsp  # noqa: E402
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox  # noqa: E402

from certool.core.errors import CerToolError, FormatNotRecognizedError  # noqa: E402
from certool.core.ocsp import build_ocsp_request, build_ocsp_request_for_serial, issuer_hashes  # noqa: E402
from certool.core.revocation import RevocationStatus  # noqa: E402
from certool.infrastructure.network import Response  # noqa: E402
from certool.services import ocsp_serial as service  # noqa: E402
from certool.services import trustlist as tl_service  # noqa: E402
from certool.services import trustlist_signature as sig_service  # noqa: E402
from certool.services.ocsp_serial import (  # noqa: E402
    SerialFormat,
    check_ocsp_serial,
    listed_cas,
    load_ca_file,
    parse_serial,
    plan_serial_check,
)
from certool.services.trustlist import import_trust_list_bytes  # noqa: E402
from certool.ui import ocsp_serial_flow  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402
from certool.ui.ocsp_serial_flow import OcspSerialDialog  # noqa: E402
from test_ocsp_core import NOW, _cert, _response  # noqa: E402
from test_trustlist import Ca, identity, provider, tsl  # noqa: E402
from test_trustlist import service as tl_svc  # noqa: E402

DER, PEM = serialization.Encoding.DER, serialization.Encoding.PEM
URL = "http://ocsp.test/ca"


@pytest.fixture(autouse=True)
def _fresh_caches() -> None:
    tl_service._CACHE.clear()
    sig_service._CHECKS.clear()


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


@pytest.fixture
def ca_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


@pytest.fixture
def ca(ca_key: rsa.RSAPrivateKey) -> x509.Certificate:
    return _cert("CA Prova", ca_key, "CA Prova", ca_key, 1)


def fake_fetch(body: bytes, calls: list[Any] | None = None) -> Any:
    def fetch(url: str, **kwargs: Any) -> Response:
        if calls is not None:
            calls.append((url, kwargs))
        return Response(body, "application/ocsp-response", url)

    return fetch


def response_for(ca_key: Any, ca: x509.Certificate, serial: int, **kw: Any) -> bytes:
    leaf = _cert("Foglia", ec.generate_private_key(ec.SECP256R1()), "CA Prova", ca_key, serial)
    return _response(leaf, ca, ca_key, ca, **kw)


# --- numero di serie ---


@pytest.mark.parametrize(
    ("text", "fmt", "expected"),
    [
        ("255", SerialFormat.AUTO, 255),  # solo cifre: decimale
        ("FF", SerialFormat.AUTO, 255),
        ("0xff", SerialFormat.AUTO, 255),
        ("0A:BC", SerialFormat.AUTO, 0x0ABC),
        ("  ab cd ", SerialFormat.AUTO, 0xABCD),
        ("12:34", SerialFormat.AUTO, 0x1234),  # il due punti indica l'esadecimale
        ("255", SerialFormat.HEX, 0x255),
        ("255", SerialFormat.DECIMAL, 255),
        ("0x10", SerialFormat.HEX, 16),
        ("1" + "0" * 30, SerialFormat.DECIMAL, 10**30),
    ],
)
def test_lettura_del_seriale(text: str, fmt: SerialFormat, expected: int) -> None:
    assert parse_serial(text, fmt) == expected


@pytest.mark.parametrize(
    ("text", "fmt"),
    [
        ("", SerialFormat.AUTO),
        ("0x", SerialFormat.AUTO),
        ("xyz", SerialFormat.AUTO),
        ("12G", SerialFormat.HEX),
        ("1A", SerialFormat.DECIMAL),
        ("0", SerialFormat.AUTO),
        ("-5", SerialFormat.AUTO),
        ("F" * 41, SerialFormat.HEX),  # oltre i 20 byte
    ],
)
def test_seriali_non_validi(text: str, fmt: SerialFormat) -> None:
    with pytest.raises(CerToolError):
        parse_serial(text, fmt)


def test_seriale_esadecimale_a_byte_interi() -> None:
    assert service.serial_hex(0xABC) == "0ABC"
    assert service.serial_hex(255) == "FF"


# --- richiesta ---


def test_la_richiesta_per_seriale_e_identica_a_quella_con_il_certificato(
    ca_key: Any, ca: x509.Certificate
) -> None:
    leaf = _cert("Foglia", ec.generate_private_key(ec.SECP256R1()), "CA Prova", ca_key, 100)
    assert build_ocsp_request_for_serial(100, ca) == build_ocsp_request(leaf, ca)


@pytest.mark.parametrize("algorithm", [hashes.SHA1(), hashes.SHA256()])
@pytest.mark.parametrize("kind", ["rsa", "ec"])
def test_hash_dell_emittente_come_la_libreria(kind: str, algorithm: hashes.HashAlgorithm) -> None:
    key: Any = (
        rsa.generate_private_key(65537, 2048)
        if kind == "rsa"
        else ec.generate_private_key(ec.SECP256R1())
    )
    ca = _cert("CA", key, "CA", key, 1)
    leaf = _cert("L", ec.generate_private_key(ec.SECP256R1()), "CA", key, 5)
    reference = ocsp.OCSPRequestBuilder().add_certificate(leaf, ca, algorithm).build()
    name_hash, key_hash = issuer_hashes(ca, algorithm)
    assert (name_hash, key_hash) == (reference.issuer_name_hash, reference.issuer_key_hash)


def test_la_richiesta_contiene_solo_hash_e_seriale(ca: x509.Certificate) -> None:
    data = build_ocsp_request_for_serial(0xABCDEF, ca)
    request = ocsp.load_der_ocsp_request(data)
    assert request.serial_number == 0xABCDEF
    assert len(request.extensions) == 0
    assert b"CA Prova" not in data
    assert len(data) < 120


def test_seriale_non_positivo_nella_richiesta(ca: x509.Certificate) -> None:
    with pytest.raises(CerToolError):
        build_ocsp_request_for_serial(0, ca)


# --- piano e verifica ---


@pytest.mark.parametrize(
    "url",
    ["", "ldap://x/y", "ftp://x/y", "http://utente:pw@ocsp.test/", "ocsp.test", "http://"],
)
def test_indirizzi_non_ammessi(url: str, ca: x509.Certificate) -> None:
    with pytest.raises(CerToolError, match="Indirizzo del server non valido"):
        plan_serial_check(ca, 5, url)


def test_il_piano_non_usa_la_rete(ca: x509.Certificate, monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("il piano non deve usare la rete")

    monkeypatch.setattr("certool.infrastructure.network.fetch", forbidden)
    plan = plan_serial_check(ca, 0xABC, f"  {URL} ", "file ca.cer")
    assert plan.url == URL
    assert plan.serial_hex == "0ABC" and plan.serial == 0xABC
    assert plan.issuer_subject == "CN=CA Prova"
    assert "0ABC" in plan.subject and "CA Prova" in plan.subject


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (ocsp.OCSPCertStatus.GOOD, RevocationStatus.GOOD),
        (ocsp.OCSPCertStatus.UNKNOWN, RevocationStatus.UNKNOWN),
    ],
)
def test_esiti_per_seriale(
    ca_key: Any, ca: x509.Certificate, status: ocsp.OCSPCertStatus, expected: RevocationStatus
) -> None:
    plan = plan_serial_check(ca, 100, URL)
    body = response_for(ca_key, ca, 100, status=status)
    calls: list[Any] = []
    outcome = check_ocsp_serial(plan, ca, fetch=fake_fetch(body, calls), now=NOW)
    assert outcome.check.status is expected
    assert outcome.check.signature_valid
    assert [c[0] for c in calls] == [URL]  # solo l'indirizzo scritto dall'utente
    assert calls[0][1]["method"] == "POST"
    sent = ocsp.load_der_ocsp_request(calls[0][1]["body"])
    assert sent.serial_number == 100


def test_revocato_con_motivo(ca_key: Any, ca: x509.Certificate) -> None:
    plan = plan_serial_check(ca, 100, URL)
    when = datetime(2026, 5, 1, tzinfo=UTC)
    body = response_for(
        ca_key,
        ca,
        100,
        status=ocsp.OCSPCertStatus.REVOKED,
        revocation_time=when,
        reason=x509.ReasonFlags.key_compromise,
    )
    outcome = check_ocsp_serial(plan, ca, fetch=fake_fetch(body), now=NOW)
    assert outcome.check.status is RevocationStatus.REVOKED
    assert outcome.check.entry is not None and outcome.check.entry.date == when


def test_risposta_per_un_altro_seriale_non_vale(ca_key: Any, ca: x509.Certificate) -> None:
    plan = plan_serial_check(ca, 100, URL)
    body = response_for(ca_key, ca, 101)  # il server risponde per un altro certificato
    outcome = check_ocsp_serial(plan, ca, fetch=fake_fetch(body), now=NOW)
    assert outcome.check.status is RevocationStatus.UNKNOWN
    assert any("altro certificato" in w for w in outcome.check.warnings)


def test_risposta_firmata_da_un_altro_non_vale(ca_key: Any, ca: x509.Certificate) -> None:
    other_key = rsa.generate_private_key(65537, 2048)
    other = _cert("CA Prova", other_key, "CA Prova", other_key, 1)  # stesso nome, altra chiave
    plan = plan_serial_check(ca, 100, URL)
    leaf = _cert("Foglia", ec.generate_private_key(ec.SECP256R1()), "CA Prova", ca_key, 100)
    body = _response(leaf, ca, other_key, other)
    outcome = check_ocsp_serial(plan, ca, fetch=fake_fetch(body), now=NOW)
    assert outcome.check.status is RevocationStatus.UNKNOWN
    assert not outcome.check.signature_valid


# --- la CA da file ---


def write_cert(path: Path, *certs: x509.Certificate, fmt: Any = DER) -> Path:
    path.write_bytes(b"".join(c.public_bytes(fmt) for c in certs))
    return path


def test_ca_da_file_der_e_pem(tmp_path: Path, ca: x509.Certificate) -> None:
    for fmt, name in ((DER, "ca.cer"), (PEM, "ca.pem")):
        assert load_ca_file(write_cert(tmp_path / name, ca, fmt=fmt)) == ca


def test_il_file_senza_ca_o_con_piu_ca_si_rifiuta(
    tmp_path: Path, ca_key: Any, ca: x509.Certificate
) -> None:
    leaf = _cert("Foglia", ec.generate_private_key(ec.SECP256R1()), "CA Prova", ca_key, 7)
    # _cert crea certificati senza basicConstraints: servono delle foglie vere
    leaf_builder = (
        x509.CertificateBuilder()
        .subject_name(leaf.subject)
        .issuer_name(ca.subject)
        .public_key(leaf.public_key())
        .serial_number(8)
        .not_valid_before(NOW)
        .not_valid_after(NOW.replace(year=NOW.year + 1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
    )
    real_leaf = leaf_builder.sign(ca_key, hashes.SHA256())
    with pytest.raises(CerToolError, match="non sono di CA"):
        load_ca_file(write_cert(tmp_path / "foglia.pem", real_leaf, fmt=PEM))
    other = _cert("Altra CA", ca_key, "Altra CA", ca_key, 2)
    with pytest.raises(CerToolError, match="2 certificati di CA"):
        load_ca_file(write_cert(tmp_path / "due.pem", ca, other, fmt=PEM))
    # una foglia insieme alla CA: si usa la CA
    assert load_ca_file(write_cert(tmp_path / "mista.pem", real_leaf, ca, fmt=PEM)) == ca


def test_file_non_certificato_e_p12_si_rifiutano(tmp_path: Path, ca_key: Any, ca: Any) -> None:
    junk = tmp_path / "x.txt"
    junk.write_text("non sono un certificato")
    with pytest.raises(FormatNotRecognizedError):
        load_ca_file(junk)
    p12 = tmp_path / "c.p12"
    p12.write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"x", ca_key, ca, None, serialization.BestAvailableEncryption(b"pw")
        )
    )
    with pytest.raises(FormatNotRecognizedError, match="chiavi private"):
        load_ca_file(p12)


# --- la CA dalle liste ---


def import_list(*cas: Ca, territory: str = "IT") -> None:
    services = [tl_svc(identity(c), name=f"Servizio {i}") for i, c in enumerate(cas)]
    import_trust_list_bytes(tsl(provider(*services), territory=territory))


def test_ca_elencate_dalle_liste(ca_key: Any, ca: x509.Certificate) -> None:
    assert listed_cas() == ()
    other_key = ec.generate_private_key(ec.SECP256R1())
    other = _cert("Altra CA", other_key, "Altra CA", other_key, 2)
    import_list(Ca(ca_key, ca), Ca(other_key, other))
    found = listed_cas()
    assert len(found) == 2
    assert {c.certificate.subject.rfc4514_string() for c in found} == {"CN=CA Prova", "CN=Altra CA"}
    assert all(c.territory == "IT" for c in found)


# --- finestra ---


class Spy:
    def __init__(self) -> None:
        self.consents: list[Any] = []
        self.requests: list[Any] = []
        self.shown: list[tuple[str, Any]] = []
        self.messages: list[tuple[str, str]] = []


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch, ca_key: Any, ca: x509.Certificate) -> Spy:
    spy = Spy()

    def confirm(parent: Any, plan: Any) -> bool:
        spy.consents.append(plan)
        return True

    def check(plan: Any, issuer: Any) -> Any:
        spy.requests.append((plan, issuer))
        body = response_for(ca_key, ca, plan.serial)
        return check_ocsp_serial(plan, issuer, fetch=fake_fetch(body), now=NOW)

    monkeypatch.setattr(ocsp_serial_flow, "_confirm", confirm)
    monkeypatch.setattr(ocsp_serial_flow, "check_ocsp_serial", check)
    monkeypatch.setattr(
        ocsp_serial_flow,
        "show_outcome",
        lambda parent, subject, outcome: spy.shown.append((subject, outcome)),
    )
    monkeypatch.setattr(
        QMessageBox, "warning", lambda parent, t, text: spy.messages.append((t, text))
    )
    monkeypatch.setattr(
        QMessageBox, "information", lambda parent, t, text: spy.messages.append((t, text))
    )
    return spy


def pick_file(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *a, **k: (str(path), ""))


def test_verifica_con_la_ca_da_file(
    qapp: QApplication, tmp_path: Path, ca: x509.Certificate, spy: Spy, monkeypatch: Any
) -> None:
    pick_file(monkeypatch, write_cert(tmp_path / "ca.cer", ca))
    dialog = OcspSerialDialog()
    dialog._choose_file()
    dialog.serial_edit.setText("0A:BC")
    dialog.url_edit.setText(URL)
    assert "esadecimale 0ABC = decimale 2748" in dialog.preview.text()
    dialog._start()
    plan = spy.consents[0]
    assert (plan.serial, plan.url, plan.issuer_origin) == (0xABC, URL, "file ca.cer")
    assert spy.shown[0][1].check.status is RevocationStatus.GOOD
    assert "0ABC" in spy.shown[0][0]


def test_verifica_con_la_ca_dalle_liste(
    qapp: QApplication, ca_key: Any, ca: x509.Certificate, spy: Spy
) -> None:
    import_list(Ca(ca_key, ca))
    dialog = OcspSerialDialog()
    assert dialog.table.rowCount() == 1 and dialog.list_radio.isEnabled()
    dialog.table.selectRow(0)
    assert dialog.list_radio.isChecked()  # scegliere una riga seleziona la sorgente «liste»
    dialog.serial_edit.setText("100")
    dialog.url_edit.setText(URL)
    dialog._start()
    plan = spy.consents[0]
    assert plan.serial == 100
    assert plan.issuer_origin.startswith("liste di fiducia UE, IT:")
    assert spy.requests[0][1] == ca
    assert spy.shown


def test_il_filtro_restringe_le_ca_delle_liste(
    qapp: QApplication, ca_key: Any, ca: x509.Certificate
) -> None:
    other_key = ec.generate_private_key(ec.SECP256R1())
    other = _cert("Altra CA", other_key, "Altra CA", other_key, 2)
    import_list(Ca(ca_key, ca), Ca(other_key, other))
    dialog = OcspSerialDialog()
    assert dialog.table.rowCount() == 2
    dialog.filter.setText("altra")
    assert dialog.table.rowCount() == 1
    assert dialog.table.item(0, 3).text() == "CN=Altra CA"
    dialog.filter.setText("nessuna")
    assert dialog.table.rowCount() == 0


def test_senza_liste_la_scelta_dalle_liste_e_disattivata(qapp: QApplication) -> None:
    dialog = OcspSerialDialog()
    assert not dialog.list_radio.isEnabled() and not dialog.table.isEnabled()
    assert "Nessuna lista importata" in dialog.lists_note.text()


def test_senza_ca_non_parte_nulla(qapp: QApplication, spy: Spy) -> None:
    dialog = OcspSerialDialog()
    dialog.serial_edit.setText("100")
    dialog.url_edit.setText(URL)
    dialog._start()
    assert spy.consents == [] and spy.requests == []
    assert "Scegli il certificato della CA" in spy.messages[0][1]


@pytest.mark.parametrize(
    ("serial", "url"), [("zzz", URL), ("100", "ldap://x"), ("", URL), ("100", "")]
)
def test_dati_non_validi_non_fanno_partire_nulla(
    qapp: QApplication,
    tmp_path: Path,
    ca: x509.Certificate,
    spy: Spy,
    monkeypatch: Any,
    serial: str,
    url: str,
) -> None:
    pick_file(monkeypatch, write_cert(tmp_path / "ca.cer", ca))
    dialog = OcspSerialDialog()
    dialog._choose_file()
    dialog.serial_edit.setText(serial)
    dialog.url_edit.setText(url)
    dialog._start()
    assert spy.consents == [] and spy.requests == []
    assert spy.messages  # l'utente vede perché


def test_senza_consenso_non_parte_nulla(
    qapp: QApplication, tmp_path: Path, ca: x509.Certificate, spy: Spy, monkeypatch: Any
) -> None:
    monkeypatch.setattr(ocsp_serial_flow, "_confirm", lambda parent, plan: False)
    pick_file(monkeypatch, write_cert(tmp_path / "ca.cer", ca))
    dialog = OcspSerialDialog()
    dialog._choose_file()
    dialog.serial_edit.setText("100")
    dialog.url_edit.setText(URL)
    dialog._start()
    assert spy.requests == [] and spy.shown == []


def test_file_della_ca_non_valido_si_segnala(
    qapp: QApplication, tmp_path: Path, spy: Spy, monkeypatch: Any
) -> None:
    junk = tmp_path / "x.txt"
    junk.write_text("niente")
    pick_file(monkeypatch, junk)
    dialog = OcspSerialDialog()
    dialog._choose_file()
    assert spy.messages and dialog.selected_ca() is None


def test_il_consenso_dice_cosa_viaggia(
    qapp: QApplication, ca: x509.Certificate, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan = plan_serial_check(ca, 0xABC, URL, "file ca.cer")
    shown: list[str] = []

    class FakeBox:
        Icon = QMessageBox.Icon
        ButtonRole = QMessageBox.ButtonRole

        def __init__(self, parent: Any) -> None:
            self.default: Any = None

        def setIcon(self, *a: Any) -> None: ...  # noqa: N802
        def setWindowTitle(self, *a: Any) -> None: ...  # noqa: N802
        def setText(self, text: str) -> None:  # noqa: N802
            shown.append(text)

        def addButton(self, label: str, role: Any) -> str:  # noqa: N802
            return label

        def setDefaultButton(self, button: Any) -> None:  # noqa: N802
            shown.append(f"predefinito: {button}")

        def exec(self) -> None: ...
        def clickedButton(self) -> None:  # noqa: N802
            return None

    monkeypatch.setattr(ocsp_serial_flow, "QMessageBox", FakeBox)
    assert ocsp_serial_flow._confirm(MainWindow(), plan) is False
    text = shown[0]
    assert URL in text and "0ABC" in text and "2748" in text and "file ca.cer" in text
    assert "QUALE certificato" in text and "indirizzo IP" in text
    assert shown[1] == "predefinito: Annulla"


def test_la_voce_di_menu_c_e_sempre_attiva(qapp: QApplication) -> None:
    window = MainWindow()
    action = window._ocsp_serial_action
    assert action.isEnabled()  # non serve aprire un file
    assert "numero di serie" in action.text()
