"""Risposte OCSP come oggetto da leggere: campi, albero, ASN.1, firma, file e finestra."""

import base64
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.x509 import ocsp  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox, QPushButton  # noqa: E402

from certool import __version__
from certool.core.details import ocsp_asn1, ocsp_tree  # noqa: E402
from certool.core.detect import ContentKind, Encoding, detect_format  # noqa: E402
from certool.core.errors import FormatNotRecognizedError  # noqa: E402
from certool.core.models import DetailNode, flatten_nodes  # noqa: E402
from certool.core.ocsp import ResponderRole  # noqa: E402
from certool.core.ocsp_info import (  # noqa: E402
    CertStatus,
    describe_ocsp,
    encoding_of,
    load_ocsp_any,
)
from certool.core.ocsp_verify import verify_response_signature  # noqa: E402
from certool.core.revocation import CrlCheck, Freshness, RevocationStatus  # noqa: E402
from certool.services.ocsp_file import (  # noqa: E402
    inspect_ocsp_file,
    save_ocsp_bytes,
    verify_ocsp_with_ca_file,
)
from certool.services.revocation import CrlOutcome, OcspOutcome  # noqa: E402
from certool.ui import revocation_flow  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402

DER, PEM = serialization.Encoding.DER, serialization.Encoding.PEM
NOW = datetime.now(UTC).replace(microsecond=0)  # produced_at lo fissa la libreria: ora reale


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    cn: str,
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    issuer_cn: str,
    issuer_key: rsa.RSAPrivateKey,
    serial: int,
    *,
    ocsp_signing: bool = False,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(issuer_cn))
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOW - timedelta(days=10))
        .not_valid_after(NOW + timedelta(days=100))
    )
    if ocsp_signing:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture(scope="module")
def pki() -> dict[str, object]:
    ca_key = rsa.generate_private_key(65537, 2048)
    ca = _cert("CA Prova", ca_key, "CA Prova", ca_key, 1)
    leaf = _cert("Foglia", ec.generate_private_key(ec.SECP256R1()), "CA Prova", ca_key, 0xAB12)
    delegate_key = ec.generate_private_key(ec.SECP256R1())
    delegate = _cert("Risponditore", delegate_key, "CA Prova", ca_key, 5, ocsp_signing=True)
    return {
        "ca_key": ca_key,
        "ca": ca,
        "leaf": leaf,
        "delegate_key": delegate_key,
        "delegate": delegate,
    }


def _response(
    pki: dict[str, object],
    *,
    status: ocsp.OCSPCertStatus = ocsp.OCSPCertStatus.GOOD,
    reason: x509.ReasonFlags | None = None,
    by_delegate: bool = False,
    include_delegate: bool = True,
    nonce: bytes | None = None,
    next_update: datetime | None = NOW + timedelta(days=1),
    by_hash: bool = False,
) -> bytes:
    leaf, ca = pki["leaf"], pki["ca"]
    assert isinstance(leaf, x509.Certificate) and isinstance(ca, x509.Certificate)
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=leaf,
        issuer=ca,
        algorithm=hashes.SHA1(),
        cert_status=status,
        this_update=NOW - timedelta(hours=1),
        next_update=next_update,
        revocation_time=NOW - timedelta(days=3) if status is ocsp.OCSPCertStatus.REVOKED else None,
        revocation_reason=reason,
    )
    signer_cert = pki["delegate"] if by_delegate else ca
    encoding = ocsp.OCSPResponderEncoding.HASH if by_hash else ocsp.OCSPResponderEncoding.NAME
    assert isinstance(signer_cert, x509.Certificate)
    builder = builder.responder_id(encoding, signer_cert)
    if by_delegate and include_delegate:
        delegate = pki["delegate"]
        assert isinstance(delegate, x509.Certificate)
        builder = builder.certificates([delegate])
    if nonce is not None:
        builder = builder.add_extension(x509.OCSPNonce(nonce), critical=False)
    key = pki["delegate_key"] if by_delegate else pki["ca_key"]
    return builder.sign(key, hashes.SHA256()).public_bytes(DER)  # type: ignore[arg-type]


def _unsuccessful(status: ocsp.OCSPResponseStatus) -> bytes:
    return ocsp.OCSPResponseBuilder.build_unsuccessful(status).public_bytes(DER)


# --- lettura ---


def test_risposta_valida(pki: dict[str, object]) -> None:
    info = describe_ocsp(load_ocsp_any(_response(pki)), NOW)
    assert info.successful and info.status_text == "riuscita"
    assert info.responder == "CN=CA Prova"
    assert info.produced_at is not None
    assert abs(info.produced_at - NOW) < timedelta(minutes=5)
    assert info.signature_algorithm == "sha256WithRSAEncryption"
    (single,) = info.singles
    assert single.status is CertStatus.GOOD
    assert single.serial_hex == "AB12" and single.serial_decimal == str(0xAB12)
    assert single.hash_algorithm == "sha1"
    assert single.revocation_time is None and single.reason is None
    assert single.this_update == NOW - timedelta(hours=1)
    assert single.next_update == NOW + timedelta(days=1)
    assert info.freshness is Freshness.FRESH
    assert info.nonce is None and info.certificates == ()
    assert len(info.sha256.split(":")) == 32


def test_revocata_con_motivo_e_sconosciuta(pki: dict[str, object]) -> None:
    revoked = describe_ocsp(
        load_ocsp_any(
            _response(
                pki, status=ocsp.OCSPCertStatus.REVOKED, reason=x509.ReasonFlags.key_compromise
            )
        ),
        NOW,
    )
    single = revoked.singles[0]
    assert single.status is CertStatus.REVOKED
    assert single.reason == "compromissione della chiave"
    assert single.reason_code == "key_compromise"
    assert single.revocation_time == NOW - timedelta(days=3)
    unknown = describe_ocsp(load_ocsp_any(_response(pki, status=ocsp.OCSPCertStatus.UNKNOWN)), NOW)
    assert unknown.singles[0].status is CertStatus.UNKNOWN


def test_scaduta_senza_prossimo_aggiornamento_nonce_e_risponditore_per_chiave(
    pki: dict[str, object],
) -> None:
    expired = describe_ocsp(load_ocsp_any(_response(pki)), NOW + timedelta(days=2))
    assert expired.freshness is Freshness.EXPIRED
    none = describe_ocsp(load_ocsp_any(_response(pki, next_update=None)), NOW)
    assert none.freshness is Freshness.NO_NEXT_UPDATE and none.singles[0].next_update is None
    with_nonce = describe_ocsp(load_ocsp_any(_response(pki, nonce=b"\x01\x02\xab")), NOW)
    assert with_nonce.nonce == "01:02:AB"
    assert any(e.name == "OCSPNonce" or "nonce" in e.name.lower() for e in with_nonce.extensions)
    by_key = describe_ocsp(load_ocsp_any(_response(pki, by_hash=True)), NOW)
    assert by_key.responder.startswith("chiave ")


def test_risposta_con_delegato_incluso(pki: dict[str, object]) -> None:
    info = describe_ocsp(load_ocsp_any(_response(pki, by_delegate=True)), NOW)
    assert info.responder == "CN=Risponditore"
    assert info.certificates == ("CN=Risponditore",)


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (ocsp.OCSPResponseStatus.UNAUTHORIZED, "non autorizzato"),
        (ocsp.OCSPResponseStatus.TRY_LATER, "riprovare"),
        (ocsp.OCSPResponseStatus.MALFORMED_REQUEST, "malformata"),
    ],
)
def test_risposte_senza_successo_si_leggono_lo_stesso(
    status: ocsp.OCSPResponseStatus, text: str
) -> None:
    info = describe_ocsp(load_ocsp_any(_unsuccessful(status)), NOW)
    assert not info.successful
    assert text in info.status_text
    assert info.singles == ()
    nodes = flatten_nodes(ocsp_tree(load_ocsp_any(_unsuccessful(status))))
    assert any("Esito della richiesta" in line for line in nodes)
    assert [n.label for n in _walk(ocsp_asn1(load_ocsp_any(_unsuccessful(status))))][1].startswith(
        "ENUMERATED"
    )


def test_formati_der_pem_e_base64(pki: dict[str, object]) -> None:
    der_data = _response(pki)
    pem = (
        b"-----BEGIN OCSP RESPONSE-----\n"
        + base64.encodebytes(der_data)
        + b"-----END OCSP RESPONSE-----\n"
    )
    raw_b64 = base64.b64encode(der_data)
    for data, fmt in ((der_data, "DER"), (pem, "PEM"), (raw_b64, "Base64")):
        assert encoding_of(data) == fmt
        assert describe_ocsp(load_ocsp_any(data), NOW).successful
    assert detect_format(pem) == detect_format(der_data).__class__(
        ContentKind.OCSP_RESPONSE, Encoding.PEM
    )


def test_dati_che_non_sono_una_risposta(pki: dict[str, object]) -> None:
    for data in (b"", b"testo", b"<html></html>", _response(pki)[:40]):
        with pytest.raises(FormatNotRecognizedError):
            load_ocsp_any(data)
    cert = pki["ca"]
    assert isinstance(cert, x509.Certificate)
    with pytest.raises(FormatNotRecognizedError):
        load_ocsp_any(cert.public_bytes(DER))


# --- albero e ASN.1 ---


def _walk(nodes: tuple[DetailNode, ...]) -> list[DetailNode]:
    out = []
    for node in nodes:
        out.append(node)
        out.extend(_walk(node.children))
    return out


def test_albero_dei_campi_con_certificato_incluso(pki: dict[str, object]) -> None:
    response = load_ocsp_any(
        _response(
            pki,
            status=ocsp.OCSPCertStatus.REVOKED,
            reason=x509.ReasonFlags.superseded,
            by_delegate=True,
            nonce=b"\x09",
        )
    )
    text = "\n".join(flatten_nodes(ocsp_tree(response)))
    for expected in (
        "Esito della richiesta: riuscita",
        "Risponditore: CN=Risponditore",
        "Risposte (1)",
        "Numero di serie: AB12",
        "Stato del certificato: revocato",
        "Motivo della revoca: sostituito",
        "Nonce: 09",
        "Certificati inclusi (1)",
        "Certificato 1: Risponditore",
        "Soggetto: CN=Risponditore",  # lo stesso albero dei certificati
        "Impronta SHA-256 della risposta",
    ):
        assert expected in text, expected


@pytest.mark.parametrize("status", list(ocsp.OCSPCertStatus))
def test_asn1_con_i_nomi_dei_campi(pki: dict[str, object], status: ocsp.OCSPCertStatus) -> None:
    response = load_ocsp_any(_response(pki, status=status, by_delegate=True, nonce=b"\x01"))
    labels = [n.label for n in _walk(ocsp_asn1(response))]
    for name in (
        "responseStatus",
        "responseBytes",
        "responseType",
        "response",
        "basicOCSPResponse",
        "tbsResponseData",
        "responderID (byName)",
        "producedAt",
        "responses",
        "singleResponse",
        "certID",
        "hashAlgorithm",
        "issuerNameHash",
        "issuerKeyHash",
        "serialNumber",
        "thisUpdate",
        "nextUpdate",
        "responseExtensions",
        "signatureAlgorithm",
        "signature",
        "certs",
    ):
        assert any(f"— {name}" in label for label in labels), name
    expected = {
        ocsp.OCSPCertStatus.GOOD: "good",
        ocsp.OCSPCertStatus.REVOKED: "revoked",
        ocsp.OCSPCertStatus.UNKNOWN: "unknown",
    }[status]
    assert any(f"— certStatus ({expected})" in label for label in labels)
    assert any(label.startswith("ENUMERATED") for label in labels)


def test_asn1_risponditore_per_chiave(pki: dict[str, object]) -> None:
    response = load_ocsp_any(_response(pki, by_hash=True))
    labels = [n.label for n in _walk(ocsp_asn1(response))]
    assert any("responderID (byKey)" in label for label in labels)


# --- firma ---


def test_firma_della_ca_di_un_delegato_e_di_chi_non_c_e(pki: dict[str, object]) -> None:
    ca = pki["ca"]
    assert isinstance(ca, x509.Certificate)
    issuer_signed = load_ocsp_any(_response(pki))
    ok = verify_response_signature(issuer_signed, [ca], NOW)
    assert (ok.issuer_found, ok.valid, ok.role, ok.covers_issuer) == (
        True,
        True,
        ResponderRole.ISSUER,
        True,
    )
    assert ok.signer == "CN=CA Prova" and ok.warnings == ()
    delegated = verify_response_signature(
        load_ocsp_any(_response(pki, by_delegate=True)), [ca], NOW
    )
    assert (delegated.valid, delegated.role) == (True, ResponderRole.DELEGATED)
    assert delegated.signer == "CN=Risponditore"
    # delegato non incluso nella risposta: non si può verificare
    missing = verify_response_signature(
        load_ocsp_any(_response(pki, by_delegate=True, include_delegate=False)), [ca], NOW
    )
    assert not missing.issuer_found and not missing.valid and missing.warnings
    # nessun certificato
    assert not verify_response_signature(issuer_signed, [], NOW).issuer_found


def test_ca_con_lo_stesso_nome_ma_chiave_diversa(pki: dict[str, object]) -> None:
    other_key = rsa.generate_private_key(65537, 2048)
    impostor = _cert("CA Prova", other_key, "CA Prova", other_key, 1)
    result = verify_response_signature(load_ocsp_any(_response(pki)), [impostor], NOW)
    assert result.issuer_found and not result.valid
    assert not result.covers_issuer
    assert any("NON è valida" in w for w in result.warnings)
    assert any("altra CA" in w for w in result.warnings)


def test_firma_manomessa(pki: dict[str, object]) -> None:
    ca = pki["ca"]
    assert isinstance(ca, x509.Certificate)
    data = bytearray(_response(pki))
    # un byte dentro la firma, poco prima della fine
    data[-5] ^= 0xFF
    result = verify_response_signature(load_ocsp_any(bytes(data)), [ca], NOW)
    assert result.issuer_found and not result.valid


# --- servizio ---


def test_servizio_da_file_con_verifica_e_salvataggio(
    pki: dict[str, object], tmp_path: Path
) -> None:
    ca = pki["ca"]
    assert isinstance(ca, x509.Certificate)
    path = tmp_path / "risposta.ocsp"
    path.write_bytes(_response(pki))
    inspection = inspect_ocsp_file(path, NOW)
    assert inspection.file_name == "risposta.ocsp" and inspection.source_format == "DER"
    assert inspection.info.singles[0].serial_hex == "AB12"
    ca_path = tmp_path / "ca.pem"
    ca_path.write_bytes(ca.public_bytes(PEM))
    assert verify_ocsp_with_ca_file(inspection, ca_path, NOW).valid
    other = tmp_path / "altra.pem"
    other_key = rsa.generate_private_key(65537, 2048)
    other.write_bytes(_cert("Altra", other_key, "Altra", other_key, 1).public_bytes(PEM))
    assert not verify_ocsp_with_ca_file(inspection, other, NOW).issuer_found
    junk = tmp_path / "x.pem"
    junk.write_bytes(b"niente")
    with pytest.raises(FormatNotRecognizedError):
        verify_ocsp_with_ca_file(inspection, junk, NOW)
    copy = tmp_path / "copia.ocsp"
    save_ocsp_bytes(inspection.data, copy)
    assert copy.read_bytes() == path.read_bytes()
    assert inspect_ocsp_file(copy, NOW).info == inspection.info


# --- interfaccia ---


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


@pytest.fixture
def messages(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    seen: list[tuple[str, str]] = []
    for name in ("information", "warning"):
        monkeypatch.setattr(
            QMessageBox, name, lambda parent, title, text, _s=seen: _s.append((title, text))
        )
    return seen


def _choose(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(path), ""))
    )


def test_apertura_dalla_finestra(
    qapp: QApplication,
    pki: dict[str, object],
    tmp_path: Path,
    messages: list[tuple[str, str]],
) -> None:
    path = tmp_path / "qualunque.bin"
    path.write_bytes(
        _response(pki, status=ocsp.OCSPCertStatus.REVOKED, reason=x509.ReasonFlags.superseded)
    )
    window = MainWindow()
    window.open_path(path)
    assert messages == []
    assert window.windowTitle() == f"CerTool {__version__} - qualunque.bin"
    assert window._chain.item(0).text() == "OCSP: CA Prova"
    panel = window._detail
    assert not panel.isTabVisible(panel.indexOf(panel.revoked))
    assert panel.tree.top_level_labels()[0] == "Esito della richiesta"
    assert window._verify_signature_action.isEnabled()
    assert not window._revocation_action.isEnabled()
    assert window._ocsp is not None and window._crl is None
    assert "Non verificata" in window._signature_state[0]
    # il primo clic sull'elenco non svuota i dettagli
    window._chain.setCurrentRow(-1)
    window._chain.setCurrentRow(0)
    assert panel.tree.top_level_labels()


def test_risposta_senza_successo_non_si_puo_verificare(qapp: QApplication, tmp_path: Path) -> None:
    path = tmp_path / "no.ocsp"
    path.write_bytes(_unsuccessful(ocsp.OCSPResponseStatus.TRY_LATER))
    window = MainWindow()
    window.open_path(path)
    assert window._ocsp is not None
    assert not window._verify_signature_action.isEnabled()
    assert window._detail.tree.top_level_labels() == [
        "Esito della richiesta",
        "Impronta SHA-256 della risposta",
    ]


def test_verifica_della_firma_dal_menu(
    qapp: QApplication,
    pki: dict[str, object],
    tmp_path: Path,
    messages: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca = pki["ca"]
    assert isinstance(ca, x509.Certificate)
    path = tmp_path / "r.ocsp"
    path.write_bytes(_response(pki, by_delegate=True))
    window = MainWindow()
    window.open_path(path)
    ca_path = tmp_path / "ca.cer"
    ca_path.write_bytes(ca.public_bytes(PEM))
    _choose(monkeypatch, ca_path)
    window._verify_signature()
    assert "Valida" in window._signature_state[0]
    assert "delegato" in window._signature_state[0]
    assert messages[-1][0] == "Firma della risposta OCSP"
    other_key = rsa.generate_private_key(65537, 2048)
    other = tmp_path / "altra.cer"
    other.write_bytes(_cert("Altra", other_key, "Altra", other_key, 1).public_bytes(PEM))
    _choose(monkeypatch, other)
    window._verify_signature()
    assert "Non verificabile" in window._signature_state[0]
    junk = tmp_path / "junk.cer"
    junk.write_bytes(b"niente")
    _choose(monkeypatch, junk)
    window._verify_signature()
    assert messages[-1][0] == "Verifica non possibile"


def test_scaricata_dal_controllo_di_revoca_si_apre_da_memoria(
    qapp: QApplication, pki: dict[str, object]
) -> None:
    window = MainWindow()
    window.show_downloaded(_response(pki), "risposta OCSP")
    assert window._ocsp is not None
    assert window.windowTitle() == f"CerTool {__version__} - risposta OCSP"
    assert window._source is None
    window.show_downloaded(
        ocsp_to_crl_placeholder(), "x.crl"
    )  # una CRL va comunque alla vista delle CRL
    assert window._crl is not None and window._ocsp is None


def ocsp_to_crl_placeholder() -> bytes:
    key = rsa.generate_private_key(65537, 2048)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(_name("CA"))
        .last_update(NOW)
        .next_update(NOW + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return crl.public_bytes(DER)


def test_aprire_un_certificato_dopo_una_risposta_azzera_lo_stato(
    qapp: QApplication, pki: dict[str, object], tmp_path: Path
) -> None:
    window = MainWindow()
    window.show_downloaded(_response(pki), "r")
    ca = pki["ca"]
    assert isinstance(ca, x509.Certificate)
    cert_path = tmp_path / "ca.pem"
    cert_path.write_bytes(ca.public_bytes(PEM))
    window.open_path(cert_path)
    assert window._ocsp is None and window._crl is None
    assert not window._verify_signature_action.isEnabled()


def test_il_dialogo_dell_esito_ocsp_offre_analisi_e_salvataggio(
    qapp: QApplication, pki: dict[str, object]
) -> None:
    from certool.core.ocsp import OcspCheck

    check = OcspCheck(
        RevocationStatus.GOOD,
        None,
        "CN=CA",
        ResponderRole.ISSUER,
        NOW,
        NOW,
        None,
        True,
        "sha256WithRSAEncryption",
        (),
    )
    with_data = OcspOutcome("http://ocsp.test", check, (), b"dati")
    dialog = revocation_flow._ResultDialog(MainWindow(), "x", with_data, can_analyze=True)
    labels = {b.text() for b in dialog.findChildren(QPushButton)}
    assert {"Analizza la risposta OCSP", "Salva la risposta OCSP..."} <= labels
    assert "Salva la CRL..." not in labels
    no_data = OcspOutcome("http://ocsp.test", check, ())
    plain = revocation_flow._ResultDialog(MainWindow(), "x", no_data, can_analyze=True)
    assert {b.text() for b in plain.findChildren(QPushButton)} == {"Close"}
    crl_check = CrlCheck(
        RevocationStatus.GOOD, None, "CN=CA", NOW, NOW, 1, False, True, Freshness.FRESH, ()
    )
    crl_dialog = revocation_flow._ResultDialog(
        MainWindow(), "x", CrlOutcome("http://x.test/a.crl", crl_check, (), b"d"), can_analyze=True
    )
    assert "Analizza la CRL" in {b.text() for b in crl_dialog.findChildren(QPushButton)}


def test_il_pulsante_analizza_richiama_la_finestra_con_i_byte(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    from certool.core.ocsp import OcspCheck

    check = OcspCheck(
        RevocationStatus.GOOD, None, "CN=CA", ResponderRole.ISSUER, NOW, NOW, None, True, "x", ()
    )
    outcome = OcspOutcome("http://ocsp.test", check, (), b"dati-ocsp")
    received: list[tuple[bytes, str]] = []

    def fake_exec(self: revocation_flow._ResultDialog) -> int:
        self._analyze()
        return 1

    monkeypatch.setattr(revocation_flow._ResultDialog, "exec", fake_exec)
    revocation_flow._show_outcome(
        MainWindow(), "x", outcome, lambda data, name: received.append((data, name))
    )
    assert received == [(b"dati-ocsp", "risposta OCSP")]
