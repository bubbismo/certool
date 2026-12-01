"""CRL come oggetto da leggere: campi, voci revocate, ricerca, ASN.1, firma e finestra."""

import base64
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox  # noqa: E402

from certool import __version__
from certool.core import details as details_module  # noqa: E402
from certool.core.crl import (  # noqa: E402
    describe_crl,
    load_crl_any,
    normalize_serial_query,
    revoked_items,
    search_revoked,
    verify_crl_signature,
)
from certool.core.details import crl_asn1, crl_tree  # noqa: E402
from certool.core.errors import FormatNotRecognizedError  # noqa: E402
from certool.core.models import DetailNode, flatten_nodes  # noqa: E402
from certool.core.revocation import Freshness  # noqa: E402
from certool.services.crl import (  # noqa: E402
    inspect_crl_bytes,
    inspect_crl_file,
    save_crl,
    search_items,
    verify_crl_with_ca_file,
)
from certool.ui.main_window import MainWindow  # noqa: E402

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER


def _ca(cn: str = "CA Prova") -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - timedelta(days=300))
        .not_valid_after(NOW + timedelta(days=300))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _crl(
    key: rsa.RSAPrivateKey,
    cert: x509.Certificate,
    revoked: list[tuple[int, x509.ReasonFlags | None]] | None = None,
    *,
    number: int | None = 7,
    delta_base: int | None = None,
    next_update: datetime | None = None,
    when: datetime | None = None,
) -> x509.CertificateRevocationList:
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(cert.subject)
        .last_update(NOW - timedelta(hours=1))
        .next_update(next_update or NOW + timedelta(days=1))
    )
    if number is not None:
        builder = builder.add_extension(x509.CRLNumber(number), False)
    if delta_base is not None:
        builder = builder.add_extension(x509.DeltaCRLIndicator(delta_base), True)
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(cert.public_key()), False
    )
    for serial, reason in revoked or []:
        entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(when or NOW - timedelta(days=2))
        )
        if reason is not None:
            entry = entry.add_extension(x509.CRLReason(reason), False)
            if reason is x509.ReasonFlags.key_compromise:
                entry = entry.add_extension(x509.InvalidityDate(NOW - timedelta(days=5)), False)
        builder = builder.add_revoked_certificate(entry.build())
    return builder.sign(key, hashes.SHA256())


@pytest.fixture(scope="module")
def pki() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    return _ca()


@pytest.fixture(scope="module")
def crl(pki: tuple[rsa.RSAPrivateKey, x509.Certificate]) -> x509.CertificateRevocationList:
    key, cert = pki
    return _crl(
        key,
        cert,
        [
            (0x0ABC, x509.ReasonFlags.key_compromise),
            (0x1234567890ABCDEF, x509.ReasonFlags.certificate_hold),
            (999, None),
        ],
    )


# --- nucleo ---


def test_campi_della_crl(crl: x509.CertificateRevocationList) -> None:
    info = describe_crl(crl, NOW)
    assert info.issuer == "CN=CA Prova"
    assert info.crl_number == 7
    assert not info.is_delta and info.base_crl_number is None
    assert info.revoked_count == 3
    assert info.version == "2 (v2)"
    assert info.this_update == NOW - timedelta(hours=1)
    assert info.next_update == NOW + timedelta(days=1)
    assert info.freshness is Freshness.FRESH
    assert info.signature_algorithm == "sha256WithRSAEncryption"
    assert len(info.sha256.split(":")) == 32
    names = {e.name for e in info.extensions}
    assert {"cRLNumber", "authorityKeyIdentifier"} <= names
    assert all(e.decoded for e in info.extensions)  # nessuna estensione «sconosciuta»


def test_crl_scaduta_e_differenziale(pki: tuple[rsa.RSAPrivateKey, x509.Certificate]) -> None:
    key, cert = pki
    delta = _crl(key, cert, [(5, x509.ReasonFlags.superseded)], delta_base=6, number=8)
    info = describe_crl(delta, NOW)
    assert info.is_delta and info.base_crl_number == 6
    assert any(
        e.name == "deltaCRLIndicator" and e.values == ("CRL di base numero 6",)
        for e in info.extensions
    )
    assert describe_crl(delta, NOW + timedelta(days=2)).freshness is Freshness.EXPIRED
    no_number = _crl(key, cert, number=None)
    assert describe_crl(no_number, NOW).crl_number is None


def test_voci_revocate(crl: x509.CertificateRevocationList) -> None:
    items = revoked_items(crl)
    assert [i.serial_hex for i in items] == ["ABC", "1234567890ABCDEF", "3E7"]
    first = items[0]
    assert first.serial_decimal == "2748"
    assert first.reason == "compromissione della chiave"
    assert first.reason_code == "key_compromise"
    assert first.invalidity_date == NOW - timedelta(days=5)
    assert items[1].reason_code == "certificate_hold"
    assert items[2].reason is None and items[2].invalidity_date is None
    assert first.date == NOW - timedelta(days=2)


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("", ["ABC", "1234567890ABCDEF", "3E7"]),
        ("abc", ["ABC"]),  # la corrispondenza esatta vince
        ("cde", ["1234567890ABCDEF"]),  # altrimenti si cerca dentro il seriale
        ("1234", ["1234567890ABCDEF"]),
        ("0A:BC", ["ABC"]),
        ("0x0abc", ["ABC"]),
        (" 0A BC ", ["ABC"]),
        ("2748", ["ABC"]),  # decimale
        ("999", ["3E7"]),
        ("3e7", ["3E7"]),
        ("zzz", []),
        ("ffff", []),
    ],
)
def test_ricerca_per_seriale(
    crl: x509.CertificateRevocationList, query: str, expected: list[str]
) -> None:
    found = search_revoked(revoked_items(crl), query)
    assert [i.serial_hex for i in found] == expected


def test_normalizzazione_della_query() -> None:
    assert normalize_serial_query(" 0X0A:bc ") == "0abc"


def test_firma_con_la_ca_giusta_sbagliata_e_assente(
    pki: tuple[rsa.RSAPrivateKey, x509.Certificate], crl: x509.CertificateRevocationList
) -> None:
    _, ca_cert = pki
    ok = verify_crl_signature(crl, [ca_cert])
    assert (ok.issuer_found, ok.valid, ok.signer) == (True, True, "CN=CA Prova")
    # altra CA con lo stesso nome ma chiave diversa
    _, impostor = _ca("CA Prova")
    bad = verify_crl_signature(crl, [impostor])
    assert (bad.issuer_found, bad.valid) == (True, False)
    # CA con nome diverso
    _, other = _ca("Altra CA")
    missing = verify_crl_signature(crl, [other])
    assert (missing.issuer_found, missing.valid, missing.signer) == (False, False, None)
    assert not verify_crl_signature(crl, []).issuer_found
    # tra più certificati vince quello giusto, in qualunque posizione
    assert verify_crl_signature(crl, [other, impostor, ca_cert]).valid


def test_crl_con_firma_manomessa(pki: tuple[rsa.RSAPrivateKey, x509.Certificate]) -> None:
    key, cert = pki
    data = bytearray(_crl(key, cert, [(5, None)]).public_bytes(DER))
    data[-3] ^= 0xFF  # un byte della firma
    tampered = load_crl_any(bytes(data))
    assert not verify_crl_signature(tampered, [cert]).valid


# --- formati ---


def test_pem_der_e_base64(pki: tuple[rsa.RSAPrivateKey, x509.Certificate]) -> None:
    key, cert = pki
    crl = _crl(key, cert, [(1, None)])
    der = crl.public_bytes(DER)
    for data, fmt in (
        (crl.public_bytes(PEM), "PEM"),
        (der, "DER"),
        (base64.b64encode(der), "Base64"),
    ):
        inspection = inspect_crl_bytes(data, "x.crl", NOW)
        assert inspection.source_format == fmt
        assert inspection.info.revoked_count == 1
        assert inspection.data == data


def test_dati_che_non_sono_una_crl(pki: tuple[rsa.RSAPrivateKey, x509.Certificate]) -> None:
    _, cert = pki
    with pytest.raises(FormatNotRecognizedError):
        load_crl_any(cert.public_bytes(PEM))
    with pytest.raises(FormatNotRecognizedError):
        load_crl_any(b"niente")
    with pytest.raises(FormatNotRecognizedError):
        load_crl_any(b"-----BEGIN X509 CRL-----\nQUJD\n-----END X509 CRL-----\n")


# --- albero e ASN.1 ---


def test_albero_dei_campi(crl: x509.CertificateRevocationList) -> None:
    lines = flatten_nodes(crl_tree(crl))
    text = "\n".join(lines)
    assert "Numero della CRL: 7" in text
    assert "Tipo: completa" in text
    assert "Certificati revocati (3)" in text
    assert "Revocato: ABC" in text
    assert "compromissione della chiave" in text
    assert "Data di invalidità" in text or "invalidityDate" in text
    assert "Impronte della CRL" in text


def test_albero_limita_le_voci_ma_dice_quante_mancano(
    pki: tuple[rsa.RSAPrivateKey, x509.Certificate], monkeypatch: pytest.MonkeyPatch
) -> None:
    key, cert = pki
    monkeypatch.setattr(details_module, "MAX_TREE_ENTRIES", 3)
    big = _crl(key, cert, [(n, None) for n in range(1, 11)])
    revoked = next(n for n in crl_tree(big) if n.label.startswith("Certificati revocati"))
    assert revoked.label == "Certificati revocati (10)"
    assert len(revoked.children) == 4
    assert "altre 7 voci" in revoked.children[-1].label


def _walk(nodes: tuple[DetailNode, ...]) -> list[DetailNode]:
    out = []
    for node in nodes:
        out.append(node)
        out.extend(_walk(node.children))
    return out


def test_asn1_con_i_nomi_dei_campi(crl: x509.CertificateRevocationList) -> None:
    labels = [n.label for n in _walk(crl_asn1(crl))]
    for name in (
        "tbsCertList",
        "version",
        "signature",
        "issuer",
        "thisUpdate",
        "nextUpdate",
        "revokedCertificates",
        "revokedCertificate",
        "userCertificate",
        "revocationDate",
        "crlEntryExtensions",
        "crlExtensions",
        "signatureAlgorithm",
        "signatureValue",
        "extension cRLNumber",
    ):
        assert any(f"— {name}" in label for label in labels), name
    assert sum("— revokedCertificate " in f"{label} " for label in labels) == 3


def test_asn1_di_crl_v1_senza_versione_ne_estensioni(
    pki: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> None:
    # una CRL v1 si costruisce a mano: tbsCertList senza versione né estensioni
    from certool.core import der

    key, cert = pki
    now = b"\x17\x0d260601120000Z"
    algorithm = der.encode_tlv(
        der.TAG_SEQUENCE, der.encode_oid("1.2.840.113549.1.1.11") + b"\x05\x00"
    )
    issuer = cert.subject.public_bytes()
    tbs = der.encode_tlv(der.TAG_SEQUENCE, algorithm + issuer + now)
    signature = key.sign(tbs, padding.PKCS1v15(), hashes.SHA256())
    body = tbs + algorithm + der.encode_tlv(der.TAG_BIT_STRING, b"\x00" + signature)
    data = der.encode_tlv(der.TAG_SEQUENCE, body)
    parsed = load_crl_any(data)
    info = describe_crl(parsed, NOW)
    assert info.version == "1 (v1)"
    assert info.next_update is None
    assert info.freshness is Freshness.NO_NEXT_UPDATE
    assert verify_crl_signature(parsed, [cert]).valid
    labels = [n.label for n in _walk(crl_asn1(parsed))]
    assert any("— thisUpdate" in label for label in labels)
    assert not any("— version" in label for label in labels)


# --- servizio ---


def test_ispezione_da_file_e_verifica_con_file_ca(
    pki: tuple[rsa.RSAPrivateKey, x509.Certificate], tmp_path: Path
) -> None:
    key, cert = pki
    crl = _crl(key, cert, [(77, x509.ReasonFlags.superseded)])
    crl_path = tmp_path / "lista.crl"
    crl_path.write_bytes(crl.public_bytes(DER))
    ca_path = tmp_path / "ca.pem"
    ca_path.write_bytes(cert.public_bytes(PEM))
    inspection = inspect_crl_file(crl_path, NOW)
    assert inspection.file_name == "lista.crl"
    assert [i.serial_hex for i in search_items(inspection.revoked, "4d")] == ["4D"]
    assert verify_crl_with_ca_file(inspection, ca_path).valid
    other_path = tmp_path / "altra.pem"
    other_path.write_bytes(_ca("Altra CA")[1].public_bytes(PEM))
    assert not verify_crl_with_ca_file(inspection, other_path).issuer_found
    garbage = tmp_path / "x.pem"
    garbage.write_bytes(b"niente")
    with pytest.raises(FormatNotRecognizedError):
        verify_crl_with_ca_file(inspection, garbage)
    out = tmp_path / "copia.crl"
    save_crl(inspection, out)
    assert out.read_bytes() == crl.public_bytes(DER)


def test_crl_molto_grande_si_apre_in_tempi_ragionevoli(
    pki: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> None:
    key, cert = pki
    big = _crl(key, cert, [(n, x509.ReasonFlags.superseded) for n in range(1, 20001)])
    data = big.public_bytes(DER)
    start = time.perf_counter()
    inspection = inspect_crl_bytes(data, "grande.crl", NOW)
    elapsed = time.perf_counter() - start
    assert inspection.info.revoked_count == 20000
    assert len(inspection.revoked) == 20000
    assert [i.serial_hex for i in search_items(inspection.revoked, "4E20")] == ["4E20"]
    assert elapsed < 30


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


def _open(window: MainWindow, tmp_path: Path, data: bytes, name: str = "lista.crl") -> None:
    path = tmp_path / name
    path.write_bytes(data)
    window.open_path(path)


def test_apertura_di_una_crl_dalla_finestra(
    qapp: QApplication,
    tmp_path: Path,
    crl: x509.CertificateRevocationList,
    messages: list[tuple[str, str]],
) -> None:
    window = MainWindow()
    _open(window, tmp_path, crl.public_bytes(PEM), "senza_estensione_nota.xyz")
    assert messages == []
    assert window.windowTitle() == f"CerTool {__version__} - senza_estensione_nota.xyz"
    assert window._chain.item(0).text() == "CRL: CA Prova"
    panel = window._detail
    assert panel.isTabVisible(panel.indexOf(panel.revoked))
    assert panel.revoked.table.rowCount() == 3
    panel.revoked.search.setText("0a:bc")
    assert panel.revoked.row_serials() == ["ABC"]
    panel.revoked.search.setText("")
    assert panel.revoked.table.rowCount() == 3
    assert window._verify_signature_action.isEnabled()
    assert not window._revocation_action.isEnabled()
    assert "Non verificata" in window._signature_state[0]


def test_aprire_altro_nasconde_la_scheda_dei_revocati(
    qapp: QApplication,
    tmp_path: Path,
    crl: x509.CertificateRevocationList,
    pki: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> None:
    window = MainWindow()
    _open(window, tmp_path, crl.public_bytes(DER))
    panel = window._detail
    panel.setCurrentIndex(panel.indexOf(panel.revoked))
    _open(window, tmp_path, pki[1].public_bytes(PEM), "ca.pem")
    assert not panel.isTabVisible(panel.indexOf(panel.revoked))
    assert panel.currentIndex() != panel.indexOf(panel.revoked)
    assert not window._verify_signature_action.isEnabled()
    assert window._crl is None


def test_verifica_della_firma_dal_menu(
    qapp: QApplication,
    tmp_path: Path,
    crl: x509.CertificateRevocationList,
    pki: tuple[rsa.RSAPrivateKey, x509.Certificate],
    messages: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    window = MainWindow()
    _open(window, tmp_path, crl.public_bytes(DER))
    ca_path = tmp_path / "ca.cer"
    ca_path.write_bytes(pki[1].public_bytes(PEM))
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(ca_path), ""))
    )
    window._verify_signature()
    assert "Valida" in window._signature_state[0]
    assert messages[-1][0] == "Firma della CRL"
    # CA sbagliata
    wrong = tmp_path / "altra.cer"
    wrong.write_bytes(_ca("Altra CA")[1].public_bytes(PEM))
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(wrong), ""))
    )
    window._verify_signature()
    assert "Non verificabile" in window._signature_state[0]
    # file non valido
    junk = tmp_path / "junk.cer"
    junk.write_bytes(b"niente")
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(junk), ""))
    )
    window._verify_signature()
    assert messages[-1][0] == "Verifica non possibile"


def test_crl_scaricata_si_apre_da_memoria(
    qapp: QApplication, crl: x509.CertificateRevocationList
) -> None:
    window = MainWindow()
    window.show_downloaded_crl(crl.public_bytes(DER), "ca.crl")
    assert window.windowTitle() == f"CerTool {__version__} - ca.crl"
    assert window._detail.revoked.table.rowCount() == 3
    assert window._source is None  # non c'è un file su disco da cui estrarre


def test_crl_illeggibile_da_memoria(qapp: QApplication, messages: list[tuple[str, str]]) -> None:
    window = MainWindow()
    window.show_downloaded_crl(b"<html>non e' una crl</html>", "x.crl")
    assert messages[0][0] == "Impossibile leggere la CRL"
    assert window._crl is None


def test_il_dialogo_dell_esito_offre_analisi_e_salvataggio(qapp: QApplication) -> None:
    from PySide6.QtWidgets import QPushButton

    from certool.core.revocation import CrlCheck, RevocationStatus
    from certool.services.revocation import CrlOutcome
    from certool.ui import revocation_flow

    check = CrlCheck(
        RevocationStatus.GOOD, None, "CN=CA", NOW, NOW, 1, False, True, Freshness.FRESH, ()
    )
    with_data = CrlOutcome("http://x.test/a.crl", check, (), b"dati")
    dialog = revocation_flow._ResultDialog(MainWindow(), "x", with_data, can_analyze=True)
    labels = {b.text() for b in dialog.findChildren(QPushButton)}
    assert {"Analizza la CRL", "Salva la CRL..."} <= labels
    without_analyze = revocation_flow._ResultDialog(MainWindow(), "x", with_data)
    assert "Analizza la CRL" not in {b.text() for b in without_analyze.findChildren(QPushButton)}
    no_data = CrlOutcome("http://x.test/a.crl", check, ())
    plain = revocation_flow._ResultDialog(MainWindow(), "x", no_data, can_analyze=True)
    assert "Salva la CRL..." not in {b.text() for b in plain.findChildren(QPushButton)}
    assert revocation_flow._crl_name("http://x.test/path/ca.crl?x=1") == "ca.crl"
    assert revocation_flow._crl_name("http://x.test/") == "CRL scaricata"


def test_selezionare_l_elemento_della_lista_non_svuota_i_dettagli(
    qapp: QApplication,
    crl: x509.CertificateRevocationList,
    rsa_key: rsa.RSAPrivateKey,
    tmp_path: Path,
) -> None:
    """Regressione: il primo clic o il focus sull'elenco azzerava il pannello di una CRL o CSR."""
    window = MainWindow()
    window.show()
    window.show_downloaded_crl(crl.public_bytes(DER), "x.crl")
    assert window._chain.currentRow() == 0  # l'elemento è già selezionato
    window._chain.setFocus()
    window._chain.setCurrentRow(-1)
    window._chain.setCurrentRow(0)  # come un clic dell'utente
    qapp.processEvents()
    assert window._detail.revoked.table.rowCount() == 3
    assert window._detail.tree.top_level_labels()
    # lo stesso per una CSR
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(rsa_key, hashes.SHA256())
    )
    path = tmp_path / "r.csr"
    path.write_bytes(csr.public_bytes(PEM))
    window.open_path(path)
    assert window._chain.currentRow() == 0
    window._chain.setCurrentRow(-1)
    window._chain.setCurrentRow(0)
    assert window._detail.tree.top_level_labels()
