import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from PySide6.QtWidgets import QApplication, QFormLayout  # noqa: E402

from certool.services.inspection import inspect_bytes  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402


def test_apertura_pem_mostra_i_dettagli(self_signed_cert: x509.Certificate, tmp_path: Path) -> None:
    _app = QApplication.instance() or QApplication([])
    path = tmp_path / "prova.pem"
    path.write_bytes(self_signed_cert.public_bytes(serialization.Encoding.PEM))
    window = MainWindow()
    window.open_path(path)
    assert window.windowTitle() == "CerTool - prova.pem"
    assert window._chain.count() == 1
    assert window._chain.item(0).text() == "Test Cert"
    assert window._detail._form.rowCount() == 12
    value = window._detail._form.itemAt(0, QFormLayout.ItemRole.FieldRole).widget()
    assert value.isVisibleTo(window._detail)


def test_voci_di_estrazione_dipendono_dal_file(
    self_signed_cert: x509.Certificate, tmp_path: Path
) -> None:
    _app = QApplication.instance() or QApplication([])
    path = tmp_path / "prova.pem"
    path.write_bytes(self_signed_cert.public_bytes(serialization.Encoding.PEM))
    window = MainWindow()
    assert not any(a.isEnabled() for a in window._extract_actions.values())
    window.open_path(path)
    enabled = {item.name for item, a in window._extract_actions.items() if a.isEnabled()}
    assert enabled == {"CERTIFICATE", "PUBLIC_KEY"}


def test_p12_obsoleto_abilita_la_ricifratura_e_lo_segnala(
    rsa_key: rsa.RSAPrivateKey, self_signed_cert: x509.Certificate
) -> None:
    _app = QApplication.instance() or QApplication([])
    enc = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(2048)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(b"pw")
    )
    data = pkcs12.serialize_key_and_certificates(None, rsa_key, self_signed_cert, None, enc)
    window = MainWindow()
    assert not window._rewrite_action.isEnabled()
    window._show_result(inspect_bytes(data, "v.p12", "pw"))
    assert window._rewrite_action.isEnabled()
    assert "OBSOLETA" in window._summary.text()


def test_apertura_csr(rsa_key: rsa.RSAPrivateKey, tmp_path: Path) -> None:
    from cryptography.x509.oid import NameOID

    _app = QApplication.instance() or QApplication([])
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Richiedente")]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.test")]), critical=False)
        .sign(rsa_key, hashes.SHA256())
    )
    path = tmp_path / "r.csr"
    path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    window = MainWindow()
    window.open_path(path)
    assert window.windowTitle() == "CerTool - r.csr"
    assert window._chain.item(0).text() == "CSR: Richiedente"
    assert "Firma: valida" in window._summary.text()
    assert window._detail._form.rowCount() >= 6  # righe base + sezione e voci delle estensioni
    assert not any(a.isEnabled() for a in window._extract_actions.values())


def test_dialogo_csr_costruisce_la_richiesta_e_valida() -> None:
    from certool.ui.csr_flow import _GenerateDialog

    _app = QApplication.instance() or QApplication([])
    dialog = _GenerateDialog(None)  # type: ignore[arg-type]
    dialog._subject[-3][1].setText("Mario Rossi")  # CN
    dialog._san.setPlainText("a.test\nEmail:m@a.test")
    dialog._preset.setCurrentIndex(2)  # autenticazione client
    form = dialog.form()
    assert [e.value for e in form.request.subject if e.value] == ["Mario Rossi"]
    assert form.request.san == ("a.test", "Email:m@a.test")
    assert form.request.key_usages == frozenset({"digital_signature"})
    assert form.request.extended_key_usages == ("1.3.6.1.5.5.7.3.2",)
    dialog._validate()
    assert dialog._error.text() == ""
    assert dialog.result() == dialog.DialogCode.Accepted.value


def test_dialogo_csr_segnala_errori_senza_chiudersi() -> None:
    from certool.ui.csr_flow import _GenerateDialog

    _app = QApplication.instance() or QApplication([])
    dialog = _GenerateDialog(None)  # type: ignore[arg-type]
    dialog._validate()  # soggetto vuoto
    assert "almeno un campo" in dialog._error.text()
    dialog._subject[0][1].setText("ITA")  # paese di 3 lettere
    dialog._validate()
    assert "2 lettere" in dialog._error.text()
    dialog._subject[0][1].setText("IT")
    dialog._extra_subject.setPlainText("senza uguale")
    dialog._validate()
    assert "OID=valore" in dialog._error.text()
