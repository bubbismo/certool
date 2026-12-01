import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication, QFormLayout  # noqa: E402

from certool import __version__
from certool.services.inspection import inspect_bytes  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402


def test_apertura_pem_mostra_i_dettagli(self_signed_cert: x509.Certificate, tmp_path: Path) -> None:
    _app = QApplication.instance() or QApplication([])
    path = tmp_path / "prova.pem"
    path.write_bytes(self_signed_cert.public_bytes(serialization.Encoding.PEM))
    window = MainWindow()
    window.open_path(path)
    assert window.windowTitle() == f"CerTool {__version__} - prova.pem"
    assert window._chain.count() == 1
    assert window._chain.item(0).text() == "Test Cert"
    assert window._detail.summary._form.rowCount() == 12
    value = window._detail.summary._form.itemAt(0, QFormLayout.ItemRole.FieldRole).widget()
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
    assert window.windowTitle() == f"CerTool {__version__} - r.csr"
    assert window._chain.item(0).text() == "CSR: Richiedente"
    assert "Firma: valida" in window._summary.text()
    assert (
        window._detail.summary._form.rowCount() >= 6
    )  # righe base + sezione e voci delle estensioni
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


def test_dialogo_csr_estensioni_personalizzate_e_attributi() -> None:
    from PySide6.QtWidgets import QComboBox

    from certool.ui.csr_flow import _GenerateDialog

    _app = QApplication.instance() or QApplication([])
    dialog = _GenerateDialog(None)  # type: ignore[arg-type]
    dialog._subject[-2][1].setText("Prova")  # CN
    dialog._policies.setPlainText("0.4.0.194112.1.2\n1.2.3.4")
    dialog._attributes.setPlainText("1.2.840.113549.1.9.7=segreto")
    dialog.add_custom_row()
    dialog.add_custom_row()  # riga vuota: ignorata
    dialog._custom.item(0, 0).setText("1.3.6.1.4.1.99999.1")
    dialog._custom.item(0, 1).setText("profilo-x")
    combo = dialog._custom.cellWidget(0, 2)
    assert isinstance(combo, QComboBox)
    assert combo.currentData().name == "HEX_DER"  # predefinito: valore grezzo esadecimale
    combo.setCurrentIndex(1)  # UTF8String
    dialog._custom.item(0, 3).setCheckState(Qt.CheckState.Checked)
    request = dialog.form().request
    assert request.certificate_policies == ("0.4.0.194112.1.2", "1.2.3.4")
    assert [(a.oid, a.value) for a in request.attributes] == [("1.2.840.113549.1.9.7", "segreto")]
    assert len(request.custom_extensions) == 1
    ext = request.custom_extensions[0]
    assert ext.critical
    assert ext.value == b"\x0c\x09profilo-x"
    dialog._validate()
    assert dialog._error.text() == ""

    # valore esadecimale non DER: errore con il numero di riga, senza chiudere il dialogo
    combo.setCurrentIndex(0)  # esadecimale
    dialog._custom.item(0, 1).setText("0C03")
    dialog._error.setText("")
    dialog._validate()
    assert "riga 1" in dialog._error.text()
    dialog._custom.item(0, 0).setText("non-oid")
    dialog._validate()
    assert "OID" in dialog._error.text()


def _open_cert_window(cert: x509.Certificate, tmp_path: Path) -> MainWindow:
    _app = QApplication.instance() or QApplication([])
    path = tmp_path / "c.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    window = MainWindow()
    window.open_path(path)
    return window


def test_pannello_ha_quattro_viste_per_un_certificato(
    self_signed_cert: x509.Certificate, tmp_path: Path
) -> None:
    window = _open_cert_window(self_signed_cert, tmp_path)
    panel = window._detail
    visible = [panel.tabText(i) for i in range(panel.count()) if panel.isTabVisible(i)]
    assert visible == [
        "Riepilogo",
        "Tutti i campi",
        "Testo",
        "ASN.1",
        "Conformità",
    ]  # «Revocati»: CRL
    labels = panel.tree.top_level_labels()
    assert labels[0] == "Versione"
    assert "Chiave pubblica del soggetto" in labels
    assert panel.text.text().startswith("Versione: 3 (v3)\n")
    assert "Modulo: " in panel.text.text()  # la vista testuale è l'appiattimento dell'albero


def test_albero_filtro_e_copia(self_signed_cert: x509.Certificate, tmp_path: Path) -> None:
    window = _open_cert_window(self_signed_cert, tmp_path)
    tree = window._detail.tree
    inner = tree._tree
    top = {
        inner.topLevelItem(i).text(0): inner.topLevelItem(i)
        for i in range(inner.topLevelItemCount())
    }

    # il filtro nasconde i rami senza corrispondenze e mostra gli antenati di quelle trovate
    tree._filter.setText("test cert")
    assert top["Soggetto"].isHidden() is False
    assert top["Versione"].isHidden() is True
    tree._filter.setText("")
    assert all(not item.isHidden() for item in top.values())

    # copia del valore, di «campo: valore» e del ramo
    clipboard = QApplication.clipboard()
    subject = top["Soggetto"]
    subject.setSelected(True)
    tree.copy_values()
    assert clipboard.text() == "CN=Test Cert"
    tree.copy_lines()
    assert clipboard.text() == "Soggetto: CN=Test Cert"
    tree.copy_branch()
    assert clipboard.text() == "Soggetto: CN=Test Cert\n  commonName (2.5.4.3): Test Cert"


def test_vista_testuale_copia_tutto(self_signed_cert: x509.Certificate, tmp_path: Path) -> None:
    window = _open_cert_window(self_signed_cert, tmp_path)
    window._detail.text.copy_all()
    copied = QApplication.clipboard().text()
    assert copied == window._detail.text.text()
    assert "Numero di serie: " in copied


def test_csr_ha_albero_e_testo(rsa_key: rsa.RSAPrivateKey, tmp_path: Path) -> None:
    from cryptography.x509.oid import NameOID

    _app = QApplication.instance() or QApplication([])
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Richiedente")]))
        .sign(rsa_key, hashes.SHA256())
    )
    path = tmp_path / "r.csr"
    path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    window = MainWindow()
    window.open_path(path)
    labels = window._detail.tree.top_level_labels()
    assert labels[:2] == ["Versione", "Soggetto"]
    assert "Valore della firma" in labels
    assert "Verifica con la chiave contenuta: valida" in window._detail.text.text()
