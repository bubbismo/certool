import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from PySide6.QtWidgets import QApplication, QFormLayout  # noqa: E402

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
