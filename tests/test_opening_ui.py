"""Apertura di file di tipo qualunque dalla finestra: instradamento in base al contenuto."""

import base64
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from PySide6.QtCore import QMimeData, QUrl  # noqa: E402
from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from certool.services.inspection import inspect_bytes  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402


class _Spy:
    def __init__(self) -> None:
        self.messages: list[tuple[str, str]] = []


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> _Spy:
    result = _Spy()
    for name in ("information", "warning"):
        monkeypatch.setattr(
            QMessageBox,
            name,
            lambda parent, title, text, _r=result: _r.messages.append((title, text)),
        )
    return result


def _crl_bytes(key: rsa.RSAPrivateKey) -> bytes:
    now = datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")])
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(name)
        .last_update(now)
        .next_update(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return crl.public_bytes(serialization.Encoding.PEM)


def test_certificato_con_estensione_sbagliata_si_apre(
    self_signed_cert: x509.Certificate, tmp_path: Path, spy: _Spy
) -> None:
    _app = QApplication.instance() or QApplication([])
    path = tmp_path / "strano.pdf"
    path.write_bytes(self_signed_cert.public_bytes(serialization.Encoding.DER))
    window = MainWindow()
    window.open_path(path)
    assert window._chain.count() == 1
    assert spy.messages == []


def test_base64_senza_intestazioni_e_dichiarato_base64(
    self_signed_cert: x509.Certificate,
) -> None:
    raw = base64.b64encode(self_signed_cert.public_bytes(serialization.Encoding.DER))
    assert inspect_bytes(raw, "a.txt").source_format == "Base64"


def test_crl_riconosciuta_ma_non_ancora_visualizzabile(
    rsa_key: rsa.RSAPrivateKey, tmp_path: Path, spy: _Spy
) -> None:
    _app = QApplication.instance() or QApplication([])
    path = tmp_path / "lista.crl"
    path.write_bytes(_crl_bytes(rsa_key))
    window = MainWindow()
    window.open_path(path)
    assert window._chain.count() == 0
    assert len(spy.messages) == 1
    assert "CRL" in spy.messages[0][1]


def test_chiave_privata_indica_dove_convertirla(
    rsa_key: rsa.RSAPrivateKey, tmp_path: Path, spy: _Spy
) -> None:
    _app = QApplication.instance() or QApplication([])
    path = tmp_path / "k.key"
    path.write_bytes(
        rsa_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    window = MainWindow()
    window.open_path(path)
    assert "Converti" in spy.messages[0][1]


@pytest.mark.parametrize("content", [b"", b"testo qualsiasi", b"\x00\x01\x02"])
def test_file_non_riconosciuti_danno_un_avviso(tmp_path: Path, spy: _Spy, content: bytes) -> None:
    _app = QApplication.instance() or QApplication([])
    path = tmp_path / "x.bin"
    path.write_bytes(content)
    window = MainWindow()
    window.open_path(path)
    assert len(spy.messages) == 1
    assert spy.messages[0][0] == "Impossibile aprire il file"


def test_cartella_e_file_inesistente(tmp_path: Path, spy: _Spy) -> None:
    _app = QApplication.instance() or QApplication([])
    window = MainWindow()
    window.open_path(tmp_path)
    window.open_path(tmp_path / "manca.pem")
    assert len(spy.messages) == 2


def test_trascinamento_apre_il_file(self_signed_cert: x509.Certificate, tmp_path: Path) -> None:
    from PySide6.QtCore import QPoint, QPointF, Qt
    from PySide6.QtGui import QDropEvent

    _app = QApplication.instance() or QApplication([])
    path = tmp_path / "trascinato"
    path.write_bytes(self_signed_cert.public_bytes(serialization.Encoding.PEM))
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(path))])
    window = MainWindow()
    event = QDropEvent(
        QPointF(QPoint(5, 5)),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    window.dropEvent(event)
    assert window._chain.count() == 1


def test_trascinamento_di_un_indirizzo_web_e_ignorato(spy: _Spy) -> None:
    from PySide6.QtCore import QPoint, QPointF, Qt
    from PySide6.QtGui import QDropEvent

    _app = QApplication.instance() or QApplication([])
    mime = QMimeData()
    mime.setUrls([QUrl("https://example.com/a.pem")])
    window = MainWindow()
    window.dropEvent(
        QDropEvent(
            QPointF(QPoint(5, 5)),
            Qt.DropAction.CopyAction,
            mime,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        )
    )
    assert spy.messages == []
    assert window._chain.count() == 0
