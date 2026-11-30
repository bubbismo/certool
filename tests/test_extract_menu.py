import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from certool.services.extraction import ExtractItem, unavailable_reason  # noqa: E402
from certool.services.inspection import inspect_bytes  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402

PEM = serialization.Encoding.PEM


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


def _p12(
    key: rsa.RSAPrivateKey | None, cert: x509.Certificate, chain: list[x509.Certificate]
) -> bytes:
    return pkcs12.serialize_key_and_certificates(
        b"x", key, cert, chain or None, serialization.BestAvailableEncryption(b"pw")
    )


def _states(window: MainWindow) -> dict[str, tuple[bool, str]]:
    return {i.name: (a.isEnabled(), a.toolTip()) for i, a in window._extract_actions.items()}


# --- il servizio ---


def test_nessun_file_aperto() -> None:
    for item in ExtractItem:
        assert unavailable_reason(item, None) == "Apri prima un file"


def test_pem_singolo(self_signed_cert: x509.Certificate) -> None:
    result = inspect_bytes(self_signed_cert.public_bytes(PEM), "a.pem")
    assert unavailable_reason(ExtractItem.CERTIFICATE, result) is None
    assert unavailable_reason(ExtractItem.PUBLIC_KEY, result) is None
    assert "Solo i file P12" in str(unavailable_reason(ExtractItem.PRIVATE_KEY, result))
    assert "un solo certificato" in str(unavailable_reason(ExtractItem.CHAIN, result))


def test_pem_con_piu_certificati_ha_la_catena(self_signed_cert: x509.Certificate) -> None:
    result = inspect_bytes(self_signed_cert.public_bytes(PEM) * 2, "a.pem")
    assert unavailable_reason(ExtractItem.CHAIN, result) is None  # non serve un P12
    assert unavailable_reason(ExtractItem.PRIVATE_KEY, result) is not None


def test_p12_senza_chiave(self_signed_cert: x509.Certificate) -> None:
    result = inspect_bytes(_p12(None, self_signed_cert, []), "a.p12", "pw")
    assert unavailable_reason(ExtractItem.PRIVATE_KEY, result) == (
        "Questo P12 non contiene una chiave privata"
    )


def test_p12_completo(rsa_key: rsa.RSAPrivateKey, self_signed_cert: x509.Certificate) -> None:
    other = _other_cert(rsa_key)
    result = inspect_bytes(_p12(rsa_key, self_signed_cert, [other]), "a.p12", "pw")
    assert all(unavailable_reason(item, result) is None for item in ExtractItem)


def _other_cert(key: rsa.RSAPrivateKey) -> x509.Certificate:
    from datetime import UTC, datetime, timedelta

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(2)
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=5))
        .sign(key, hashes.SHA256())
    )


# --- il menu ---


def test_titolo_e_voci_del_menu(qapp: QApplication) -> None:
    window = MainWindow()
    titles = [a.text() for a in window.menuBar().actions()]
    assert "Estrai dal file aperto" in titles
    assert "Estrai" not in titles
    menu = next(
        a.menu() for a in window.menuBar().actions() if a.text() == "Estrai dal file aperto"
    )
    assert menu is not None
    assert menu.toolTipsVisible()
    assert [a.text() for a in menu.actions()] == [
        "Certificato selezionato...",
        "Chiave pubblica del certificato selezionato...",
        "Chiave privata (solo P12)...",
        "Catena CA...",
    ]


def test_all_avvio_tutto_disabilitato_con_motivo(qapp: QApplication) -> None:
    states = _states(MainWindow())
    assert all(not enabled and tip == "Apri prima un file" for enabled, tip in states.values())


def test_dopo_un_pem_i_suggerimenti_spiegano_il_perche(
    qapp: QApplication, self_signed_cert: x509.Certificate, tmp_path: Path
) -> None:
    path = tmp_path / "c.pem"
    path.write_bytes(self_signed_cert.public_bytes(PEM))
    window = MainWindow()
    window.open_path(path)
    states = _states(window)
    assert states["CERTIFICATE"] == (True, "Salva il certificato selezionato nell'elenco")
    assert states["PUBLIC_KEY"][0] is True
    assert states["PRIVATE_KEY"] == (False, "Solo i file P12 possono contenere una chiave privata")
    assert states["CHAIN"][0] is False
    assert "un solo certificato" in states["CHAIN"][1]


def test_p12_con_chiave_e_catena_abilita_tutto(
    qapp: QApplication, rsa_key: rsa.RSAPrivateKey, self_signed_cert: x509.Certificate
) -> None:
    window = MainWindow()
    result = inspect_bytes(_p12(rsa_key, self_signed_cert, [_other_cert(rsa_key)]), "a.p12", "pw")
    window._show_result(result)
    for enabled, tip in _states(window).values():
        assert enabled
        assert tip.startswith("Salva ")  # le voci disponibili descrivono cosa fanno


def test_csr_spiega_che_non_e_disponibile(
    qapp: QApplication, rsa_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "R")]))
        .sign(rsa_key, hashes.SHA256())
    )
    path = tmp_path / "r.csr"
    path.write_bytes(csr.public_bytes(PEM))
    window = MainWindow()
    window.open_path(path)
    for enabled, tip in _states(window).values():
        assert not enabled
        assert "CSR" in tip
