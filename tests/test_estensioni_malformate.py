"""Certificati con una estensione malformata: si aprono comunque, con un avviso.

Caso reale: certificatePolicies con un qualificatore NULL al posto di una sequenza. La libreria
crittografica rifiuta tutte le estensioni se una sola è malformata.
"""

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtensionOID, NameOID  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from certool.core.conformity import evaluate  # noqa: E402
from certool.core.extensions import MALFORMED_NOTE, describe_extensions  # noqa: E402
from certool.core.revocation import revocation_urls  # noqa: E402
from certool.core.safe_extensions import (  # noqa: E402
    certificate_extensions,
    malformed_extension_oids,
)
from certool.infrastructure.settings import Settings  # noqa: E402
from certool.services.conformity import config_from_settings  # noqa: E402
from certool.services.inspection import inspect_bytes  # noqa: E402
from certool.ui.main_window import MainWindow  # noqa: E402

PEM = serialization.Encoding.PEM
CRL_URL = "http://crl.test/ca.crl"
POLICIES = ExtensionOID.CERTIFICATE_POLICIES

# SEQUENCE { SEQUENCE { QCP-n-qscd }, SEQUENCE { 1.3.76.16.6, NULL } }: il NULL è il difetto
MALFORMED_POLICIES = bytes.fromhex("30153009060704008bec400102300806042b4c10060500")
GOOD_POLICIES = bytes.fromhex("300b3009060704008bec400102")


def make_cert(policies: bytes | None = MALFORMED_POLICIES) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Mario Rossi")])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA Prova")]))
        .public_key(key.public_key())
        .serial_number(77)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=100))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(
            x509.KeyUsage(True, True, False, False, False, False, False, False, False),
            True,
        )
        .add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        [x509.UniformResourceIdentifier(CRL_URL)], None, None, None
                    )
                ]
            ),
            False,
        )
    )
    if policies is not None:
        builder = builder.add_extension(x509.UnrecognizedExtension(POLICIES, policies), False)
    return builder.sign(key, hashes.SHA256())


@pytest.fixture
def bad() -> x509.Certificate:
    cert = make_cert()
    with pytest.raises(ValueError):  # la premessa: la libreria da sola rifiuta il certificato
        _ = cert.extensions
    return cert


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


# --- lettura ---


def test_le_estensioni_valide_restano_normali(bad: x509.Certificate) -> None:
    extensions = certificate_extensions(bad)
    assert isinstance(
        extensions.get_extension_for_class(x509.BasicConstraints).value, x509.BasicConstraints
    )
    assert extensions.get_extension_for_class(x509.KeyUsage).critical
    assert malformed_extension_oids(bad) == {POLICIES.dotted_string}
    broken = extensions.get_extension_for_oid(POLICIES)
    assert isinstance(broken.value, x509.UnrecognizedExtension)
    assert broken.value.value == MALFORMED_POLICIES  # i byte originali non si perdono


def test_un_certificato_a_posto_non_cambia() -> None:
    cert = make_cert(GOOD_POLICIES)
    assert malformed_extension_oids(cert) == frozenset()
    typed = certificate_extensions(cert).get_extension_for_oid(POLICIES).value
    assert isinstance(typed, x509.CertificatePolicies)
    assert [str(o) for o in typed] != []


def test_certificato_senza_estensioni_malformate_e_senza_policy() -> None:
    cert = make_cert(None)
    assert malformed_extension_oids(cert) == frozenset()
    assert len(certificate_extensions(cert)) == 3


# --- visualizzazione ---


def test_il_certificato_si_apre_e_l_estensione_e_segnalata(bad: x509.Certificate) -> None:
    result = inspect_bytes(bad.public_bytes(PEM), "c.pem", None)
    extensions = {e.oid: e for e in result.certificates[0].extensions}
    policies = extensions[POLICIES.dotted_string]
    assert not policies.decoded
    assert any(MALFORMED_NOTE in line for line in policies.values)
    assert any("QCP-n-qscd" in line for line in policies.values)  # contenuto comunque leggibile
    for oid in ("2.5.29.19", "2.5.29.15", "2.5.29.31"):
        assert extensions[oid].decoded
        assert not any(MALFORMED_NOTE in line for line in extensions[oid].values)


def test_estensione_a_posto_senza_avviso() -> None:
    infos = describe_extensions(make_cert(GOOD_POLICIES))
    policies = next(e for e in infos if e.oid == POLICIES.dotted_string)
    assert policies.decoded and not any(MALFORMED_NOTE in line for line in policies.values)


def test_gli_url_di_revoca_si_leggono_ancora(bad: x509.Certificate) -> None:
    assert revocation_urls(bad).crl == (CRL_URL,)


# --- conformità ---


def finding(report, check_id: str):  # type: ignore[no-untyped-def]
    return next(f for f in report.findings if f.check_id == check_id)


def test_la_conformita_non_dichiara_assenti_le_policy(bad: x509.Certificate) -> None:
    report = evaluate(bad, config_from_settings(Settings()), datetime.now(UTC))
    c07 = finding(report, "C-07")
    assert c07.verdict.value == "avviso"
    assert "malformata" in c07.found and "1 policy" not in c07.found and "2 policy" in c07.found
    f01 = finding(report, "F-01")
    assert f01.verdict.value == "conforme" and "QCP-n-qscd" in f01.found
    assert "assente" not in c07.found


def test_policy_illeggibili_sono_un_difetto_non_un_assenza() -> None:
    cert = make_cert(bytes.fromhex("3003050000"))  # struttura senza alcuna policy leggibile
    report = evaluate(cert, config_from_settings(Settings()), datetime.now(UTC))
    c07 = finding(report, "C-07")
    assert c07.verdict.value == "non conforme" and "nessuna policy leggibile" in c07.found


def test_un_certificato_a_posto_resta_conforme_su_c07() -> None:
    report = evaluate(make_cert(GOOD_POLICIES), config_from_settings(Settings()), datetime.now(UTC))
    assert finding(report, "C-07").verdict.value == "conforme"


# --- finestra ---


def test_la_finestra_apre_il_certificato(
    qapp: QApplication, tmp_path: Path, bad: x509.Certificate
) -> None:
    path = tmp_path / "malformato.pem"
    path.write_bytes(bad.public_bytes(PEM))
    window = MainWindow()
    window.open_path(path)
    assert window._result is not None and len(window._result.certificates) == 1
    assert "C-07" in window._detail.conformity.shown_ids()
