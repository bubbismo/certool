from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from certool.core.models import ExpiryStatus, LinkStatus
from certool.core.pkcs12 import Pkcs12Bundle
from certool.core.verification import check_expiry, key_matches_certificate, verify_chain
from certool.services import inspection
from certool.services.inspection import inspect_bytes

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _issue(
    subject: str,
    subject_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    issuer: str,
    issuer_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
) -> x509.Certificate:
    hash_alg = hashes.SHA256()
    return (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=365))
        .sign(issuer_key, hash_alg)
    )


@pytest.fixture(scope="module")
def pki():  # type: ignore[no-untyped-def]
    root_key, inter_key, leaf_key = (rsa.generate_private_key(65537, 2048) for _ in range(3))
    return {
        "root_key": root_key,
        "leaf_key": leaf_key,
        "root": _issue("Root", root_key, "Root", root_key),
        "inter": _issue("Intermedia", inter_key, "Root", root_key),
        "leaf": _issue("Foglia", leaf_key, "Intermedia", inter_key),
    }


# --- scadenza ---


@pytest.mark.parametrize(
    ("delta_days", "status", "days"),
    [
        (400, ExpiryStatus.VALID, 400),
        (31, ExpiryStatus.VALID, 31),
        (30, ExpiryStatus.EXPIRING, 30),
        (1, ExpiryStatus.EXPIRING, 1),
        (0, ExpiryStatus.EXPIRING, 0),
        (-5, ExpiryStatus.EXPIRED, -5),
    ],
)
def test_scadenza(delta_days: int, status: ExpiryStatus, days: int) -> None:
    not_after = NOW + timedelta(days=delta_days, hours=1)
    info = check_expiry(NOW - timedelta(days=100), not_after, NOW)
    assert info.status is status
    assert info.days_remaining == days


def test_scaduto_da_poche_ore() -> None:
    info = check_expiry(NOW - timedelta(days=100), NOW - timedelta(hours=2), NOW)
    assert info.status is ExpiryStatus.EXPIRED
    assert info.days_remaining == -1


def test_non_ancora_valido() -> None:
    info = check_expiry(NOW + timedelta(days=2), NOW + timedelta(days=100), NOW)
    assert info.status is ExpiryStatus.NOT_YET_VALID


def test_soglia_personalizzata() -> None:
    not_after = NOW + timedelta(days=60)
    assert check_expiry(NOW, not_after, NOW, warning_days=90).status is ExpiryStatus.EXPIRING
    assert check_expiry(NOW, not_after, NOW, warning_days=10).status is ExpiryStatus.VALID


# --- accoppiamento chiave/certificato ---


def test_chiave_e_certificato_accoppiati(pki) -> None:  # type: ignore[no-untyped-def]
    assert key_matches_certificate(pki["leaf_key"], pki["leaf"])


def test_chiave_e_certificato_non_accoppiati(pki) -> None:  # type: ignore[no-untyped-def]
    assert not key_matches_certificate(pki["root_key"], pki["leaf"])


def test_accoppiamento_con_chiavi_di_tipo_diverso(pki) -> None:  # type: ignore[no-untyped-def]
    assert not key_matches_certificate(ec.generate_private_key(ec.SECP256R1()), pki["leaf"])


# --- catena ---


def test_catena_completa_in_qualsiasi_ordine(pki) -> None:  # type: ignore[no-untyped-def]
    for certs in (
        [pki["leaf"], pki["inter"], pki["root"]],
        [pki["root"], pki["leaf"], pki["inter"]],
    ):
        report = verify_chain(certs)
        assert report.complete
        statuses = {
            certs[link.index].subject.rfc4514_string(): link.status for link in report.links
        }
        assert statuses == {
            "CN=Foglia": LinkStatus.SIGNATURE_OK,
            "CN=Intermedia": LinkStatus.SIGNATURE_OK,
            "CN=Root": LinkStatus.SELF_SIGNED_OK,
        }


def test_indice_dell_emittente(pki) -> None:  # type: ignore[no-untyped-def]
    report = verify_chain([pki["leaf"], pki["inter"], pki["root"]])
    assert [link.issuer_index for link in report.links] == [1, 2, 2]


def test_catena_senza_radice_e_incompleta(pki) -> None:  # type: ignore[no-untyped-def]
    report = verify_chain([pki["leaf"], pki["inter"]])
    assert not report.complete
    assert report.links[0].status is LinkStatus.SIGNATURE_OK
    assert report.links[1].status is LinkStatus.ISSUER_MISSING


def test_certificato_singolo_non_autofirmato(pki) -> None:  # type: ignore[no-untyped-def]
    report = verify_chain([pki["leaf"]])
    assert report.links[0].status is LinkStatus.ISSUER_MISSING
    assert not report.complete


def test_firma_non_valida() -> None:
    root_key, fake_key, leaf_key = (rsa.generate_private_key(65537, 2048) for _ in range(3))
    root = _issue("Root", root_key, "Root", root_key)
    # Stesso nome dell'emittente "Root", ma firmato con un'altra chiave
    forged = _issue("Foglia", leaf_key, "Root", fake_key)
    report = verify_chain([forged, root])
    assert report.links[0].status is LinkStatus.SIGNATURE_INVALID
    assert report.links[0].issuer_index == 1
    assert not report.complete


def test_radice_autofirmata_con_firma_alterata() -> None:
    key, other = rsa.generate_private_key(65537, 2048), rsa.generate_private_key(65537, 2048)
    bad_root = _issue("Root", key, "Root", other)  # dichiara se stesso ma firmato da un altro
    assert verify_chain([bad_root]).links[0].status is LinkStatus.SIGNATURE_INVALID


def test_firma_tra_tipi_di_chiave_diversi() -> None:
    ec_key = ec.generate_private_key(ec.SECP256R1())
    rsa_key = rsa.generate_private_key(65537, 2048)
    ca = _issue("CA EC", ec_key, "CA EC", ec_key)
    leaf = _issue("Foglia", rsa_key, "CA EC", ec_key)
    assert verify_chain([leaf, ca]).complete


# --- servizio ---


def _p12(pki, key, cert, chain) -> bytes:  # type: ignore[no-untyped-def]
    return pkcs12.serialize_key_and_certificates(
        b"x", key, cert, chain, serialization.BestAvailableEncryption(b"pw")
    )


def test_servizio_p12_completo(pki) -> None:  # type: ignore[no-untyped-def]
    data = _p12(pki, pki["leaf_key"], pki["leaf"], [pki["inter"], pki["root"]])
    result = inspect_bytes(data, "a.p12", "pw")
    assert result.key_matches_certificate is True
    assert result.chain.complete
    assert len(result.expiry) == len(result.certificates) == 3
    assert all(e.status is ExpiryStatus.VALID for e in result.expiry)


def test_servizio_p12_con_chiave_non_corrispondente(pki, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # cryptography rifiuta di *creare* un P12 con chiave diversa, ma ne esistono in giro:
    # si simula la lettura di uno di essi.
    bundle = Pkcs12Bundle(pki["root_key"], pki["leaf"], [pki["inter"]])
    monkeypatch.setattr(inspection, "load_pkcs12", lambda data, password: bundle)
    monkeypatch.setattr(inspection, "looks_like_pkcs12", lambda data: True)
    result = inspect_bytes(b"", "a.p12", "pw")
    assert result.key_matches_certificate is False
    assert not result.chain.complete


def test_servizio_pem_non_ha_accoppiamento(pki) -> None:  # type: ignore[no-untyped-def]
    pem = pki["leaf"].public_bytes(serialization.Encoding.PEM)
    result = inspect_bytes(pem, "a.pem")
    assert result.key_matches_certificate is None


def test_servizio_usa_l_orologio_fornito(pki) -> None:  # type: ignore[no-untyped-def]
    pem = pki["leaf"].public_bytes(serialization.Encoding.PEM)
    far_future = datetime.now(UTC) + timedelta(days=3000)
    assert inspect_bytes(pem, "a.pem", now=far_future).expiry[0].status is ExpiryStatus.EXPIRED
