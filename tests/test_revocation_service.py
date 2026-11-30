import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from certool.core.revocation import Freshness, RevocationStatus
from certool.infrastructure.network import (
    HttpStatusError,
    NetworkTimeoutError,
    Response,
)
from certool.services.revocation import (
    CrlUnavailableError,
    RevocationError,
    RevocationPlan,
    check_crl,
    plan_revocation_check,
)

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER
URL1, URL2 = "http://crl1.test/ca.crl", "http://crl2.test/ca.crl"


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(cn: str, key: Any, issuer_cn: str, issuer_key: Any, serial: int, urls: list[str]) -> Any:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(issuer_cn))
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOW - timedelta(days=10))
        .not_valid_after(NOW + timedelta(days=100))
    )
    if urls:
        points = [
            x509.DistributionPoint([x509.UniformResourceIdentifier(u)], None, None, None)
            for u in urls
        ]
        builder = builder.add_extension(x509.CRLDistributionPoints(points), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture(scope="module")
def pki() -> dict[str, Any]:
    ca_key = rsa.generate_private_key(65537, 2048)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    return {
        "ca_key": ca_key,
        "ca": _cert("CA", ca_key, "CA", ca_key, 1, []),
        "leaf": _cert("Mario Rossi", leaf_key, "CA", ca_key, 77, [URL1, URL2, "ldap://x/y"]),
    }


def _crl_bytes(
    key: Any, *, revoked: tuple[int, ...] = (), next_days: int = 3, issued_hours_ago: int = 1
) -> bytes:
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(_name("CA"))
        .last_update(NOW - timedelta(hours=issued_hours_ago))
        .next_update(NOW + timedelta(days=next_days))
    )
    for serial in revoked:
        entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(NOW - timedelta(days=1))
            .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False)
            .build()
        )
        builder = builder.add_revoked_certificate(entry)
    return builder.sign(key, hashes.SHA256()).public_bytes(DER)


class FakeNetwork:
    """Sostituisce la rete: registra gli URL richiesti e risponde con dati preparati."""

    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, url: str, **kwargs: Any) -> Response:
        self.calls.append((url, kwargs))
        result = self.responses[url]
        if isinstance(result, Exception):
            raise result
        return Response(result, "application/pkix-crl", url)


def _p12(tmp_path: Path, pki: dict[str, Any], with_ca: bool = True) -> Path:
    path = tmp_path / "c.p12"
    path.write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"x",
            None,
            pki["leaf"],
            [pki["ca"]] if with_ca else None,
            serialization.BestAvailableEncryption(b"pw"),
        )
    )
    return path


# --- piano (senza rete) ---


def test_piano_elenca_gli_url_del_certificato(pki: dict[str, Any], tmp_path: Path) -> None:
    plan = plan_revocation_check(_p12(tmp_path, pki), "pw", 0)
    assert plan.subject == "Mario Rossi"
    assert plan.crl_urls == (URL1, URL2)
    assert plan.unsupported_urls == ("ldap://x/y",)
    assert plan.problem is None
    assert plan.can_check_crl


def test_piano_senza_emittente_nel_file(pki: dict[str, Any], tmp_path: Path) -> None:
    plan = plan_revocation_check(_p12(tmp_path, pki, with_ca=False), "pw", 0)
    assert not plan.can_check_crl
    assert plan.problem is not None
    assert "emittente (CN=CA) non è nel file" in plan.problem
    assert plan.issuer_missing  # l'utente può rimediare scegliendo il file della CA
    assert plan.issuer_name == "CN=CA"


def test_piano_per_una_radice_autofirmata(pki: dict[str, Any], tmp_path: Path) -> None:
    plan = plan_revocation_check(_p12(tmp_path, pki), "pw", 1)
    assert not plan.can_check_crl
    assert plan.problem is not None
    assert "radice autofirmata" in plan.problem


def test_piano_senza_punti_di_distribuzione(pki: dict[str, Any], tmp_path: Path) -> None:
    bare = _cert("Senza", ec.generate_private_key(ec.SECP256R1()), "CA", pki["ca_key"], 5, [])
    path = tmp_path / "b.pem"
    path.write_bytes(bare.public_bytes(PEM) + pki["ca"].public_bytes(PEM))
    plan = plan_revocation_check(path, None, 0)
    assert not plan.can_check_crl
    assert plan.problem is not None
    assert "nessun punto di distribuzione" in plan.problem


def test_piano_con_indice_fuori_intervallo(pki: dict[str, Any], tmp_path: Path) -> None:
    with pytest.raises(RevocationError, match="non è presente"):
        plan_revocation_check(_p12(tmp_path, pki), "pw", 9)


def test_il_piano_non_usa_la_rete(
    pki: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("il piano non deve usare la rete")

    monkeypatch.setattr("certool.infrastructure.network.fetch", forbidden)
    plan_revocation_check(_p12(tmp_path, pki), "pw", 0)


# --- verifica ---


def test_certificato_valido(pki: dict[str, Any], tmp_path: Path) -> None:
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    crl_data = _crl_bytes(pki["ca_key"], revoked=(999,))
    fake = FakeNetwork({URL1: crl_data})
    outcome = check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert outcome.check.status is RevocationStatus.GOOD
    assert outcome.data == crl_data  # la CRL scaricata è disponibile per analisi e salvataggio
    assert outcome.url == URL1
    assert outcome.failed_attempts == ()
    assert [call[0] for call in fake.calls] == [URL1]  # si ferma al primo URL riuscito
    assert "pkix-crl" in fake.calls[0][1]["accept"]


def test_certificato_revocato(pki: dict[str, Any], tmp_path: Path) -> None:
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    fake = FakeNetwork({URL1: _crl_bytes(pki["ca_key"], revoked=(77,))})
    outcome = check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert outcome.check.status is RevocationStatus.REVOKED
    assert outcome.check.entry is not None
    assert outcome.check.entry.reason == "compromissione della chiave"


def test_se_il_primo_url_fallisce_prova_il_secondo(pki: dict[str, Any], tmp_path: Path) -> None:
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    fake = FakeNetwork(
        {
            URL1: NetworkTimeoutError("Il server non ha risposto in tempo."),
            URL2: _crl_bytes(pki["ca_key"]),
        }
    )
    outcome = check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert outcome.url == URL2
    assert [(a.url, a.error) for a in outcome.failed_attempts] == [
        (URL1, "Il server non ha risposto in tempo.")
    ]
    assert [c[0] for c in fake.calls] == [URL1, URL2]


def test_risposta_che_non_e_una_crl_e_scartata(pki: dict[str, Any], tmp_path: Path) -> None:
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    fake = FakeNetwork({URL1: b"<html>Pagina di errore</html>", URL2: _crl_bytes(pki["ca_key"])})
    outcome = check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert outcome.url == URL2
    assert "non è una CRL valida" in outcome.failed_attempts[0].error


def test_tutti_gli_url_falliscono(pki: dict[str, Any], tmp_path: Path) -> None:
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    fake = FakeNetwork({URL1: HttpStatusError(404), URL2: NetworkTimeoutError("lento")})
    with pytest.raises(CrlUnavailableError) as info:
        check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert [a.url for a in info.value.attempts] == [URL1, URL2]
    assert "404" in str(info.value)
    assert URL2 in str(info.value)


def test_crl_con_firma_non_valida_si_prova_il_resto(pki: dict[str, Any], tmp_path: Path) -> None:
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    impostor = rsa.generate_private_key(65537, 2048)
    fake = FakeNetwork({URL1: _crl_bytes(impostor), URL2: _crl_bytes(pki["ca_key"])})
    outcome = check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert outcome.url == URL2
    assert outcome.check.signature_valid
    assert fake.calls[0][0] == URL1


def test_se_nessuna_crl_ha_la_firma_valida_si_restituisce_la_prima_con_avviso(
    pki: dict[str, Any], tmp_path: Path
) -> None:
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    impostor = rsa.generate_private_key(65537, 2048)
    fake = FakeNetwork({URL1: _crl_bytes(impostor, revoked=(77,)), URL2: _crl_bytes(impostor)})
    outcome = check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert outcome.url == URL1
    assert outcome.check.status is RevocationStatus.UNKNOWN
    assert not outcome.check.signature_valid


def test_crl_scaduta_viene_segnalata(pki: dict[str, Any], tmp_path: Path) -> None:
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    fake = FakeNetwork({URL1: _crl_bytes(pki["ca_key"], next_days=-1, issued_hours_ago=100)})
    outcome = check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert outcome.check.freshness is Freshness.EXPIRED
    assert any("SCADUTA" in w for w in outcome.check.warnings)


# --- il vincolo «solo gli URL del certificato, solo dopo il piano» ---


def test_url_estranei_al_certificato_non_vengono_contattati(
    pki: dict[str, Any], tmp_path: Path
) -> None:
    path = _p12(tmp_path, pki)
    real = plan_revocation_check(path, "pw", 0)
    forged = RevocationPlan(
        subject=real.subject,
        crl_urls=("http://evil.test/x.crl", URL1),
        ocsp_urls=(),
        unsupported_urls=(),
        problem=None,
    )
    fake = FakeNetwork({URL1: _crl_bytes(pki["ca_key"]), "http://evil.test/x.crl": b"x"})
    check_crl(forged, path, "pw", 0, fetch=fake, now=NOW)
    assert [c[0] for c in fake.calls] == [URL1]


def test_piano_con_soli_url_estranei_non_contatta_nulla(
    pki: dict[str, Any], tmp_path: Path
) -> None:
    path = _p12(tmp_path, pki)
    forged = RevocationPlan("x", ("http://evil.test/x.crl",), (), (), None)
    fake = FakeNetwork({})
    with pytest.raises(RevocationError, match="non corrispondono"):
        check_crl(forged, path, "pw", 0, fetch=fake, now=NOW)
    assert fake.calls == []


def test_piano_con_problema_non_contatta_nulla(pki: dict[str, Any], tmp_path: Path) -> None:
    path = _p12(tmp_path, pki, with_ca=False)
    plan = plan_revocation_check(path, "pw", 0)
    fake = FakeNetwork({URL1: _crl_bytes(pki["ca_key"])})
    with pytest.raises(RevocationError, match="emittente"):
        check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert fake.calls == []


def test_non_si_invia_nulla_del_certificato(pki: dict[str, Any], tmp_path: Path) -> None:
    """Per la CRL la richiesta è un semplice GET: solo l'URL e l'intestazione Accept."""
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    fake = FakeNetwork({URL1: _crl_bytes(pki["ca_key"])})
    check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    (_, kwargs) = fake.calls[0]
    assert set(kwargs) == {"accept"}  # niente body, niente metodo POST, nessun altro dato


def test_il_log_non_contiene_url_ne_nomi(
    pki: dict[str, Any], tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    fake = FakeNetwork({URL1: _crl_bytes(pki["ca_key"], revoked=(77,))})
    with caplog.at_level(logging.DEBUG, logger="certool"):
        check_crl(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert "revoked" in caplog.text
    for secret in ("crl1.test", "Mario Rossi", "pw", str(tmp_path)):
        assert secret not in caplog.text
