import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from certool.core.errors import CerToolError
from certool.core.ocsp import ResponderRole
from certool.core.revocation import RevocationStatus
from certool.infrastructure.network import HttpStatusError, NetworkTimeoutError, Response
from certool.services.revocation import (
    OcspUnavailableError,
    RevocationError,
    RevocationMethod,
    RevocationPlan,
    check_ocsp,
    plan_revocation_check,
)

NOW = datetime.now(UTC).replace(microsecond=0)  # produced_at lo fissa la libreria: ora reale
DER, PEM = serialization.Encoding.DER, serialization.Encoding.PEM
OCSP1, OCSP2 = "http://ocsp1.test", "http://ocsp2.test"
CRL_URL = "http://crl.test/ca.crl"


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    cn: str,
    key: Any,
    issuer_cn: str,
    issuer_key: Any,
    serial: int,
    ocsp_urls: list[str] | None = None,
    crl_urls: list[str] | None = None,
    eku_ocsp: bool = False,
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
    if ocsp_urls:
        access = [
            x509.AccessDescription(
                AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(u)
            )
            for u in ocsp_urls
        ]
        builder = builder.add_extension(x509.AuthorityInformationAccess(access), critical=False)
    if crl_urls:
        points = [
            x509.DistributionPoint([x509.UniformResourceIdentifier(u)], None, None, None)
            for u in crl_urls
        ]
        builder = builder.add_extension(x509.CRLDistributionPoints(points), critical=False)
    if eku_ocsp:
        eku = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING])
        builder = builder.add_extension(eku, critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture(scope="module")
def pki() -> dict[str, Any]:
    ca_key = rsa.generate_private_key(65537, 2048)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    return {
        "ca_key": ca_key,
        "ca": _cert("CA", ca_key, "CA", ca_key, 1),
        "leaf": _cert("Mario Rossi", leaf_key, "CA", ca_key, 77, [OCSP1, OCSP2, "ldap://x/y"]),
    }


def _answer(
    pki: dict[str, Any],
    *,
    signer_key: Any = None,
    signer_cert: Any = None,
    include: list[Any] | None = None,
    status: ocsp.OCSPCertStatus = ocsp.OCSPCertStatus.GOOD,
    revoked_at: datetime | None = None,
    reason: x509.ReasonFlags | None = None,
    next_update: datetime = NOW + timedelta(days=1),
) -> bytes:
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=pki["leaf"],
        issuer=pki["ca"],
        algorithm=hashes.SHA1(),
        cert_status=status,
        this_update=NOW - timedelta(hours=1),
        next_update=next_update,
        revocation_time=revoked_at,
        revocation_reason=reason,
    )
    cert = signer_cert or pki["ca"]
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.NAME, cert)
    if include:
        builder = builder.certificates(include)
    return builder.sign(signer_key or pki["ca_key"], hashes.SHA256()).public_bytes(DER)


class FakeNetwork:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, url: str, **kwargs: Any) -> Response:
        self.calls.append((url, kwargs))
        result = self.responses[url]
        if isinstance(result, Exception):
            raise result
        return Response(result, "application/ocsp-response", url)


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


def _run(tmp_path: Path, pki: dict[str, Any], fake: FakeNetwork, **kwargs: Any) -> Any:
    path = _p12(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0)
    return check_ocsp(plan, path, "pw", 0, fetch=fake, now=NOW, **kwargs)


# --- piano ---


def test_il_piano_elenca_i_server_ocsp(pki: dict[str, Any], tmp_path: Path) -> None:
    plan = plan_revocation_check(_p12(tmp_path, pki), "pw", 0)
    assert plan.ocsp_urls == (OCSP1, OCSP2)
    assert plan.unsupported_urls == ("ldap://x/y",)
    assert plan.can_check_ocsp
    assert not plan.can_check_crl  # questo certificato ha solo l'AIA OCSP
    assert plan.unavailable_reason(RevocationMethod.OCSP) is None


def test_motivo_per_cui_un_metodo_non_e_disponibile(pki: dict[str, Any], tmp_path: Path) -> None:
    plan = plan_revocation_check(_p12(tmp_path, pki), "pw", 0)
    reason = plan.unavailable_reason(RevocationMethod.CRL)
    assert reason is not None
    assert "nessun punto di distribuzione della CRL" in reason
    assert "Puoi provare la verifica OCSP" in reason  # suggerisce l'altra via


def test_certificato_con_solo_crl_suggerisce_la_crl(pki: dict[str, Any], tmp_path: Path) -> None:
    only_crl = _cert("C", ec.generate_private_key(ec.SECP256R1()), "CA", pki["ca_key"], 5,
                     crl_urls=[CRL_URL])  # fmt: skip
    path = tmp_path / "c.pem"
    path.write_bytes(only_crl.public_bytes(PEM) + pki["ca"].public_bytes(PEM))
    plan = plan_revocation_check(path, None, 0)
    assert plan.can_check_crl
    assert not plan.can_check_ocsp
    reason = plan.unavailable_reason(RevocationMethod.OCSP)
    assert reason is not None
    assert "nessun server OCSP" in reason
    assert "Puoi provare la verifica con la CRL" in reason


def test_senza_alcun_url_il_piano_lo_dice(pki: dict[str, Any], tmp_path: Path) -> None:
    bare = _cert("Senza", ec.generate_private_key(ec.SECP256R1()), "CA", pki["ca_key"], 5)
    path = tmp_path / "b.pem"
    path.write_bytes(bare.public_bytes(PEM) + pki["ca"].public_bytes(PEM))
    plan = plan_revocation_check(path, None, 0)
    assert plan.problem is not None
    assert "né server OCSP" in plan.problem
    assert not plan.issuer_missing


# --- la richiesta ---


def test_la_richiesta_e_un_post_con_il_solo_identificativo(
    pki: dict[str, Any], tmp_path: Path
) -> None:
    fake = FakeNetwork({OCSP1: _answer(pki)})
    _run(tmp_path, pki, fake)
    (url, kwargs) = fake.calls[0]
    assert url == OCSP1
    assert set(kwargs) == {"method", "body", "content_type", "accept"}  # nient'altro
    assert kwargs["method"] == "POST"
    assert kwargs["content_type"] == "application/ocsp-request"
    assert kwargs["accept"] == "application/ocsp-response"
    request = ocsp.load_der_ocsp_request(kwargs["body"])
    assert request.serial_number == pki["leaf"].serial_number
    assert len(request.extensions) == 0
    assert pki["leaf"].public_bytes(DER) not in kwargs["body"]


# --- esiti ---


def test_certificato_valido(pki: dict[str, Any], tmp_path: Path) -> None:
    answer = _answer(pki)
    fake = FakeNetwork({OCSP1: answer})
    outcome = _run(tmp_path, pki, fake)
    assert outcome.data == answer  # la risposta ricevuta, per analizzarla o salvarla
    assert outcome.check.status is RevocationStatus.GOOD
    assert outcome.check.signature_valid
    assert outcome.check.responder_role is ResponderRole.ISSUER
    assert outcome.url == OCSP1
    assert outcome.failed_attempts == ()
    assert [c[0] for c in fake.calls] == [OCSP1]  # si ferma al primo che risponde


def test_certificato_revocato(pki: dict[str, Any], tmp_path: Path) -> None:
    data = _answer(
        pki,
        status=ocsp.OCSPCertStatus.REVOKED,
        revoked_at=NOW - timedelta(days=2),
        reason=x509.ReasonFlags.superseded,
    )
    outcome = _run(tmp_path, pki, FakeNetwork({OCSP1: data}))
    assert outcome.check.status is RevocationStatus.REVOKED
    assert outcome.check.entry is not None
    assert outcome.check.entry.reason == "sostituito"


def test_risponditore_delegato(pki: dict[str, Any], tmp_path: Path) -> None:
    delegate_key = rsa.generate_private_key(65537, 2048)
    delegate = _cert("Risponditore", delegate_key, "CA", pki["ca_key"], 9, eku_ocsp=True)
    data = _answer(pki, signer_key=delegate_key, signer_cert=delegate, include=[delegate])
    outcome = _run(tmp_path, pki, FakeNetwork({OCSP1: data}))
    assert outcome.check.status is RevocationStatus.GOOD
    assert outcome.check.responder_role is ResponderRole.DELEGATED


# --- più server, errori ---


def test_se_il_primo_server_fallisce_prova_il_secondo(pki: dict[str, Any], tmp_path: Path) -> None:
    timeout = NetworkTimeoutError("Il server non ha risposto in tempo.")
    fake = FakeNetwork({OCSP1: timeout, OCSP2: _answer(pki)})
    outcome = _run(tmp_path, pki, fake)
    assert outcome.url == OCSP2
    assert [(a.url, a.error) for a in outcome.failed_attempts] == [
        (OCSP1, "Il server non ha risposto in tempo.")
    ]


def test_esito_non_riuscito_del_server_viene_spiegato(pki: dict[str, Any], tmp_path: Path) -> None:
    busy = ocsp.OCSPResponseBuilder.build_unsuccessful(
        ocsp.OCSPResponseStatus.TRY_LATER
    ).public_bytes(DER)
    outcome = _run(tmp_path, pki, FakeNetwork({OCSP1: busy, OCSP2: _answer(pki)}))
    assert outcome.url == OCSP2
    assert "riprova più tardi" in outcome.failed_attempts[0].error


def test_risposta_che_non_e_ocsp_e_scartata(pki: dict[str, Any], tmp_path: Path) -> None:
    outcome = _run(tmp_path, pki, FakeNetwork({OCSP1: b"<html>404</html>", OCSP2: _answer(pki)}))
    assert outcome.url == OCSP2
    assert "OCSP" in outcome.failed_attempts[0].error


def test_tutti_i_server_falliscono(pki: dict[str, Any], tmp_path: Path) -> None:
    fake = FakeNetwork({OCSP1: HttpStatusError(503), OCSP2: NetworkTimeoutError("lento")})
    with pytest.raises(OcspUnavailableError) as info:
        _run(tmp_path, pki, fake)
    assert [a.url for a in info.value.attempts] == [OCSP1, OCSP2]
    assert "503" in str(info.value)
    assert "risposta OCSP" in str(info.value)


def test_firma_non_valida_si_prova_il_resto(pki: dict[str, Any], tmp_path: Path) -> None:
    impostor = rsa.generate_private_key(65537, 2048)
    fake_ca = _cert("CA", impostor, "CA", impostor, 1)  # stesso nome, altra chiave
    forged = _answer(
        pki,
        signer_key=impostor,
        signer_cert=fake_ca,
        status=ocsp.OCSPCertStatus.REVOKED,
        revoked_at=NOW,
    )
    outcome = _run(tmp_path, pki, FakeNetwork({OCSP1: forged, OCSP2: _answer(pki)}))
    assert outcome.url == OCSP2
    assert outcome.check.status is RevocationStatus.GOOD


def test_se_nessuna_firma_e_valida_si_restituisce_la_prima_con_avviso(
    pki: dict[str, Any], tmp_path: Path
) -> None:
    impostor = rsa.generate_private_key(65537, 2048)
    fake_ca = _cert("CA", impostor, "CA", impostor, 1)
    forged = _answer(
        pki,
        signer_key=impostor,
        signer_cert=fake_ca,
        status=ocsp.OCSPCertStatus.REVOKED,
        revoked_at=NOW,
    )
    outcome = _run(tmp_path, pki, FakeNetwork({OCSP1: forged, OCSP2: forged}))
    assert outcome.url == OCSP1
    assert outcome.check.status is RevocationStatus.UNKNOWN  # la revoca non è creduta
    assert not outcome.check.signature_valid
    assert any("NON è valida" in w for w in outcome.check.warnings)


# --- emittente dal file della CA ---


def test_con_il_file_della_ca(pki: dict[str, Any], tmp_path: Path) -> None:
    path = _p12(tmp_path, pki, with_ca=False)
    ca_file = tmp_path / "ca.cer"
    ca_file.write_bytes(pki["ca"].public_bytes(DER))
    assert plan_revocation_check(path, "pw", 0).issuer_missing
    plan = plan_revocation_check(path, "pw", 0, [ca_file])
    fake = FakeNetwork({OCSP1: _answer(pki)})
    outcome = check_ocsp(plan, path, "pw", 0, extra_issuer_files=[ca_file], fetch=fake, now=NOW)
    assert outcome.check.status is RevocationStatus.GOOD


# --- il vincolo «solo i server del certificato, solo dopo il piano» ---


def test_server_estranei_al_certificato_non_vengono_contattati(
    pki: dict[str, Any], tmp_path: Path
) -> None:
    path = _p12(tmp_path, pki)
    real = plan_revocation_check(path, "pw", 0)
    forged = RevocationPlan(real.subject, (), ("http://evil.test", OCSP1), (), None)
    fake = FakeNetwork({OCSP1: _answer(pki), "http://evil.test": b"x"})
    check_ocsp(forged, path, "pw", 0, fetch=fake, now=NOW)
    assert [c[0] for c in fake.calls] == [OCSP1]


def test_piano_con_soli_server_estranei_non_contatta_nulla(
    pki: dict[str, Any], tmp_path: Path
) -> None:
    path = _p12(tmp_path, pki)
    forged = RevocationPlan("x", (), ("http://evil.test",), (), None)
    fake = FakeNetwork({})
    with pytest.raises(RevocationError, match="non corrispondono"):
        check_ocsp(forged, path, "pw", 0, fetch=fake, now=NOW)
    assert fake.calls == []


def test_piano_con_problema_non_contatta_nulla(pki: dict[str, Any], tmp_path: Path) -> None:
    path = _p12(tmp_path, pki, with_ca=False)
    plan = plan_revocation_check(path, "pw", 0)
    fake = FakeNetwork({OCSP1: _answer(pki)})
    with pytest.raises(RevocationError, match="emittente"):
        check_ocsp(plan, path, "pw", 0, fetch=fake, now=NOW)
    assert fake.calls == []


def test_il_piano_per_la_crl_non_autorizza_l_ocsp(pki: dict[str, Any], tmp_path: Path) -> None:
    """Un piano con soli URL CRL non permette di interrogare l'OCSP, e viceversa."""
    path = _p12(tmp_path, pki)
    only_crl = RevocationPlan("x", (CRL_URL,), (), (), None)
    fake = FakeNetwork({})
    with pytest.raises(CerToolError):
        check_ocsp(only_crl, path, "pw", 0, fetch=fake, now=NOW)
    assert fake.calls == []


# --- log ---


def test_il_log_non_contiene_url_ne_nomi(
    pki: dict[str, Any], tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    fake = FakeNetwork({OCSP1: _answer(pki)})
    with caplog.at_level(logging.DEBUG, logger="certool"):
        _run(tmp_path, pki, fake)
    assert "good" in caplog.text
    for secret in ("ocsp1.test", "Mario Rossi", "pw", str(tmp_path)):
        assert secret not in caplog.text
