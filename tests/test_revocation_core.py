from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

from certool.core.errors import FormatNotRecognizedError
from certool.core.revocation import (
    Freshness,
    RevocationStatus,
    evaluate_crl,
    load_crl,
    revocation_urls,
)

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    subject: str,
    key: Any,
    issuer: str,
    issuer_key: Any,
    serial: int = 100,
    *extensions: tuple[x509.ExtensionType, bool],
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOW - timedelta(days=100))
        .not_valid_after(NOW + timedelta(days=100))
    )
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical)
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture(scope="module")
def ca_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


@pytest.fixture(scope="module")
def ca(ca_key: rsa.RSAPrivateKey) -> x509.Certificate:
    return _cert("CA Prova", ca_key, "CA Prova", ca_key, 1)


@pytest.fixture(scope="module")
def leaf(ca_key: rsa.RSAPrivateKey) -> x509.Certificate:
    return _cert("Foglia", ec.generate_private_key(ec.SECP256R1()), "CA Prova", ca_key, 100)


def _crl(
    key: Any,
    *,
    issuer: str = "CA Prova",
    this_update: datetime = NOW - timedelta(hours=1),
    next_update: datetime | None = NOW + timedelta(days=3),
    revoked: tuple[tuple[int, x509.ReasonFlags | None, datetime | None], ...] = (),
    extensions: tuple[tuple[x509.ExtensionType, bool], ...] = (),
) -> x509.CertificateRevocationList:
    builder = (
        x509.CertificateRevocationListBuilder().issuer_name(_name(issuer)).last_update(this_update)
    )
    if next_update is not None:
        builder = builder.next_update(next_update)
    for serial, reason, invalidity in revoked:
        entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(NOW - timedelta(days=2))
        )
        if reason is not None:
            entry = entry.add_extension(x509.CRLReason(reason), critical=False)
        if invalidity is not None:
            entry = entry.add_extension(x509.InvalidityDate(invalidity), critical=False)
        builder = builder.add_revoked_certificate(entry.build())
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical)
    return builder.sign(key, hashes.SHA256())


# --- URL nel certificato ---


def _with_urls(
    ca_key: rsa.RSAPrivateKey,
    crl_urls: list[str],
    ocsp_urls: list[str] | None = None,
    issuers: list[str] | None = None,
) -> x509.Certificate:
    extensions: list[tuple[x509.ExtensionType, bool]] = []
    if crl_urls:
        points = [
            x509.DistributionPoint([x509.UniformResourceIdentifier(u)], None, None, None)
            for u in crl_urls
        ]
        extensions.append((x509.CRLDistributionPoints(points), False))
    access = [
        x509.AccessDescription(
            AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(u)
        )
        for u in ocsp_urls or []
    ] + [
        x509.AccessDescription(
            AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(u)
        )
        for u in issuers or []
    ]
    if access:
        extensions.append((x509.AuthorityInformationAccess(access), False))
    return _cert("F", ec.generate_private_key(ec.SECP256R1()), "CA Prova", ca_key, 5, *extensions)


def test_url_dal_certificato(ca_key: rsa.RSAPrivateKey) -> None:
    cert = _with_urls(
        ca_key,
        [
            "http://crl.test/a.crl",
            "https://crl2.test/b.crl",
            "ldap://dir.test/cn=CA",
            "http://crl.test/a.crl",
        ],
        ["http://ocsp.test"],
        ["http://ca.test/ca.cer"],  # caIssuers: non è un URL di revoca
    )
    urls = revocation_urls(cert)
    assert urls.crl == ("http://crl.test/a.crl", "https://crl2.test/b.crl")
    assert urls.ocsp == ("http://ocsp.test",)
    assert urls.unsupported == ("ldap://dir.test/cn=CA",)


def test_nessun_url(ca_key: rsa.RSAPrivateKey) -> None:
    urls = revocation_urls(_with_urls(ca_key, []))
    assert (urls.crl, urls.ocsp, urls.unsupported) == ((), (), ())


def test_numero_massimo_di_url(ca_key: rsa.RSAPrivateKey) -> None:
    cert = _with_urls(ca_key, [f"http://crl{i}.test/a.crl" for i in range(12)])
    assert len(revocation_urls(cert).crl) == 5


def test_punto_di_distribuzione_senza_uri(ca_key: rsa.RSAPrivateKey) -> None:
    point = x509.DistributionPoint(
        None,
        x509.RelativeDistinguishedName([x509.NameAttribute(NameOID.COMMON_NAME, "x")]),
        None,
        [x509.DirectoryName(_name("CA Prova"))],
    )
    cert = _cert(
        "F",
        ec.generate_private_key(ec.SECP256R1()),
        "CA Prova",
        ca_key,
        5,
        (x509.CRLDistributionPoints([point]), False),
    )
    assert revocation_urls(cert).crl == ()


# --- valutazione della CRL ---


def test_certificato_non_elencato_e_valido(ca_key: Any, ca: Any, leaf: Any) -> None:
    check = evaluate_crl(_crl(ca_key, revoked=((999, None, None),)), leaf, ca, NOW)
    assert check.status is RevocationStatus.GOOD
    assert check.entry is None
    assert check.signature_valid
    assert check.freshness is Freshness.FRESH
    assert check.warnings == ()


def test_informazioni_sulla_crl(ca_key: Any, ca: Any, leaf: Any) -> None:
    crl = _crl(ca_key, extensions=((x509.CRLNumber(42), False),))
    check = evaluate_crl(crl, leaf, ca, NOW)
    assert check.crl_number == 42
    assert check.this_update == NOW - timedelta(hours=1)
    assert check.next_update == NOW + timedelta(days=3)
    assert check.crl_issuer == "CN=CA Prova"
    assert not check.is_delta


def test_certificato_revocato_con_motivo_e_data(ca_key: Any, ca: Any, leaf: Any) -> None:
    invalidity = NOW - timedelta(days=10)
    crl = _crl(ca_key, revoked=((100, x509.ReasonFlags.key_compromise, invalidity),))
    check = evaluate_crl(crl, leaf, ca, NOW)
    assert check.status is RevocationStatus.REVOKED
    assert check.entry is not None
    assert check.entry.reason == "compromissione della chiave"
    assert check.entry.reason_code == "key_compromise"
    assert check.entry.date == NOW - timedelta(days=2)
    assert check.entry.invalidity_date == invalidity


def test_revocato_senza_motivo(ca_key: Any, ca: Any, leaf: Any) -> None:
    check = evaluate_crl(_crl(ca_key, revoked=((100, None, None),)), leaf, ca, NOW)
    assert check.status is RevocationStatus.REVOKED
    assert check.entry is not None
    assert check.entry.reason is None


def test_certificato_sospeso(ca_key: Any, ca: Any, leaf: Any) -> None:
    crl = _crl(ca_key, revoked=((100, x509.ReasonFlags.certificate_hold, None),))
    assert evaluate_crl(crl, leaf, ca, NOW).status is RevocationStatus.ON_HOLD


# --- freschezza ---


def test_crl_scaduta_e_certificato_non_elencato_e_indeterminato(
    ca_key: Any, ca: Any, leaf: Any
) -> None:
    crl = _crl(ca_key, this_update=NOW - timedelta(days=9), next_update=NOW - timedelta(days=2))
    check = evaluate_crl(crl, leaf, ca, NOW)
    assert check.freshness is Freshness.EXPIRED
    assert check.status is RevocationStatus.UNKNOWN
    assert any("SCADUTA" in w for w in check.warnings)


def test_crl_scaduta_ma_certificato_elencato_resta_revocato(
    ca_key: Any, ca: Any, leaf: Any
) -> None:
    crl = _crl(
        ca_key,
        this_update=NOW - timedelta(days=9),
        next_update=NOW - timedelta(days=2),
        revoked=((100, x509.ReasonFlags.superseded, None),),
    )
    check = evaluate_crl(crl, leaf, ca, NOW)
    assert check.status is RevocationStatus.REVOKED
    assert any("SCADUTA" in w for w in check.warnings)


@pytest.mark.parametrize("hours_left", [48, 24, 1, 0.01])
def test_crl_che_scade_a_breve_non_genera_avvisi(
    ca_key: Any, ca: Any, leaf: Any, hours_left: float
) -> None:
    """I tempi di rinnovo delle CRL sono stretti per natura: finché è valida, nessun avviso."""
    crl = _crl(ca_key, next_update=NOW + timedelta(hours=hours_left))
    check = evaluate_crl(crl, leaf, ca, NOW)
    assert check.freshness is Freshness.FRESH
    assert check.status is RevocationStatus.GOOD
    assert check.warnings == ()


def test_non_esiste_piu_lo_stato_in_scadenza() -> None:
    assert {f.name for f in Freshness} == {"FRESH", "EXPIRED", "NO_NEXT_UPDATE"}


class _WithoutNextUpdate:
    """Una CRL vera, ma senza nextUpdate (cryptography non permette di crearne una)."""

    next_update_utc = None

    def __init__(self, crl: x509.CertificateRevocationList) -> None:
        self._crl = crl

    def __getattr__(self, name: str) -> Any:
        return getattr(self._crl, name)


def test_crl_senza_prossimo_aggiornamento(ca_key: Any, ca: Any, leaf: Any) -> None:
    check = evaluate_crl(_WithoutNextUpdate(_crl(ca_key)), leaf, ca, NOW)  # type: ignore[arg-type]
    assert check.freshness is Freshness.NO_NEXT_UPDATE
    assert check.next_update is None
    assert check.status is RevocationStatus.GOOD
    assert any("prossimo aggiornamento" in w for w in check.warnings)


def test_data_di_emissione_nel_futuro(ca_key: Any, ca: Any, leaf: Any) -> None:
    crl = _crl(ca_key, this_update=NOW + timedelta(hours=3), next_update=NOW + timedelta(days=3))
    assert any("orologio" in w for w in evaluate_crl(crl, leaf, ca, NOW).warnings)


# --- affidabilità ---


def test_firma_non_valida(ca: Any, leaf: Any) -> None:
    impostor = rsa.generate_private_key(65537, 2048)
    crl = _crl(impostor, revoked=((100, x509.ReasonFlags.key_compromise, None),))
    check = evaluate_crl(crl, leaf, ca, NOW)
    assert not check.signature_valid
    assert check.status is RevocationStatus.UNKNOWN  # un elenco non affidabile non prova nulla
    assert check.entry is None
    assert any("firma della CRL NON è valida" in w for w in check.warnings)


def test_crl_di_un_altro_emittente(ca_key: Any, ca: Any, leaf: Any) -> None:
    crl = _crl(ca_key, issuer="Altra CA")  # firma valida con la chiave giusta, ma nome diverso
    check = evaluate_crl(crl, leaf, ca, NOW)
    assert check.status is RevocationStatus.UNKNOWN
    assert any("non è emessa dall'emittente" in w for w in check.warnings)


def test_crl_differenziale_non_elencato_e_indeterminato(ca_key: Any, ca: Any, leaf: Any) -> None:
    crl = _crl(ca_key, extensions=((x509.DeltaCRLIndicator(41), True),))
    check = evaluate_crl(crl, leaf, ca, NOW)
    assert check.is_delta
    assert check.status is RevocationStatus.UNKNOWN
    assert any("differenziale" in w for w in check.warnings)


def test_crl_differenziale_con_revoca(ca_key: Any, ca: Any, leaf: Any) -> None:
    crl = _crl(
        ca_key,
        revoked=((100, x509.ReasonFlags.key_compromise, None),),
        extensions=((x509.DeltaCRLIndicator(41), True),),
    )
    assert evaluate_crl(crl, leaf, ca, NOW).status is RevocationStatus.REVOKED


def test_fine_sospensione_in_crl_differenziale(ca_key: Any, ca: Any, leaf: Any) -> None:
    crl = _crl(
        ca_key,
        revoked=((100, x509.ReasonFlags.remove_from_crl, None),),
        extensions=((x509.DeltaCRLIndicator(41), True),),
    )
    check = evaluate_crl(crl, leaf, ca, NOW)
    assert check.status is RevocationStatus.UNKNOWN
    assert check.entry is None
    assert any("fine della sospensione" in w for w in check.warnings)


def test_crl_con_ambito_limitato(ca_key: Any, ca: Any, leaf: Any) -> None:
    idp = x509.IssuingDistributionPoint(
        full_name=None,
        relative_name=None,
        only_contains_user_certs=False,
        only_contains_ca_certs=True,
        only_some_reasons=frozenset({x509.ReasonFlags.key_compromise}),
        indirect_crl=False,
        only_contains_attribute_certs=False,
    )
    crl = _crl(ca_key, extensions=((idp, True),))
    warnings = evaluate_crl(crl, leaf, ca, NOW).warnings
    assert any("solo certificati di CA" in w for w in warnings)
    assert any("solo alcuni motivi" in w for w in warnings)


# --- lettura ---


def test_load_crl_pem_e_der(ca_key: Any) -> None:
    crl = _crl(ca_key)
    for encoding in (serialization.Encoding.PEM, serialization.Encoding.DER):
        loaded = load_crl(crl.public_bytes(encoding))
        assert loaded.issuer == crl.issuer


@pytest.mark.parametrize("data", [b"", b"<html>404</html>", b"\x30\x03\x02\x01\x01"])
def test_load_crl_non_valida(data: bytes) -> None:
    with pytest.raises(FormatNotRecognizedError, match="CRL"):
        load_crl(data)
