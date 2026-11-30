"""Gruppi B (campi base e algoritmi), D (revoca), G (identificatori), H (validity assured), I."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, padding, rsa
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID, ObjectIdentifier

from certool.core import der
from certool.core.conformity import (
    CATALOG,
    ConformityConfig,
    EditionBasis,
    SubjectKind,
    Verdict,
    evaluate,
)
from certool.core.conformity.rules_names import b01, b02, b19
from test_conformity import (
    ESI4,
    GOOD_QC,
    NOW,
    QCP_L,
    _oid,
    _seq,
    finding,
    make_cert,
    stmt,
    verdicts,
)

V = Verdict
REG = EditionBasis.REGULATION
LATEST = EditionBasis.LATEST
OI = ObjectIdentifier("2.5.4.97")
RFC3739 = "1.3.6.1.5.5.7.11.2"
NATURAL, LEGAL = "0.4.0.194121.1.1", "0.4.0.194121.1.2"
VA = ObjectIdentifier("0.4.0.194121.2.1")
NO_REV = ObjectIdentifier("2.5.29.56")
NULL = b"\x05\x00"

_RSA_2048 = rsa.generate_private_key(65537, 2048)
_RSA_3072 = rsa.generate_private_key(65537, 3072)
_RSA_1024 = rsa.generate_private_key(65537, 1024)
_RSA_E3 = rsa.generate_private_key(3, 2048)
_ED = ed25519.Ed25519PrivateKey.generate()
_CA_RSA = rsa.generate_private_key(65537, 2048)


def attr(oid: ObjectIdentifier, value: str) -> x509.NameAttribute:
    return x509.NameAttribute(oid, value)


def natural(
    *extra: x509.NameAttribute, drop: tuple[ObjectIdentifier, ...] = ()
) -> list[x509.NameAttribute]:
    base = [
        attr(NameOID.COUNTRY_NAME, "IT"),
        attr(NameOID.GIVEN_NAME, "Mario"),
        attr(NameOID.SURNAME, "Rossi"),
        attr(NameOID.SERIAL_NUMBER, "TINIT-RSSMRA80A01H501U"),
        attr(NameOID.COMMON_NAME, "Mario Rossi"),
    ]
    return [a for a in base if a.oid not in drop] + list(extra)


def legal(org_id: str = "VATIT-01234567890", **kw: str) -> list[x509.NameAttribute]:
    return [
        attr(NameOID.COUNTRY_NAME, kw.get("country", "IT")),
        attr(NameOID.ORGANIZATION_NAME, kw.get("org", "Esempio S.p.A.")),
        attr(OI, org_id),
        attr(NameOID.COMMON_NAME, "Esempio S.p.A."),
    ]


def semantics(oid: str, *urls: str) -> bytes:
    parts = [_oid(oid)]
    if urls:
        parts.append(_seq(*[der.encode_tlv(0x86, u.encode()) for u in urls]))
    return stmt(RFC3739, _seq(*parts))


def legal_cert(org_id: str = "VATIT-01234567890", **kw: object) -> x509.Certificate:
    qc = [stmt(ESI4 + "1"), stmt(ESI4 + "4"), semantics(LEGAL)]
    return make_cert(subject=legal(org_id), qc=qc, pols=(QCP_L,), **kw)  # type: ignore[arg-type]


def v(cert: x509.Certificate, basis: EditionBasis = REG, **config: object) -> dict[str, Verdict]:
    return verdicts(cert, edition_basis=basis, **config)


def f(cert: x509.Certificate, check_id: str, basis: EditionBasis = REG, **config: object):  # type: ignore[no-untyped-def]
    return finding(cert, check_id, edition_basis=basis, **config)


# --- il certificato di riferimento resta conforme con tutto il catalogo ---


@pytest.mark.parametrize("basis", [REG, LATEST])
def test_certificato_di_riferimento_conforme_con_tutti_i_controlli(basis: EditionBasis) -> None:
    report = evaluate(make_cert(), ConformityConfig(edition_basis=basis), NOW)
    bad = [
        (x.check_id, x.verdict, x.found[:80])
        for x in report.findings
        if x.verdict in (V.FAIL, V.WARN)
    ]
    assert bad == []
    assert len(report.findings) == len(CATALOG) > 80
    by_id = {x.check_id: x for x in report.findings}
    for check_id in ("I-01", "I-03", "I-06", "I-07"):
        assert by_id[check_id].verdict is V.NOT_ASSESSABLE and by_id[check_id].needs
    assert by_id["I-08"].verdict is V.NOT_APPLICABLE  # nessun QcIdentMethod
    assert by_id["B-03"].verdict is V.PASS and by_id["B-04"].verdict is V.PASS


# --- B-01, B-02 ---


def test_b01_versione() -> None:
    assert v(make_cert())["B-01"] is V.PASS
    v1 = SimpleNamespace(cert=SimpleNamespace(version=x509.Version.v1))
    assert b01(v1).verdict is V.FAIL  # type: ignore[arg-type]
    assert "v1" in b01(v1).found  # type: ignore[arg-type]


def test_b02_numero_di_serie_e_unicita_nel_regolamento() -> None:
    cert = make_cert()
    regulation = f(cert, "B-02", REG)
    assert regulation.verdict is V.PASS and "GEN-4.2.6-01" in regulation.found  # type: ignore[attr-defined]
    assert regulation.needs  # type: ignore[attr-defined]
    latest = f(cert, "B-02", LATEST)
    assert latest.verdict is V.PASS and "GEN-4.2.6-01" not in latest.found and not latest.needs  # type: ignore[attr-defined]
    too_long = SimpleNamespace(cert=SimpleNamespace(serial_number=2**170), edition="latest")
    assert b02(too_long).verdict is V.FAIL  # type: ignore[arg-type]
    assert "ottetti" in b02(too_long).found  # type: ignore[arg-type]
    negative = SimpleNamespace(cert=SimpleNamespace(serial_number=-5), edition="latest")
    assert "positivo" in b02(negative).found  # type: ignore[arg-type]


# --- B-03: algoritmo di firma ---


def _signed(**kw: object) -> x509.Certificate:
    return make_cert(**kw)  # type: ignore[arg-type]


def test_b03_ecdsa_sha256_e_sha3_sono_raccomandati() -> None:
    for algorithm in (hashes.SHA256(), hashes.SHA384(), hashes.SHA3_256()):
        cert = _signed(sign_hash=algorithm)
        assert v(cert, REG)["B-03"] is V.PASS and v(cert, LATEST)["B-03"] is V.PASS


def test_b03_rsa_pkcs1_e_legacy_ma_non_un_errore() -> None:
    cert = _signed(sign_key=_CA_RSA)
    assert v(cert, REG)["B-03"] is V.WARN and "legacy" in f(cert, "B-03", REG).found  # type: ignore[attr-defined]
    assert v(cert, LATEST)["B-03"] is V.INFO


def test_b03_rsa_pss_e_raccomandato() -> None:
    pss = padding.PSS(padding.MGF1(hashes.SHA256()), 32)
    cert = _signed(sign_key=_CA_RSA, sign_padding=pss)
    assert v(cert, REG)["B-03"] is V.PASS and v(cert, LATEST)["B-03"] is V.PASS


def test_b03_eddsa_non_e_negli_acm_ma_lo_e_in_ts_119_312() -> None:
    cert = _signed(sign_key=_ED)
    regulation = f(cert, "B-03", REG)
    assert regulation.verdict is V.FAIL and regulation.basis.value == "derivata"  # type: ignore[attr-defined]
    assert "EdDSA non è elencato" in regulation.found  # type: ignore[attr-defined]
    assert v(cert, LATEST)["B-03"] is V.PASS


def test_b03_sha1() -> None:
    try:
        cert = _signed(sign_key=_CA_RSA, sign_hash=hashes.SHA1())
    except Exception:  # noqa: BLE001 - la libreria può rifiutare di firmare con SHA-1
        cert = None
    if cert is not None:
        assert v(cert, REG)["B-03"] is V.FAIL and v(cert, LATEST)["B-03"] is V.WARN
        assert "non è una funzione hash agreed" in f(cert, "B-03", REG).found  # type: ignore[attr-defined]
    # in ogni caso la classificazione dell'hash è verificata direttamente
    from certool.core.conformity.rules_crypto import _hash_part

    class _Ctx(SimpleNamespace):
        pass

    base = _Ctx(edition="reg", cert=SimpleNamespace(not_valid_before_utc=NOW))
    assert _hash_part(base, "sha1")[0] is V.FAIL  # type: ignore[arg-type]
    assert _hash_part(base, "md5")[0] is V.FAIL  # type: ignore[arg-type]
    assert _hash_part(base, "sha3-224")[0] is V.WARN  # non elencato nel catalogo: da riscontrare  # type: ignore[arg-type]
    assert _hash_part(base, "sha512-256")[0] is V.WARN  # type: ignore[arg-type]
    assert _hash_part(base, "sha256")[0] is V.PASS  # type: ignore[arg-type]
    later = _Ctx(edition="latest", cert=SimpleNamespace(not_valid_before_utc=NOW))
    assert _hash_part(later, "sha1")[0] is V.WARN  # type: ignore[arg-type]


def test_b03_sha224_dipende_dalla_data() -> None:
    late = _signed(sign_hash=hashes.SHA224())  # notBefore nel 2026
    assert v(late, REG)["B-03"] is V.FAIL and v(late, LATEST)["B-03"] is V.INFO
    early = _signed(
        sign_hash=hashes.SHA224(),
        not_before=datetime(2025, 6, 1, tzinfo=UTC),
        not_after=datetime(2026, 6, 1, tzinfo=UTC),
    )
    assert v(early, REG)["B-03"] is V.WARN  # L[2025], ancora agreed fino al 31/12/2025
    assert "L[2025]" in f(early, "B-03", REG).found  # type: ignore[attr-defined]


# --- B-04: chiave del soggetto ---


@pytest.mark.parametrize(
    ("key", "reg", "latest"),
    [
        (_RSA_3072, V.PASS, V.PASS),
        (_RSA_2048, V.INFO, V.INFO),  # legacy: la data si valuta in B-04b
        (_RSA_1024, V.FAIL, V.WARN),
        (ec.generate_private_key(ec.SECP256R1()), V.PASS, V.PASS),
        (ec.generate_private_key(ec.SECP384R1()), V.PASS, V.PASS),
        (ec.generate_private_key(ec.BrainpoolP256R1()), V.PASS, V.PASS),
        (ec.generate_private_key(ec.SECP256K1()), V.FAIL, V.WARN),
        (ec.generate_private_key(ec.SECP224R1()), V.FAIL, V.WARN),
        (_ED, V.FAIL, V.PASS),
    ],
)
def test_b04_chiavi(key: object, reg: Verdict, latest: Verdict) -> None:
    cert = make_cert(subject_key=key)
    assert v(cert, REG)["B-04"] is reg
    assert v(cert, LATEST)["B-04"] is latest


def test_b04_dsa() -> None:
    legacy = make_cert(subject_key=dsa.generate_private_key(2048))
    assert v(legacy, REG)["B-04"] is V.INFO  # p 2048, q 256: legacy
    weak = make_cert(subject_key=dsa.generate_private_key(1024))
    assert v(weak, REG)["B-04"] is V.FAIL and v(weak, LATEST)["B-04"] is V.WARN


def test_b04a_esponente_rsa() -> None:
    assert v(make_cert(subject_key=_RSA_2048))["B-04a"] is V.PASS
    bad = make_cert(subject_key=_RSA_E3)
    assert v(bad, REG)["B-04a"] is V.FAIL and v(bad, LATEST)["B-04a"] is V.WARN
    assert "maggiore di 2^16" in f(bad, "B-04a", REG).found  # type: ignore[attr-defined]
    assert v(make_cert())["B-04a"] is V.NOT_APPLICABLE  # chiave EC


def test_b04b_rsa_legacy_e_date() -> None:
    cert = make_cert(subject_key=_RSA_2048)  # notBefore nel 2026, scade nel 2028
    assert v(cert, REG)["B-04b"] is V.FAIL
    assert "31/12/2025" in f(cert, "B-04b", REG).found  # type: ignore[attr-defined]
    assert "Valutazione del 30/11/2026" in f(cert, "B-04b", REG).found  # type: ignore[attr-defined]
    assert v(cert, LATEST)["B-04b"] is V.INFO  # ammesso fino al 31/12/2026
    long_lived = make_cert(subject_key=_RSA_2048, not_after=NOW + timedelta(days=1000))
    assert v(long_lived, LATEST)["B-04b"] is V.WARN  # scadenza oltre il 31/12/2028
    new_year = make_cert(
        subject_key=_RSA_2048,
        not_before=datetime(2027, 1, 5, tzinfo=UTC),
        not_after=datetime(2027, 6, 1, tzinfo=UTC),
    )
    assert v(new_year, LATEST)["B-04b"] is V.WARN  # non più ammesso per nuovi certificati
    old = make_cert(
        subject_key=_RSA_2048,
        not_before=datetime(2025, 3, 1, tzinfo=UTC),
        not_after=datetime(2026, 3, 1, tzinfo=UTC),
    )
    assert v(old, REG)["B-04b"] is V.INFO  # legacy ma emesso prima del termine
    assert v(make_cert(subject_key=_RSA_3072))["B-04b"] is V.NOT_APPLICABLE
    assert v(make_cert())["B-04b"] is V.NOT_APPLICABLE


# --- B-05…B-08: emittente ---


def test_b05_b06_b07_emittente_persona_giuridica() -> None:
    ok = v(make_cert())
    assert ok["B-05"] is V.PASS and ok["B-06"] is V.PASS and ok["B-07"] is V.NOT_ASSESSABLE
    assert ok["B-08"] is V.NOT_APPLICABLE
    no_country = make_cert(
        issuer=[attr(NameOID.ORGANIZATION_NAME, "CA"), attr(NameOID.COMMON_NAME, "CA")]
    )
    assert v(no_country)["B-05"] is V.FAIL and "countryName manca" in f(no_country, "B-05").found  # type: ignore[attr-defined]
    twice = make_cert(
        issuer=[
            attr(NameOID.COUNTRY_NAME, "IT"),
            attr(NameOID.ORGANIZATION_NAME, "CA"),
            attr(NameOID.COMMON_NAME, "CA 1"),
            attr(NameOID.COMMON_NAME, "CA 2"),
        ]
    )
    assert "compare 2 volte" in f(twice, "B-05").found  # type: ignore[attr-defined]
    without_id = make_cert(
        issuer=[
            attr(NameOID.COUNTRY_NAME, "IT"),
            attr(NameOID.ORGANIZATION_NAME, "CA"),
            attr(NameOID.COMMON_NAME, "CA"),
        ]
    )
    assert v(without_id)["B-06"] is V.NOT_ASSESSABLE
    same = make_cert(
        issuer=[
            attr(NameOID.COUNTRY_NAME, "IT"),
            attr(NameOID.ORGANIZATION_NAME, "12345"),
            attr(OI, "12345"),
            attr(NameOID.COMMON_NAME, "CA"),
        ]
    )
    assert v(same)["B-06"] is V.FAIL


def test_b06_nel_regolamento_il_valore_va_riscontrato_sul_registro() -> None:
    cert = make_cert()
    regulation = f(cert, "B-06", REG)
    assert regulation.verdict is V.PASS and "registro ufficiale" in regulation.found  # type: ignore[attr-defined]
    assert regulation.needs  # type: ignore[attr-defined]
    assert not f(cert, "B-06", LATEST).needs  # type: ignore[attr-defined]


def test_b08_emittente_persona_fisica() -> None:
    issuer = [
        attr(NameOID.COUNTRY_NAME, "IT"),
        attr(NameOID.GIVEN_NAME, "Anna"),
        attr(NameOID.SURNAME, "Verdi"),
        attr(NameOID.SERIAL_NUMBER, "TINIT-1"),
        attr(NameOID.COMMON_NAME, "Anna Verdi"),
    ]
    ok = v(make_cert(issuer=issuer))
    assert (
        ok["B-08"] is V.PASS and ok["B-05"] is V.NOT_APPLICABLE and ok["B-06"] is V.NOT_APPLICABLE
    )
    assert (
        v(make_cert(issuer=[a for a in issuer if a.oid != NameOID.SERIAL_NUMBER]))["B-08"] is V.FAIL
    )
    pseudo = [a for a in issuer if a.oid not in (NameOID.GIVEN_NAME, NameOID.SURNAME)]
    pseudo.append(attr(ObjectIdentifier("2.5.4.65"), "Anna"))
    assert v(make_cert(issuer=pseudo))["B-08"] is V.WARN


# --- B-09…B-14: soggetto persona fisica ---


def test_b09_b10_b11_soggetto_persona_fisica() -> None:
    assert v(make_cert())["B-09"] is V.PASS
    no_cn = make_cert(subject=natural(drop=(NameOID.COMMON_NAME,)))
    assert v(no_cn)["B-09"] is V.FAIL
    no_names = make_cert(subject=natural(drop=(NameOID.GIVEN_NAME, NameOID.SURNAME)))
    assert "givenName/surname oppure pseudonym" in f(no_names, "B-09").found  # type: ignore[attr-defined]
    twice = make_cert(subject=natural(attr(NameOID.COMMON_NAME, "M. Rossi")))
    assert v(twice)["B-10"] is V.FAIL
    both = make_cert(subject=natural(attr(ObjectIdentifier("2.5.4.65"), "mrossi")))
    assert v(both)["B-11"] is V.FAIL
    only_pseudo = make_cert(
        subject=natural(
            attr(ObjectIdentifier("2.5.4.65"), "mrossi"), drop=(NameOID.GIVEN_NAME, NameOID.SURNAME)
        )
    )
    assert v(only_pseudo)["B-09"] is V.PASS and v(only_pseudo)["B-11"] is V.PASS


def test_b12_b13_non_verificabili() -> None:
    ok = v(make_cert())
    assert ok["B-12"] is V.NOT_ASSESSABLE and ok["B-13"] is V.NOT_ASSESSABLE
    assert f(make_cert(), "B-13").needs  # type: ignore[attr-defined]
    no_serial = make_cert(subject=natural(drop=(NameOID.SERIAL_NUMBER,)))
    assert v(no_serial)["B-12"] is V.INFO


def test_b14_alfabeti_diversi() -> None:
    assert v(make_cert())["B-14"] is V.PASS
    mixed = make_cert(
        subject=natural(drop=(NameOID.GIVEN_NAME,)) + [attr(NameOID.GIVEN_NAME, "Μάριος")]
    )
    result = f(mixed, "B-14")
    assert result.verdict is V.WARN and "GREEK" in result.found  # type: ignore[attr-defined]


# --- B-15…B-19: soggetto persona giuridica ---


def test_b15_b16_b17_soggetto_persona_giuridica() -> None:
    ok = v(legal_cert())
    assert ok["B-15"] is V.PASS and ok["B-16"] is V.PASS and ok["B-17"] is V.NOT_ASSESSABLE
    assert ok["B-09"] is V.NOT_APPLICABLE and ok["B-18"] is V.INFO
    no_id = make_cert(
        subject=[
            attr(NameOID.COUNTRY_NAME, "IT"),
            attr(NameOID.ORGANIZATION_NAME, "E"),
            attr(NameOID.COMMON_NAME, "E"),
        ],
        qc=[stmt(ESI4 + "1"), stmt(ESI4 + "4"), semantics(LEGAL)],
        pols=(QCP_L,),
    )
    assert v(no_id)["B-15"] is V.FAIL and v(no_id)["B-16"] is V.FAIL
    same = legal_cert("Esempio S.p.A.")
    assert v(same)["B-16"] is V.FAIL
    assert v(legal_cert("01234567890"))["B-16"] is V.WARN  # struttura non corrispondente a G-06
    mismatch = make_cert(
        subject=legal("VATFR-123"),
        qc=[stmt(ESI4 + "1"), stmt(ESI4 + "4"), semantics(LEGAL)],
        pols=(QCP_L,),
    )
    assert v(mismatch)["B-17"] is V.WARN  # countryName IT, prefisso FR


def test_b16_nel_regolamento_il_valore_va_riscontrato_sul_registro() -> None:
    regulation = f(legal_cert(), "B-16", REG)
    assert regulation.needs and "registro ufficiale" in regulation.found  # type: ignore[attr-defined]
    assert not f(legal_cert(), "B-16", LATEST).needs  # type: ignore[attr-defined]


def test_b18_non_si_applica_alle_persone_fisiche_e_b19_segnala_senza_errore() -> None:
    assert v(make_cert())["B-18"] is V.NOT_APPLICABLE
    assert v(make_cert())["B-19"] is V.NOT_APPLICABLE

    def fake_attr(oid: str, value: str) -> SimpleNamespace:
        return SimpleNamespace(oid=SimpleNamespace(dotted_string=oid), value=value)

    long_cn = SimpleNamespace(cert=SimpleNamespace(subject=[fake_attr("2.5.4.3", "M" * 70)]))
    result = b19(long_cn)  # type: ignore[arg-type]
    assert result.verdict is V.INFO and "non è un errore" in result.found


# --- D: revoca e AIA ---


def _aia(*items: tuple[x509.ObjectIdentifier, str]) -> x509.AuthorityInformationAccess:
    return x509.AuthorityInformationAccess(
        [x509.AccessDescription(m, x509.UniformResourceIdentifier(u)) for m, u in items]
    )


def _cdp(*urls: str) -> x509.CRLDistributionPoints:
    return x509.CRLDistributionPoints(
        [
            x509.DistributionPoint(
                [x509.UniformResourceIdentifier(u) for u in urls], None, None, None
            )
        ]
    )


CA_ISSUERS, OCSP = AuthorityInformationAccessOID.CA_ISSUERS, AuthorityInformationAccessOID.OCSP


def test_d_certificato_completo() -> None:
    result = v(make_cert())
    assert [result[f"D-0{n}"] for n in range(1, 9)] == [
        V.PASS, V.PASS, V.PASS, V.NOT_ASSESSABLE, V.PASS, V.PASS, V.PASS, V.NOT_APPLICABLE,
    ]  # fmt: skip
    assert f(make_cert(), "D-04").needs  # type: ignore[attr-defined]
    assert "sonda" in f(make_cert(), "D-06").needs[0]  # type: ignore[attr-defined]


def test_d01_d02_d03_aia() -> None:
    no_aia = v(make_cert(aia=False))
    assert (
        no_aia["D-01"] is V.FAIL and no_aia["D-02"] is V.NOT_APPLICABLE and no_aia["D-03"] is V.FAIL
    )
    only_ocsp = make_cert(aia=False, extra=[(_aia((OCSP, "http://o.test")), False)])
    r = v(only_ocsp)
    assert r["D-02"] is V.FAIL and r["D-03"] is V.PASS
    only_issuers = make_cert(aia=False, extra=[(_aia((CA_ISSUERS, "http://c.test/ca.cer")), False)])
    assert v(only_issuers)["D-03"] is V.FAIL
    ldap = make_cert(
        aia=False, extra=[(_aia((CA_ISSUERS, "ldap://x/y"), (OCSP, "https://o.test")), False)]
    )
    assert v(ldap)["D-02"] is V.FAIL and v(ldap)["D-03"] is V.PASS  # https è ammesso
    ocsp_ldap = make_cert(
        aia=False, extra=[(_aia((CA_ISSUERS, "https://c.test"), (OCSP, "ldap://o")), False)]
    )
    assert v(ocsp_ldap)["D-03"] is V.FAIL


def test_d03_d04_dipendono_dall_opzione_ocsp() -> None:
    no_ocsp = make_cert(aia=False, extra=[(_aia((CA_ISSUERS, "http://c.test/ca.cer")), False)])
    r = v(no_ocsp, ca_supports_ocsp=False)
    assert r["D-03"] is V.NOT_APPLICABLE and r["D-04"] is V.NOT_APPLICABLE


def test_d05_d06_cdp() -> None:
    assert v(make_cert(cdp=False))["D-05"] is V.FAIL
    assert v(make_cert(cdp=False), ca_supports_crl=False)["D-05"] is V.NOT_APPLICABLE
    assert v(make_cert(cdp=False))["D-06"] is V.NOT_APPLICABLE
    https_only = make_cert(cdp=False, extra=[(_cdp("https://c.test/a.crl"), False)])
    assert v(https_only)["D-06"] is V.FAIL
    assert "https:// non è conforme" in f(https_only, "D-06").found  # type: ignore[attr-defined]
    ldap = make_cert(cdp=False, extra=[(_cdp("ldap://c.test/cn=x"), False)])
    assert v(ldap)["D-06"] is V.PASS
    critical = make_cert(cdp=False, extra=[(_cdp("http://c.test/a.crl"), True)])
    assert v(critical)["D-06"] is V.FAIL and "critica" in f(critical, "D-06").found  # type: ignore[attr-defined]


def test_d07_servizio_di_stato_obbligatorio() -> None:
    neither = make_cert(aia=False, cdp=False)
    assert v(neither)["D-07"] is V.FAIL
    only_cdp = make_cert(aia=False)
    assert v(only_cdp)["D-07"] is V.PASS
    only_ocsp = make_cert(cdp=False)
    assert v(only_ocsp)["D-07"] is V.PASS


# --- H e D-08: validity assured ---


def _va(value: bytes = NULL) -> x509.UnrecognizedExtension:
    return x509.UnrecognizedExtension(VA, value)


def _short(hours: float = 24, **kw: object) -> x509.Certificate:
    start = NOW - timedelta(hours=1)
    kw.setdefault("aia", False)
    kw.setdefault("cdp", False)
    extra = kw.pop("extra", [])  # type: ignore[assignment]
    return make_cert(
        not_before=start,
        not_after=start + timedelta(hours=hours),
        extra=[(_va(), False), *extra],  # type: ignore[misc]
        **kw,  # type: ignore[arg-type]
    )


def test_h_validity_assured_valida() -> None:
    cert = _short(extra=[(x509.UnrecognizedExtension(NO_REV, NULL), False)])
    r = v(cert)
    assert r["H-01"] is V.PASS and r["H-02"] is V.PASS and r["H-03"] is V.INFO
    assert r["H-04"] is V.NOT_APPLICABLE and r["H-05"] is V.PASS
    assert r["D-07"] is V.NOT_APPLICABLE and r["D-08"] is V.PASS
    assert f(cert, "H-02").needs  # type: ignore[attr-defined]  # il CPS non è noto


def test_h01_valore_non_null() -> None:
    cert = make_cert(extra=[(_va(b"\x04\x00"), False)])
    assert v(cert)["H-01"] is V.FAIL
    assert v(make_cert())["H-01"] is V.NOT_APPLICABLE


def test_h02_ventiquattro_ore_estremi_inclusi() -> None:
    assert v(_short(24))["H-02"] is V.PASS
    over = _short(25)
    assert v(over)["H-02"] is V.FAIL and f(over, "H-02").basis.value == "derivata"  # type: ignore[attr-defined]
    assert "tetto di 24 ore" in f(over, "H-02").found  # type: ignore[attr-defined]
    assert v(over)["H-05"] is V.FAIL  # stesso esito, con GEN-6.6.1-05


def test_h02_ritardo_di_revoca_del_cps() -> None:
    config = {"cps_max_revocation_delay_hours": 12.0}
    cert = _short(24)
    assert v(cert, **config)["H-02"] is V.FAIL
    assert "ritardo di revoca del CPS (12 ore)" in f(cert, "H-02", **config).found  # type: ignore[attr-defined]
    ok = v(_short(10), **config)
    assert ok["H-02"] is V.PASS and not f(_short(10), "H-02", **config).needs  # type: ignore[attr-defined]


def test_h04_breve_durata_senza_estensione() -> None:
    start = NOW - timedelta(hours=1)
    short = make_cert(not_before=start, not_after=start + timedelta(hours=20))
    assert v(short)["H-04"] is V.INFO
    assert v(make_cert())["H-04"] is V.NOT_APPLICABLE  # validità lunga


def test_h05_con_riferimenti_di_revoca() -> None:
    cert = _short(24, aia=True)
    result = v(cert)
    assert result["H-05"] is V.WARN and f(cert, "H-05").needs  # type: ignore[attr-defined]
    assert result["D-07"] is V.NOT_APPLICABLE


def test_d08_no_revocation_available() -> None:
    cert = _short(24)
    assert v(cert)["D-08"] is V.FAIL
    critical = _short(24, extra=[(x509.UnrecognizedExtension(NO_REV, NULL), True)])
    assert v(critical)["D-08"] is V.FAIL and "critica" in f(critical, "D-08").found  # type: ignore[attr-defined]
    wrong = _short(24, extra=[(x509.UnrecognizedExtension(NO_REV, b"\x04\x00"), False)])
    assert v(wrong)["D-08"] is V.FAIL and "NULL" in f(wrong, "D-08").found  # type: ignore[attr-defined]


# --- G: identificatori ---


def _natural_cert(serial: str, *urls: str, sem: bool = True) -> x509.Certificate:
    subject = natural(drop=(NameOID.SERIAL_NUMBER,)) + [attr(NameOID.SERIAL_NUMBER, serial)]
    qc = [stmt(ESI4 + "1"), stmt(ESI4 + "4")]
    if sem:
        qc.append(semantics(NATURAL, *urls))
    return make_cert(subject=subject, qc=qc)


def test_g01_g02_serial_number_persona_fisica() -> None:
    ok = v(_natural_cert("TINIT-RSSMRA80A01H501U"))
    assert ok["G-01"] is V.PASS and ok["G-02"] is V.PASS and ok["G-03"] is V.NOT_APPLICABLE
    assert v(_natural_cert("PNOIT-123"))["G-02"] is V.PASS
    assert v(_natural_cert("ABCIT-123"))["G-02"] is V.FAIL
    assert v(_natural_cert("RSSMRA80A01H501U"))["G-02"] is V.FAIL  # senza struttura
    assert v(_natural_cert("TINit-123"))["G-01"] is V.WARN  # paese in minuscolo
    assert v(_natural_cert("TINI1-123"))["G-02"] is V.FAIL  # il paese non è di due lettere
    assert v(_natural_cert("TINXG-123"))["G-01"] is V.PASS  # identificatore globale


def test_g03_g04_tax_e_tin_della_grecia() -> None:
    tax = _natural_cert("TAXIT-123")
    assert v(tax)["G-03"] is V.WARN and v(tax)["G-02"] is V.PASS
    assert v(_natural_cert("TINEL-123456789"))["G-04"] is V.INFO
    assert v(_natural_cert("TINGR-123456789"))["G-04"] is V.NOT_APPLICABLE


def test_g05_schema_locale() -> None:
    assert v(_natural_cert("ZZ:abc123"))["G-02"] is V.PASS
    assert v(_natural_cert("ZZ:abc123"))["G-05"] is V.FAIL
    with_url = _natural_cert("ZZ:abc123", "http://registry.example.test/zz")
    result = v(with_url)
    assert result["G-05"] is V.PASS and f(with_url, "G-05").needs  # type: ignore[attr-defined]
    assert v(_natural_cert("TINIT-1"))["G-05"] is V.NOT_APPLICABLE


@pytest.mark.parametrize(
    ("value", "reg", "latest"),
    [
        ("VATIT-01234567890", V.PASS, V.PASS),
        ("NTRIT-1234567", V.PASS, V.PASS),
        ("PSDIT-BDI-1234", V.PASS, V.PASS),
        ("LEIXG-5493001KJTIIGC8Y1R12", V.PASS, V.PASS),
        ("EORIT-123", V.FAIL, V.PASS),  # solo nell'ultima edizione
        ("EXCIT-123", V.FAIL, V.PASS),
        ("XYZIT-123", V.FAIL, V.FAIL),
        ("ZZ:123", V.PASS, V.PASS),
        ("01234567890", V.FAIL, V.FAIL),
    ],
)
def test_g06_tipi_di_organization_identifier(value: str, reg: Verdict, latest: Verdict) -> None:
    cert = legal_cert(value)
    assert v(cert, REG)["G-06"] is reg
    assert v(cert, LATEST)["G-06"] is latest


def test_g06_eor_spiega_la_differenza_tra_le_edizioni() -> None:
    cert = legal_cert("EORIT-123")
    assert "riservato a modifiche future" in f(cert, "G-06", REG).found  # type: ignore[attr-defined]
    assert "ammesso dall'ultima edizione" in f(cert, "G-06", LATEST).found  # type: ignore[attr-defined]
    both = evaluate(cert, ConformityConfig(edition_basis=EditionBasis.BOTH), NOW)
    g06 = [x for x in both.findings if x.check_id == "G-06"]
    assert {x.edition: x.verdict for x in g06} == {
        "Reg. 2025/1943": V.FAIL,
        "ultima ed. ETSI": V.PASS,
    }


def test_g07_lei_psd_vat() -> None:
    assert v(legal_cert("LEIIT-123"))["G-07"] is V.FAIL  # il paese deve essere XG
    assert v(legal_cert("LEIXG-123"))["G-07"] is V.PASS
    assert v(legal_cert("PSDIT-BDI-1"))["G-07"] is V.NOT_ASSESSABLE
    assert f(legal_cert("PSDIT-BDI-1"), "G-07").needs  # type: ignore[attr-defined]
    assert v(legal_cert("VATEL-123456789"))["G-07"] is V.PASS  # EL ammesso
    assert v(legal_cert("VATXI-123"))["G-07"] is V.PASS
    assert v(legal_cert("NTRIT-1"))["G-07"] is V.NOT_APPLICABLE


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("NTRIT-1234567", V.PASS),
        ("NTRIT+MI-1234567", V.PASS),
        ("NTRDE-HRB.12345", V.PASS),  # EUID
        ("NTRIT+TOOLONG-1", V.FAIL),
        ("NTRIT1234567", V.FAIL),
        ("VATIT-1", V.NOT_APPLICABLE),
    ],
)
def test_g08_ntr(value: str, expected: Verdict) -> None:
    assert v(legal_cert(value))["G-08"] is expected


def test_g09_identificatori_eidas() -> None:
    eidas = make_cert(qc=[stmt(ESI4 + "1"), stmt(ESI4 + "4"), semantics("0.4.0.194121.1.3")])
    assert v(eidas)["G-09"] is V.NOT_ASSESSABLE and f(eidas, "G-09").needs  # type: ignore[attr-defined]
    assert v(make_cert())["G-09"] is V.NOT_APPLICABLE


def test_g10_struttura_senza_semantics_identifier() -> None:
    no_sem = make_cert(semantics=False)  # serialNumber «TINIT-...» ma nessun semantics identifier
    assert v(no_sem)["G-10"] is V.WARN
    assert v(no_sem)["G-02"] is V.NOT_APPLICABLE
    assert v(make_cert())["G-10"] is V.NOT_APPLICABLE
    legal_no_sem = make_cert(
        subject=legal(), qc=[stmt(ESI4 + "1"), stmt(ESI4 + "4")], pols=(QCP_L,)
    )
    assert v(legal_no_sem)["G-10"] is V.WARN


# --- I: da verificare con evidenze esterne ---


def test_sezione_i_per_persona_fisica_e_giuridica() -> None:
    natural_report = v(make_cert())
    assert all(natural_report[f"I-0{n}"] is V.NOT_ASSESSABLE for n in (1, 2, 3, 4, 5, 6, 7))
    legal_report = v(legal_cert())
    assert legal_report["I-02"] is V.NOT_APPLICABLE and legal_report["I-04"] is V.NOT_APPLICABLE
    assert legal_report["I-03"] is V.NOT_ASSESSABLE
    ident = make_cert(qc=[*GOOD_QC, stmt(ESI4 + "8", _seq(_oid(ESI4 + "8.2")))])
    assert v(ident)["I-08"] is V.NOT_ASSESSABLE
    item = f(make_cert(), "I-01")
    assert item.group.value == "I" and "GEN-4.2.6-01" in item.requirement  # type: ignore[attr-defined]


def test_profilo_persona_giuridica_forzato_e_nessuna_sigla_interna() -> None:
    import re

    cert = legal_cert()
    for basis in EditionBasis:
        report = evaluate(
            cert, ConformityConfig(edition_basis=basis, subject_override=SubjectKind.LEGAL), NOW
        )
        for x in report.findings:
            texts = [x.found, x.rationale, x.requirement, *[s.label + s.title for s in x.sources]]
            for text in texts:
                assert not re.search(r"\b(?:[A-E]0\d[a-z]?|B04|A01|C01a|D03a|E01)\b", text), (
                    x.check_id,
                    text,
                )
