"""Motore di conformità ETSI EN 319 412: profilo, estensioni, QCStatements e policy."""

import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519
from cryptography.x509.oid import NameOID, ObjectIdentifier

from certool.core import der
from certool.core.conformity import (
    CATALOG,
    ConformityConfig,
    EditionBasis,
    SubjectKind,
    Verdict,
    evaluate,
)
from certool.core.conformity import engine as engine_module
from certool.core.conformity.common import REGISTRY
from certool.core.conformity.sources import ALIASES, SOURCES, source_of

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
ESI4 = "0.4.0.1862.1."
QCP_N, QCP_L = "0.4.0.194112.1.0", "0.4.0.194112.1.1"
QCP_N_QSCD, QCP_L_QSCD = "0.4.0.194112.1.2", "0.4.0.194112.1.3"
TSP_POLICY = "1.3.6.1.4.1.99999.1.1"

_KEY = ec.generate_private_key(ec.SECP256R1())
_CA_KEY = ec.generate_private_key(ec.SECP256R1())


# --- costruzione dei certificati di prova ---


def _seq(*parts: bytes) -> bytes:
    return der.encode_tlv(der.TAG_SEQUENCE, b"".join(parts))


def _oid(value: str) -> bytes:
    return der.encode_oid(value)


def _int(value: int) -> bytes:
    length = max(1, (value.bit_length() + 8) // 8)
    return der.encode_tlv(der.TAG_INTEGER, value.to_bytes(length, "big", signed=True))


def _printable(text: str) -> bytes:
    return der.encode_tlv(0x13, text.encode())


def stmt(oid: str, info: bytes = b"") -> bytes:
    return _seq(_oid(oid), info)


def qc_type(*oids: str) -> bytes:
    return stmt(ESI4 + "6", _seq(*[_oid(o) for o in oids]))


def pds(*locations: tuple[str, str]) -> bytes:
    items = [_seq(der.encode_tlv(0x16, url.encode()), _printable(lang)) for url, lang in locations]
    return stmt(ESI4 + "5", _seq(*items))


def countries(oid_suffix: str, *codes: str) -> bytes:
    return stmt(ESI4 + oid_suffix, _seq(*[_printable(c) for c in codes]))


GOOD_QC = [
    stmt(ESI4 + "1"),
    stmt(ESI4 + "4"),
    qc_type(ESI4 + "6.1"),
    pds(
        ("https://pds.example.test/pds_en.pdf", "en"), ("https://pds.example.test/pds_it.pdf", "it")
    ),
]


def qc_extension(statements: list[bytes]) -> x509.UnrecognizedExtension:
    return x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.5.5.7.1.3"), _seq(*statements))


def key_usage(*bits: str) -> x509.KeyUsage:
    names = [
        "digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
        "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only",
    ]  # fmt: skip
    return x509.KeyUsage(**{n: n in bits for n in names})


def policies(*oids: str) -> x509.CertificatePolicies:
    return x509.CertificatePolicies(
        [x509.PolicyInformation(ObjectIdentifier(o), None) for o in oids]
    )


def make_cert(
    *,
    subject: list[x509.NameAttribute] | None = None,
    qc: list[bytes] | None | bool = True,
    qc_critical: bool = False,
    ku: tuple[str, ...] | None = ("content_commitment",),
    ku_critical: bool = True,
    pols: tuple[str, ...] | None = (QCP_N_QSCD, TSP_POLICY),
    pols_critical: bool = False,
    aki: bool = True,
    extra: list[tuple[x509.ExtensionType | x509.UnrecognizedExtension, bool]] | None = None,
    ca: bool = False,
    issuer: list[x509.NameAttribute] | None = None,
    aia: bool = True,
    cdp: bool = True,
    semantics: bool = True,
    not_after: datetime | None = None,
    not_before: datetime | None = None,
    subject_key: object | None = None,
    sign_key: object | None = None,
    sign_hash: hashes.HashAlgorithm | None = None,
    sign_padding: object | None = None,
) -> x509.Certificate:
    name = x509.Name(
        subject
        or [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
            x509.NameAttribute(NameOID.GIVEN_NAME, "Mario"),
            x509.NameAttribute(NameOID.SURNAME, "Rossi"),
            x509.NameAttribute(NameOID.SERIAL_NUMBER, "TINIT-RSSMRA80A01H501U"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Mario Rossi"),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(
            x509.Name(
                issuer
                or [
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CA Prova S.p.A."),
                    x509.NameAttribute(ObjectIdentifier("2.5.4.97"), "VATIT-01234567890"),
                    x509.NameAttribute(NameOID.COMMON_NAME, "CA Prova"),
                ]
            )
        )
        .public_key((subject_key or _KEY).public_key())  # type: ignore[attr-defined]
        .serial_number(0x1234)
        .not_valid_before(not_before or NOW - timedelta(days=10))
        .not_valid_after(not_after or NOW + timedelta(days=700))
    )
    if aia:
        builder = builder.add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                        x509.UniformResourceIdentifier("http://ca.example.test/ca.cer"),
                    ),
                    x509.AccessDescription(
                        x509.oid.AuthorityInformationAccessOID.OCSP,
                        x509.UniformResourceIdentifier("http://ocsp.example.test"),
                    ),
                ]
            ),
            False,
        )
    if cdp:
        builder = builder.add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        [x509.UniformResourceIdentifier("http://crl.example.test/ca.crl")],
                        None,
                        None,
                        None,
                    )
                ]
            ),
            False,
        )
    if aki:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(_CA_KEY.public_key()), False
        )
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
    if ku is not None:
        builder = builder.add_extension(key_usage(*ku), ku_critical)
    if pols is not None:
        builder = builder.add_extension(policies(*pols), pols_critical)
    if qc is True:
        statements = [*GOOD_QC]
        if semantics:
            statements.append(stmt("1.3.6.1.5.5.7.11.2", _seq(_oid("0.4.0.194121.1.1"))))
        builder = builder.add_extension(qc_extension(statements), qc_critical)
    elif qc:
        builder = builder.add_extension(qc_extension(qc), qc_critical)  # type: ignore[arg-type]
    for ext, critical in extra or []:
        builder = builder.add_extension(ext, critical)
    key = sign_key or _CA_KEY
    if isinstance(key, ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey):
        return builder.sign(key, None)
    algorithm = sign_hash or hashes.SHA256()
    if sign_padding is not None:
        return builder.sign(key, algorithm, rsa_padding=sign_padding)  # type: ignore[arg-type]
    return builder.sign(key, algorithm)  # type: ignore[arg-type]


def verdicts(cert: x509.Certificate, **config: object) -> dict[str, Verdict]:
    report = evaluate(cert, ConformityConfig(**config), NOW)  # type: ignore[arg-type]
    result: dict[str, Verdict] = {}
    for finding in report.findings:
        assert finding.check_id not in result, f"{finding.check_id} duplicato"
        result[finding.check_id] = finding.verdict
    return result


def finding(cert: x509.Certificate, check_id: str, **config: object) -> object:
    report = evaluate(cert, ConformityConfig(**config), NOW)  # type: ignore[arg-type]
    return next(f for f in report.findings if f.check_id == check_id)


V = Verdict


# --- il catalogo ---


def test_catalogo_coerente_con_il_codice() -> None:
    ids = [rule.check_id for rule in CATALOG]
    assert len(ids) == len(set(ids))
    assert set(ids) == set(REGISTRY)
    for rule in CATALOG:
        assert rule.refs and rule.title
        for ref in rule.refs:
            assert source_of(ref.standard).label, (rule.check_id, ref.standard)


# --- il certificato di riferimento è conforme ---


def test_certificato_conforme_non_ha_esiti_negativi() -> None:
    report = evaluate(make_cert(), ConformityConfig(), NOW)
    bad = [(f.check_id, f.verdict) for f in report.findings if f.verdict in (V.FAIL, V.WARN)]
    assert bad == []
    assert report.profile.subject is SubjectKind.NATURAL
    assert report.profile.qualified
    assert report.profile.confidence == "alta"
    by_id = {f.check_id: f for f in report.findings}
    assert by_id["C-03"].verdict is V.PASS and "tipo A" in by_id["C-03"].found
    assert by_id["E-06"].verdict is V.PASS
    assert by_id["F-01"].verdict is V.PASS
    assert by_id["E-09"].verdict is V.NOT_ASSESSABLE  # struttura del PDS: serve la rete
    assert by_id["E-12"].verdict is V.NOT_APPLICABLE  # QcIdentMethod assente


def test_motivazione_in_italiano_con_norma_ed_edizione() -> None:
    f = finding(make_cert(ku=("digital_signature",)), "C-05")
    assert isinstance(f.rationale, str)  # type: ignore[attr-defined]
    text = f.rationale  # type: ignore[attr-defined]
    assert text.startswith("[C-05] ")
    assert "NAT-4.2.4-1" not in text  # il riferimento è NAT-4.3.2-2
    assert "ETSI EN 319 412-2 V2.4.1 – Certificate profile for natural persons, NAT-4.3.2-2" in text
    assert "ETSI EN 319 412-3 V1.3.1 – Certificate profile for legal persons, LEG-4.3.1-3" in text
    assert "(shall)" in text and "Base: derivata" in text
    latest = finding(
        make_cert(ku=("digital_signature",)), "C-05", edition_basis=EditionBasis.LATEST
    )
    assert (
        "ETSI EN 319 412-2 V2.5.1 – Certificate profile for natural persons, NAT-4.3.2-2"
        in latest.rationale
    )  # type: ignore[attr-defined]


# --- profilo ---


def test_profilo_persona_giuridica_da_qctype_e_attributi() -> None:
    subject = [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Esempio S.p.A."),
        x509.NameAttribute(ObjectIdentifier("2.5.4.97"), "VATIT-01234567890"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Esempio S.p.A."),
    ]
    legal = stmt("1.3.6.1.5.5.7.11.2", _seq(_oid("0.4.0.194121.1.2")))
    qc = [stmt(ESI4 + "1"), qc_type(ESI4 + "6.2"), stmt(ESI4 + "4"), legal]
    cert = make_cert(subject=subject, qc=qc, pols=(QCP_L_QSCD,))
    report = evaluate(cert, ConformityConfig(), NOW)
    assert report.profile.subject is SubjectKind.LEGAL
    assert report.profile.confidence == "alta" and not report.profile.conflicting
    assert not [f for f in report.findings if f.verdict in (V.FAIL, V.WARN)]


def test_profilo_in_conflitto_e_override() -> None:
    qc = [stmt(ESI4 + "1"), qc_type(ESI4 + "6.2"), stmt(ESI4 + "4")]  # eseal con nome di persona
    cert = make_cert(qc=qc, pols=(QCP_N_QSCD,))
    report = evaluate(cert, ConformityConfig(), NOW)
    assert report.profile.conflicting and report.profile.confidence == "bassa"
    f03 = next(f for f in report.findings if f.check_id == "F-03")
    assert f03.verdict is V.WARN and "conflitto" in f03.found
    forced = evaluate(cert, ConformityConfig(subject_override=SubjectKind.NATURAL), NOW)
    assert forced.profile.overridden and forced.profile.subject is SubjectKind.NATURAL
    p02 = next(f for f in forced.findings if f.check_id == "P-02")
    assert "scelto dall'utente" in p02.found


def test_profilo_non_determinabile() -> None:
    cert = make_cert(subject=[x509.NameAttribute(NameOID.COMMON_NAME, "xx")], qc=False, pols=None)
    v = verdicts(cert, expected_qualified=False)
    assert v["P-02"] is V.NOT_ASSESSABLE
    assert v["F-03"] is V.NOT_APPLICABLE


def test_certificato_non_qualificato_non_atteso_salta_e_e_f() -> None:
    cert = make_cert(qc=False, pols=("1.3.6.1.4.1.99999.2",))
    v = verdicts(cert, expected_qualified=False)
    assert v["P-03"] is V.INFO
    assert all(v[f"E-{n:02d}"] is V.NOT_APPLICABLE for n in range(1, 15))
    assert all(v[f"F-0{n}"] is V.NOT_APPLICABLE for n in (1, 2))
    assert v["C-07"] is V.PASS  # i controlli sulle estensioni restano


def test_certificato_atteso_qualificato_senza_qcstatements() -> None:
    v = verdicts(make_cert(qc=False))
    assert v["P-03"] is V.FAIL and v["E-01"] is V.FAIL
    assert v["E-05"] is V.NOT_APPLICABLE and v["E-07"] is V.NOT_APPLICABLE


def test_ca_e_risponditore_ocsp_non_ricevono_le_regole_degli_utenti_finali() -> None:
    ca = verdicts(make_cert(ca=True, ku=("key_cert_sign",), qc=False, pols=None))
    assert ca["P-01"] is V.INFO
    assert all(ca[k] is V.NOT_APPLICABLE for k in ca if k != "P-01")
    ocsp = make_cert(
        extra=[(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.OCSP_SIGNING]), False)]
    )
    f = finding(ocsp, "P-01")
    assert "risponditore OCSP" in f.found  # type: ignore[attr-defined]
    assert verdicts(ocsp)["C-01"] is V.NOT_APPLICABLE


# --- C. estensioni ---


def _c01(cert: x509.Certificate) -> object:
    return finding(cert, "C-01")


def test_c01_basic_constraints_critico_con_ca_false_non_e_un_errore() -> None:
    """Regressione: RFC 5280 §4.2.1.9 consente basicConstraints critico negli end-entity."""
    cert = make_cert(extra=[(x509.BasicConstraints(ca=False, path_length=None), True)])
    f = _c01(cert)
    assert f.verdict is V.PASS  # type: ignore[attr-defined]
    assert "basicConstraints" in f.found and "RFC 5280 §4.2.1.9" in f.found  # type: ignore[attr-defined]
    assert "MAY appear as a critical or non-critical extension" in f.found  # type: ignore[attr-defined]
    assert f.evidence == ()  # type: ignore[attr-defined]
    report = evaluate(cert, ConformityConfig(), NOW)
    assert [x for x in report.findings if x.check_id == "C-01" and x.verdict is not V.PASS] == []


def test_c01_eku_critico_resta_non_conforme_con_la_ragione() -> None:
    eku = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.EMAIL_PROTECTION])
    cert = make_cert(extra=[(eku, True)])
    f = _c01(cert)
    assert f.verdict is V.FAIL and f.basis.value == "testo"  # type: ignore[attr-defined]
    text = f.found  # type: ignore[attr-defined]
    assert "GEN-4.1-2" in text and "«explicitly allowed or required»" in text
    assert "EN 319 412-2 o da IETF RFC 5280" in text
    assert "extendedKeyUsage" in text and "GEN-4.3.10-1" in text and "shall not" in text
    assert "oltre a keyUsage" not in text  # il vecchio riassunto, scorretto
    assert f.evidence == ("extendedKeyUsage [critica]",)  # type: ignore[attr-defined]
    assert "GEN-4.1-2" in f.requirement  # type: ignore[attr-defined]


def test_c01_basic_constraints_e_key_usage_critici_insieme_con_un_eku_critico() -> None:
    eku = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.EMAIL_PROTECTION])
    cert = make_cert(
        extra=[
            (x509.BasicConstraints(ca=False, path_length=None), True),
            (eku, True),
        ]
    )
    text = _c01(cert).found  # type: ignore[attr-defined]
    assert "extendedKeyUsage" in text and "La criticità non è consentita per" in text
    assert "basicConstraints" not in text  # quella consentita non va elencata come errore


def test_c01_solo_key_usage_e_basic_constraints_critici_sono_consentiti() -> None:
    cert = make_cert(extra=[(x509.BasicConstraints(ca=False, path_length=None), True)])
    f = _c01(cert)
    assert f.verdict is V.PASS  # type: ignore[attr-defined]
    assert "keyUsage" in f.found and "basicConstraints" in f.found  # type: ignore[attr-defined]
    assert verdicts(make_cert(ku_critical=False))["C-01"] is V.PASS
    assert "Nessuna estensione è marcata critical" in _c01(make_cert(ku_critical=False)).found  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("extension", "name", "source"),
    [
        (
            x509.SubjectAlternativeName([x509.RFC822Name("a@example.test")]),
            "subjectAltName",
            "GEN-4.3.5-1",
        ),
        (
            x509.IssuerAlternativeName([x509.RFC822Name("ca@example.test")]),
            "issuerAltName",
            "GEN-4.3.6-1",
        ),
        (
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        [x509.UniformResourceIdentifier("http://x.test/a.crl")], None, None, None
                    )
                ]
            ),
            "cRLDistributionPoints",
            "GEN-4.3.11-5",
        ),
        (
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                        x509.UniformResourceIdentifier("http://x.test/ca.cer"),
                    )
                ]
            ),
            "authorityInfoAccess",
            "RFC 5280 §4.2.2.1",
        ),
        (
            x509.SubjectKeyIdentifier.from_public_key(_KEY.public_key()),
            "subjectKeyIdentifier",
            "RFC 5280 §4.2.1.2",
        ),
    ],
)
def test_c01_estensioni_con_regola_specifica(
    extension: x509.ExtensionType, name: str, source: str
) -> None:
    cert = make_cert(
        aia=name != "authorityInfoAccess",
        cdp=name != "cRLDistributionPoints",
        extra=[(extension, True)],
    )
    f = _c01(cert)
    assert f.verdict is V.FAIL and f.basis.value == "testo"  # type: ignore[attr-defined]
    assert name in f.found and source in f.found  # type: ignore[attr-defined]


def test_c01_aki_e_qcstatements_critici() -> None:
    aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(_CA_KEY.public_key())
    f = _c01(make_cert(aki=False, extra=[(aki, True)]))
    assert f.verdict is V.FAIL and "RFC 5280 §4.2.1.1" in f.found  # type: ignore[attr-defined]
    qc = _c01(make_cert(qc_critical=True))
    assert qc.verdict is V.FAIL and "QCS-4.1-02" in qc.found  # type: ignore[attr-defined]


def test_c01_san_critico_con_subject_vuoto_segnala_il_conflitto_tra_le_fonti() -> None:
    san = x509.SubjectAlternativeName([x509.RFC822Name("a@example.test")])
    empty = make_cert(subject=[], extra=[(san, True)])
    # un subject vuoto: la fixture usa un nome predefinito, quindi lo si costruisce a parte
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA Prova")]))
        .public_key(_KEY.public_key())
        .serial_number(7)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=30))
        .add_extension(san, True)
    )
    cert = builder.sign(_CA_KEY, hashes.SHA256())
    f = _c01(cert)
    assert f.verdict is V.FAIL  # type: ignore[attr-defined]
    assert "subject è vuoto" in f.found and "§4.1.2.6" in f.found  # type: ignore[attr-defined]
    assert "prevale" in f.found  # type: ignore[attr-defined]
    assert "subject è vuoto" not in _c01(empty).found  # type: ignore[attr-defined]


def test_c01_estensione_sconosciuta_critica_e_derivata() -> None:
    unknown = x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4.5.6"), b"\x05\x00")
    f = _c01(make_cert(extra=[(unknown, True)]))
    assert f.verdict is V.FAIL and f.basis.value == "derivata"  # type: ignore[attr-defined]
    assert "1.2.3.4.5.6" in f.found and "nessuna fonte consente la criticità" in f.found  # type: ignore[attr-defined]
    eku = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.EMAIL_PROTECTION])
    mixed = _c01(make_cert(extra=[(unknown, True), (eku, True)]))
    assert mixed.basis.value == "derivata"  # type: ignore[attr-defined]  # basta una regola derivata


def test_c01_non_giudica_cio_che_giudicano_altri_controlli() -> None:
    cert = make_cert(pols_critical=True)
    v = verdicts(cert)
    assert v["C-01"] is V.PASS and v["C-08"] is V.WARN  # certificatePolicies critica: solo C-08
    inhibit = verdicts(make_cert(extra=[(x509.InhibitAnyPolicy(0), True)]))
    assert inhibit["C-01"] is V.PASS and inhibit["C-09"] is V.FAIL  # la presenza è già C-09


def test_c02_aki() -> None:
    assert verdicts(make_cert(aki=False))["C-02"] is V.FAIL
    no_key_id = x509.AuthorityKeyIdentifier(
        None, [x509.DirectoryName(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")]))], 5
    )
    cert = make_cert(aki=False, extra=[(no_key_id, False)])
    assert verdicts(cert)["C-02"] is V.FAIL


@pytest.mark.parametrize(
    ("bits", "kind"),
    [
        (("content_commitment",), "A"),
        (("content_commitment", "digital_signature"), "B"),
        (("digital_signature",), "C"),
        (("digital_signature", "key_encipherment"), "D"),
        (("digital_signature", "key_agreement"), "D"),
        (("key_encipherment",), "E"),
        (("key_agreement",), "E"),
        (("content_commitment", "digital_signature", "key_encipherment"), "F"),
    ],
)
def test_c03_tipi_della_table_1(bits: tuple[str, ...], kind: str) -> None:
    f = finding(make_cert(ku=bits), "C-03")
    assert f.verdict is V.PASS and f"tipo {kind}" in f.found  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("bits", "derived"),
    [
        ((), False),
        (
            ("content_commitment", "key_encipherment"),
            False,
        ),  # nonRepudiation + cifratura: non in tabella
        (("digital_signature", "data_encipherment"), True),
        (("digital_signature", "key_cert_sign"), True),
        (("digital_signature", "crl_sign"), True),
    ],
)
def test_c03_combinazioni_non_ammesse(bits: tuple[str, ...], derived: bool) -> None:
    f = finding(make_cert(ku=bits), "C-03")
    assert f.verdict is V.FAIL  # type: ignore[attr-defined]
    assert (f.basis.value == "derivata") is derived  # type: ignore[attr-defined]


def test_c03_cifratura_e_accordo_insieme_e_un_avviso() -> None:
    """Interpretazione mia della Table 1: avviso, non non conformità."""
    bits = ("content_commitment", "key_encipherment", "key_agreement")
    f = finding(make_cert(ku=bits), "C-03")
    assert f.verdict is V.WARN and f.basis.value == "derivata"  # type: ignore[attr-defined]
    assert "interpretazione" in f.found  # type: ignore[attr-defined]


def test_c03_assente() -> None:
    assert verdicts(make_cert(ku=None))["C-03"] is V.FAIL


def test_c04_c05_c06_impegno_e_tipi() -> None:
    a = verdicts(make_cert(ku=("content_commitment",)))
    assert (a["C-04"], a["C-05"], a["C-06"]) == (V.PASS, V.PASS, V.PASS)
    b = verdicts(make_cert(ku=("content_commitment", "digital_signature")))
    assert (b["C-04"], b["C-05"], b["C-06"]) == (V.WARN, V.PASS, V.WARN)
    c = verdicts(make_cert(ku=("digital_signature",)))
    assert (c["C-04"], c["C-05"], c["C-06"]) == (V.PASS, V.FAIL, V.NOT_APPLICABLE)
    d = verdicts(make_cert(ku=("digital_signature", "key_agreement")))
    assert (d["C-04"], d["C-05"]) == (V.WARN, V.FAIL)


def test_c05_senza_impegno_non_si_applica() -> None:
    cert = make_cert(qc=[stmt(ESI4 + "1")], pols=(TSP_POLICY,), ku=("digital_signature",))
    v = verdicts(cert)
    assert v["C-05"] is V.NOT_APPLICABLE and v["C-06"] is V.NOT_APPLICABLE


def test_c07_c08_policy() -> None:
    assert verdicts(make_cert(pols=None))["C-07"] is V.FAIL
    assert verdicts(make_cert(pols=None))["C-08"] is V.NOT_APPLICABLE
    assert verdicts(make_cert(pols_critical=True))["C-08"] is V.WARN


def test_c09_estensioni_vietate() -> None:
    cert = make_cert(extra=[(x509.InhibitAnyPolicy(0), False)])
    f = finding(cert, "C-09")
    assert f.verdict is V.FAIL and "inhibitAnyPolicy" in f.found  # type: ignore[attr-defined]
    nc = x509.NameConstraints([x509.DNSName("example.test")], None)
    assert verdicts(make_cert(extra=[(nc, False)]))["C-09"] is V.FAIL


def test_c10_san_eku_critici() -> None:
    san = x509.SubjectAlternativeName([x509.RFC822Name("mario@example.test")])
    assert verdicts(make_cert(extra=[(san, True)]))["C-10"] is V.FAIL
    assert verdicts(make_cert(extra=[(san, False)]))["C-10"] is V.PASS
    assert verdicts(make_cert())["C-10"] is V.NOT_APPLICABLE


def _sda(*oids: str) -> x509.UnrecognizedExtension:
    attrs = [_seq(_oid(o), der.encode_tlv(0x31, _printable("x"))) for o in oids]
    return x509.UnrecognizedExtension(ObjectIdentifier("2.5.29.9"), _seq(*attrs))


def test_c11_subject_directory_attributes() -> None:
    assert verdicts(make_cert())["C-11"] is V.NOT_APPLICABLE
    ok = make_cert(extra=[(_sda("1.3.6.1.5.5.7.9.1"), False)])  # dateOfBirth
    assert verdicts(ok)["C-11"] is V.PASS
    bad = make_cert(extra=[(_sda("2.5.4.3"), False)])
    f = finding(bad, "C-11")
    assert f.verdict is V.WARN and f.basis.value == "derivata"  # type: ignore[attr-defined]
    assert "scelta dello strumento" in f.found  # type: ignore[attr-defined]


def test_c12_nome_aggiuntivo() -> None:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Μάριος")])
    san = x509.SubjectAlternativeName([x509.DirectoryName(name)])
    assert verdicts(make_cert(extra=[(san, False)]))["C-12"] is V.INFO
    assert verdicts(make_cert())["C-12"] is V.NOT_APPLICABLE


# --- E. QCStatements ---


def test_e02_e03_sintassi_e_criticita() -> None:
    broken = make_cert(
        qc=False,
        extra=[
            (
                x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.5.5.7.1.3"), b"\x04\x01\x00"),
                False,
            )
        ],
    )
    v = verdicts(broken)
    assert v["E-02"] is V.FAIL
    assert v["E-05"] is V.NOT_ASSESSABLE and v["E-07"] is V.NOT_ASSESSABLE
    assert verdicts(make_cert(qc_critical=True))["E-03"] is V.FAIL
    unknown = make_cert(qc=[*GOOD_QC, stmt("1.2.3.4.5")])
    assert verdicts(unknown)["E-02"] is V.INFO
    bad_statement = make_cert(qc=[_seq(der.encode_tlv(0x04, b"x"))])
    assert verdicts(bad_statement)["E-02"] is V.FAIL


def test_e04_dipende_dall_edizione() -> None:
    cert = make_cert(qc=[*GOOD_QC, stmt(ESI4 + "1")])  # QcCompliance ripetuto
    assert verdicts(cert, edition_basis=EditionBasis.LATEST)["E-04"] is V.FAIL
    regulation = finding(cert, "E-04", edition_basis=EditionBasis.REGULATION)
    assert regulation.verdict is V.INFO  # type: ignore[attr-defined]
    assert "non è una non conformità" in regulation.found  # type: ignore[attr-defined]
    assert "(UE) 2025/1943" in regulation.found  # type: ignore[attr-defined]
    assert verdicts(make_cert(), edition_basis=EditionBasis.REGULATION)["E-04"] is V.NOT_APPLICABLE


def test_edizioni_entrambe_producono_due_righe_solo_dove_differiscono() -> None:
    cert = make_cert(qc=[*GOOD_QC, stmt(ESI4 + "1")])
    report = evaluate(cert, ConformityConfig(edition_basis=EditionBasis.BOTH), NOW)
    e04 = [f for f in report.findings if f.check_id == "E-04"]
    assert sorted(f.edition for f in e04) == ["Reg. 2025/1943", "ultima ed. ETSI"]
    assert {f.edition: f.verdict for f in e04} == {
        "Reg. 2025/1943": V.INFO,
        "ultima ed. ETSI": V.FAIL,
    }
    c01 = [f for f in report.findings if f.check_id == "C-01"]
    assert len(c01) == 1 and c01[0].edition == "Reg. 2025/1943 e ultima ed."


def test_e05_compliance_e_cclegislation() -> None:
    no_compliance = make_cert(qc=[stmt(ESI4 + "4"), qc_type(ESI4 + "6.1")])
    assert verdicts(no_compliance)["E-05"] is V.FAIL
    with_cc = make_cert(qc=[*GOOD_QC, countries("7", "IT")])
    f = finding(with_cc, "E-05")
    assert f.verdict is V.FAIL and "QcCClegislation" in f.found  # type: ignore[attr-defined]


def test_e06_f02_qscd_e_policy() -> None:
    # policy -qscd senza QcSSCD
    qc = [stmt(ESI4 + "1"), qc_type(ESI4 + "6.1")]
    v = verdicts(make_cert(qc=qc))
    assert v["E-06"] is V.FAIL and v["F-02"] is V.FAIL
    # QCP-n con QcSSCD
    v = verdicts(make_cert(pols=(QCP_N,)))
    assert v["E-06"] is V.FAIL and v["F-02"] is V.FAIL
    # QCP-n senza QcSSCD: coerente
    v = verdicts(make_cert(qc=qc, pols=(QCP_N,)))
    assert v["E-06"] is V.PASS and v["F-02"] is V.PASS
    # solo policy del TSP, QcSSCD presente: non valutabile finché non c'è la mappa
    tsp_only = make_cert(pols=(TSP_POLICY,))
    v = verdicts(tsp_only)
    assert v["E-06"] is V.NOT_ASSESSABLE and v["F-02"] is V.NOT_ASSESSABLE
    assert v["F-01"] is V.NOT_ASSESSABLE
    mapped = verdicts(tsp_only, policy_map=((TSP_POLICY, "QCP-n-qscd"),))
    assert mapped["E-06"] is V.PASS and mapped["F-02"] is V.PASS
    assert mapped["F-01"] is V.WARN  # nessuna policy ETSI diretta
    assert verdicts(make_cert(pols=(TSP_POLICY,), qc=qc))["E-06"] is V.NOT_ASSESSABLE


def test_e07_qctype() -> None:
    two = make_cert(qc=[stmt(ESI4 + "1"), qc_type(ESI4 + "6.1", ESI4 + "6.2")])
    assert verdicts(two)["E-07"] is V.FAIL
    unknown = make_cert(qc=[stmt(ESI4 + "1"), qc_type(ESI4 + "6.9")])
    assert verdicts(unknown)["E-07"] is V.FAIL
    absent_natural = make_cert(qc=[stmt(ESI4 + "1")])
    assert verdicts(absent_natural)["E-07"] is V.INFO
    legal_subject = [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Esempio"),
        x509.NameAttribute(ObjectIdentifier("2.5.4.97"), "VATIT-1"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Esempio"),
    ]
    absent_legal = make_cert(subject=legal_subject, qc=[stmt(ESI4 + "1")], pols=(QCP_L,))
    assert verdicts(absent_legal)["E-07"] is V.FAIL
    assert verdicts(make_cert())["E-07"] is V.PASS


@pytest.mark.parametrize(
    ("locations", "expected"),
    [
        ([("https://x.test/en.pdf", "en")], V.PASS),
        ([("http://x.test/en.pdf", "en")], V.FAIL),  # schema http
        ([("https://x.test/it.pdf", "it")], V.FAIL),  # manca l'inglese
        ([("https://x.test/a.pdf", "en"), ("https://x.test/b.pdf", "en")], V.FAIL),  # lingua doppia
        ([("https://x.test/en.pdf", "EN")], V.WARN),  # maiuscolo: forma non convenzionale
        ([("https://x.test/en.pdf", "eng")], V.FAIL),  # 3 lettere
    ],
)
def test_e08_pds(locations: list[tuple[str, str]], expected: Verdict) -> None:
    cert = make_cert(qc=[stmt(ESI4 + "1"), stmt(ESI4 + "4"), pds(*locations)])
    assert verdicts(cert)["E-08"] is expected


def test_e08_e09_senza_pds() -> None:
    v = verdicts(make_cert(qc=[stmt(ESI4 + "1"), stmt(ESI4 + "4")]))
    assert v["E-08"] is V.NOT_APPLICABLE and v["E-09"] is V.NOT_APPLICABLE


def test_e10_limite_di_valore() -> None:
    def limit(currency: bytes) -> bytes:
        return stmt(ESI4 + "2", _seq(currency, _int(1000), _int(2)))

    base = [stmt(ESI4 + "1")]
    assert verdicts(make_cert(qc=[*base, limit(_printable("EUR"))]))["E-10"] is V.PASS
    assert verdicts(make_cert(qc=[*base, limit(_int(978))]))["E-10"] is V.WARN
    assert verdicts(make_cert(qc=[*base, limit(_int(0))]))["E-10"] is V.FAIL
    assert verdicts(make_cert(qc=[*base, limit(_printable("eur"))]))["E-10"] is V.WARN
    assert verdicts(make_cert(qc=[*base, limit(_printable("eu"))]))["E-10"] is V.FAIL
    assert verdicts(make_cert(qc=[*base, stmt(ESI4 + "2", _seq(_int(1)))]))["E-10"] is V.FAIL


def test_e11_conservazione() -> None:
    cert = make_cert(qc=[stmt(ESI4 + "1"), stmt(ESI4 + "3", _int(20))])
    f = finding(cert, "E-11")
    assert f.verdict is V.INFO and "20 anni" in f.found  # type: ignore[attr-defined]


def test_e12_metodo_di_identificazione() -> None:
    def ident(*oids: str) -> bytes:
        return stmt(ESI4 + "8", _seq(*[_oid(o) for o in oids]))

    base = [stmt(ESI4 + "1")]
    ok = verdicts(make_cert(qc=[*base, ident(ESI4 + "8.2")]))
    assert ok["E-12"] is V.NOT_ASSESSABLE  # la corrispondenza col metodo usato non si vede
    assert verdicts(make_cert(qc=[*base, ident(ESI4 + "8.7")]))["E-12"] is V.FAIL
    assert verdicts(make_cert(qc=[*base, ident(ESI4 + "8.1", ESI4 + "8.2")]))["E-12"] is V.FAIL


def test_e13_legislazione_del_qscd() -> None:
    def with_codes(*codes: str) -> x509.Certificate:
        return make_cert(qc=[*GOOD_QC, countries("9", *codes)])

    assert verdicts(with_codes("US", "CH"))["E-13"] is V.PASS
    assert verdicts(with_codes("IT"))["E-13"] is V.FAIL
    assert verdicts(with_codes("EU"))["E-13"] is V.FAIL
    assert verdicts(with_codes("NO"))["E-13"] is V.FAIL  # SEE
    assert verdicts(with_codes("it"))["E-13"] is V.FAIL  # minuscolo ma è un paese UE
    assert (
        verdicts(with_codes("us"))["E-13"] is V.WARN
    )  # minuscolo, fuori UE: forma non convenzionale
    assert verdicts(with_codes("U1"))["E-13"] is V.FAIL  # non sono due lettere
    custom = verdicts(with_codes("CH"), eu_eea_codes=frozenset({"CH"}))
    assert custom["E-13"] is V.FAIL  # l'elenco è configurabile


def test_e14_nota_su_rfc_3739() -> None:
    sem = stmt("1.3.6.1.5.5.7.11.2", _seq(_oid("0.4.0.194121.1.1")))
    cert = make_cert(qc=[*GOOD_QC, sem])
    assert verdicts(cert)["E-14"] is V.INFO
    assert verdicts(make_cert(semantics=False))["E-14"] is V.NOT_APPLICABLE
    # il semantics identifier contribuisce al profilo
    assert evaluate(cert, ConformityConfig(), NOW).profile.subject is SubjectKind.NATURAL


# --- F. policy ---


def test_f01_policy_etsi() -> None:
    assert verdicts(make_cert())["F-01"] is V.PASS
    assert verdicts(make_cert(pols=None))["F-01"] is V.FAIL


def test_f02_qctype_e_classe() -> None:
    qc = [stmt(ESI4 + "1"), qc_type(ESI4 + "6.2")]  # eseal con policy per persone fisiche
    f = finding(make_cert(qc=qc, pols=(QCP_N,)), "F-02")
    assert f.verdict is V.FAIL and f.basis.value == "derivata"  # type: ignore[attr-defined]
    qc_legal = [stmt(ESI4 + "1"), qc_type(ESI4 + "6.1")]  # esign con policy QCP-l
    assert verdicts(make_cert(qc=qc_legal, pols=(QCP_L,)))["F-02"] is V.FAIL


# --- robustezza e rapporto ---


def test_un_controllo_difettoso_non_ferma_gli_altri(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(ctx: object) -> object:
        raise RuntimeError("guasto di prova")

    monkeypatch.setitem(REGISTRY, "C-02", broken)  # type: ignore[arg-type]
    report = evaluate(make_cert(), ConformityConfig(), NOW)
    by_id = {f.check_id: f for f in report.findings}
    assert by_id["C-02"].verdict is V.NOT_ASSESSABLE
    assert "RuntimeError" in by_id["C-02"].found
    assert by_id["C-03"].verdict is V.PASS
    assert engine_module.log.name == "certool.core.conformity"


def test_conteggi_e_ordine_del_rapporto() -> None:
    report = evaluate(make_cert(ku=("digital_signature",)), ConformityConfig(), NOW)
    ids = [f.check_id for f in report.findings]
    assert ids == [rule.check_id for rule in CATALOG]
    assert sum(report.count(v) for v in Verdict) == len(report.findings)
    assert report.count(V.FAIL) >= 1
    assert report.catalog_version == "0.7" and report.evaluated_at == NOW
    assert replace(report.config, expected_qualified=False) != report.config


def test_certificato_illeggibile_in_parte_non_solleva() -> None:
    # estensione qcStatements con tag sbagliato e keyUsage assente: il motore non deve fallire
    cert = make_cert(
        ku=None,
        qc=False,
        extra=[(x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.5.5.7.1.3"), b""), False)],
    )
    report = evaluate(cert, ConformityConfig(), NOW)
    assert len(report.findings) == len(CATALOG)


# --- etichette leggibili (docs/controlli-etsi.md, §0.5) ---

INTERNAL_CODES = re.compile(r"\b(?:[A-E]0\d[a-z]?|B04|A01|C01a|D03a|E01)\b")


def test_il_registro_delle_fonti_ha_etichette_e_titoli() -> None:
    for key, source in SOURCES.items():
        assert source.key == key and source.label and source.title
        assert not INTERNAL_CODES.search(source.label + source.title)
    assert set(ALIASES.values()) <= set(SOURCES)
    assert SOURCES["ri_2025_1943"].title.startswith("Regolamento di esecuzione (UE) 2025/1943")
    assert source_of("412-5").title.endswith("Part 5: QCStatements")
    assert source_of("en_319_412_1").regulation == "V1.6.1"
    assert source_of("411-1").latest == source_of("411-1").regulation  # stessa edizione


def test_citazione_nel_formato_del_documento() -> None:
    from certool.core.conformity.sources import cite, cite_text

    text = cite_text("412-2", "NAT-4.2.4-1", "reg")
    assert text == "ETSI EN 319 412-2 V2.4.1 – Certificate profile for natural persons, NAT-4.2.4-1"
    assert cite_text("412-2", "NAT-4.2.4-1", "latest").startswith("ETSI EN 319 412-2 V2.5.1")
    both = cite_text("412-2", "X", None)
    assert "V2.4.1 / V2.5.1" in both
    assert "V1.5.1 –" in cite_text("411-1", "X", None) and "/" not in cite_text("411-1", "X", None)
    citation = cite("412-5", "QCS-4.1-02A", "latest")
    assert citation.source_key == "en_319_412_5" and citation.edition == "V2.6.1"
    assert citation.short == "ETSI EN 319 412-5 V2.6.1, QCS-4.1-02A"


@pytest.mark.parametrize("basis", list(EditionBasis))
def test_nessuna_sigla_interna_nei_messaggi_per_l_utente(basis: EditionBasis) -> None:
    """Né nei riscontri, né nelle motivazioni, né nelle fonti compaiono B04, D03a e simili."""
    cases = [
        make_cert(),
        make_cert(ku=("digital_signature",), pols=None),
        make_cert(qc=[*GOOD_QC, stmt(ESI4 + "1")]),
        make_cert(qc=False),
    ]
    for cert in cases:
        report = evaluate(cert, ConformityConfig(edition_basis=basis), NOW)
        for f in report.findings:
            texts = [f.found, f.rationale, f.requirement, f.edition, f.reg_note, *f.evidence]
            texts += [s.label + s.title for s in f.sources]
            for text in texts:
                assert not INTERNAL_CODES.search(text), (f.check_id, text)
        assert all(f.sources for f in report.findings)


def test_le_fonti_del_finding_portano_il_titolo_esteso() -> None:
    f = finding(make_cert(), "E-05")
    keys = [s.source_key for s in f.sources]  # type: ignore[attr-defined]
    assert keys == ["en_319_412_5"]
    assert f.sources[0].title.endswith("Part 5: QCStatements")  # type: ignore[attr-defined]
