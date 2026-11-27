from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

from certool.core import der
from certool.core.asn1_dump import dump_der
from certool.core.extensions import describe_extensions
from certool.core.models import flatten_nodes
from certool.core.oids import oid_name, oid_text
from certool.core.qcstatements import OID_QC_STATEMENTS, decode_qc_statements


def seq(*parts: bytes) -> bytes:
    return der.encode_tlv(0x30, b"".join(parts))


def oid(dotted: str) -> bytes:
    return der.encode_oid(dotted)


def printable(text: str) -> bytes:
    return der.encode_tlv(0x13, text.encode())


def ia5(text: str) -> bytes:
    return der.encode_tlv(0x16, text.encode())


def utf8(text: str) -> bytes:
    return der.encode_tlv(0x0C, text.encode())


def integer(value: int) -> bytes:
    return der.encode_tlv(0x02, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big"))


def _cert(rsa_key: rsa.RSAPrivateKey, *extensions: tuple[x509.ExtensionType, bool]) -> Any:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Estensioni")])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(rsa_key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=10))
    )
    for value, critical in extensions:
        builder = builder.add_extension(value, critical)
    return builder.sign(rsa_key, hashes.SHA256())


def _single(rsa_key: rsa.RSAPrivateKey, value: x509.ExtensionType, critical: bool = False) -> Any:
    return describe_extensions(_cert(rsa_key, (value, critical)))[0]


# --- OID noti ---


def test_nomi_oid() -> None:
    assert oid_name("0.4.0.194112.1.2") == "QCP-n-qscd (ETSI EN 319 411-2)"
    assert oid_name("1.3.6.1.5.5.7.48.1") == "OCSP"
    assert oid_name("2.5.4.3") == "commonName"  # dalla libreria
    assert oid_name("1.2.3.4.5") is None
    assert oid_text("0.4.0.1862.1.6.1") == "eSign (firma elettronica) (0.4.0.1862.1.6.1)"
    assert oid_text("1.2.3.4.5") == "1.2.3.4.5"


def test_encode_oid_roundtrip() -> None:
    for dotted in ("2.5.4.3", "0.4.0.194112.1.2", "1.2.840.113549.1.1.11", "2.999.3"):
        encoded = oid(dotted)
        tlv = der.parse_single(encoded)
        assert tlv is not None
        assert der.decode_oid(tlv.value) == dotted


# --- QCStatements ---


def _qc_statements() -> bytes:
    return seq(
        seq(oid("0.4.0.1862.1.1")),
        seq(oid("0.4.0.1862.1.2"), seq(printable("EUR"), integer(50000), integer(0))),
        seq(oid("0.4.0.1862.1.3"), integer(20)),
        seq(oid("0.4.0.1862.1.4")),
        seq(
            oid("0.4.0.1862.1.5"),
            seq(
                seq(ia5("https://qtsp.test/pds_en.pdf"), printable("en")),
                seq(ia5("https://qtsp.test/pds_it.pdf"), printable("it")),
            ),
        ),
        seq(oid("0.4.0.1862.1.6"), seq(oid("0.4.0.1862.1.6.1"))),
        seq(oid("0.4.0.1862.1.7"), seq(printable("IT"))),
    )


def test_qc_statements_completi() -> None:
    nodes = decode_qc_statements(_qc_statements())
    assert nodes is not None
    assert flatten_nodes(nodes) == [
        "QcCompliance (0.4.0.1862.1.1): il certificato è qualificato ai sensi del "
        "Reg. UE 910/2014 (eIDAS)",
        "QcLimitValue (0.4.0.1862.1.2)",
        "  Limite di valore: 50000 EUR",
        "QcRetentionPeriod (0.4.0.1862.1.3)",
        "  Conservazione della documentazione: 20 anni",
        "QcSSCD (0.4.0.1862.1.4): la chiave privata è su un dispositivo qualificato (QSCD)",
        "QcPDS (0.4.0.1862.1.5)",
        "  PDS: https://qtsp.test/pds_en.pdf (en)",
        "  PDS: https://qtsp.test/pds_it.pdf (it)",
        "QcType (0.4.0.1862.1.6)",
        "  Tipo: eSign (firma elettronica) (0.4.0.1862.1.6.1)",
        "QcCClegislation (0.4.0.1862.1.7)",
        "  Paesi della legislazione: IT",
    ]


def test_qc_limit_value_con_esponente() -> None:
    data = seq(seq(oid("0.4.0.1862.1.2"), seq(printable("EUR"), integer(5), integer(3))))
    nodes = decode_qc_statements(data)
    assert nodes is not None
    assert flatten_nodes(nodes)[1] == "  Limite di valore: 5000 EUR"


def test_qc_psd2() -> None:
    info = seq(
        seq(
            seq(oid("0.4.0.19495.1.2"), utf8("PSP_PI")), seq(oid("0.4.0.19495.1.3"), utf8("PSP_AI"))
        ),
        utf8("Banca d'Italia"),
        utf8("IT-BI"),
    )
    nodes = decode_qc_statements(seq(seq(oid("0.4.0.19495.2"), info)))
    assert nodes is not None
    lines = flatten_nodes(nodes)
    assert lines == [
        "PSD2 (ETSI TS 119 495) (0.4.0.19495.2)",
        "  Ruoli del PSP",
        "    Ruolo: PSP_PI (disposizione di pagamento) (0.4.0.19495.1.2) - PSP_PI",
        "    Ruolo: PSP_AI (informazioni sui conti) (0.4.0.19495.1.3) - PSP_AI",
        "  Autorità competente (nome): Banca d'Italia",
        "  Autorità competente (identificativo): IT-BI",
    ]


def test_qc_statement_sconosciuto_e_info_malformata() -> None:
    data = seq(
        seq(oid("1.2.3.4.5"), utf8("ciao")),  # statement non noto: decodifica generica
        seq(oid("0.4.0.1862.1.3"), utf8("non un intero")),  # noto ma con struttura sbagliata
    )
    nodes = decode_qc_statements(data)
    assert nodes is not None
    assert flatten_nodes(nodes) == [
        "1.2.3.4.5",
        "  UTF8String: 'ciao'",
        "QcRetentionPeriod (0.4.0.1862.1.3)",
        "  UTF8String: 'non un intero'",
    ]


@pytest.mark.parametrize("data", [b"", b"\x04\x01\x00", seq(b"\x01"), seq(seq(b"\x02\x01\x00"))])
def test_qc_struttura_non_valida(data: bytes) -> None:
    assert decode_qc_statements(data) is None


def test_qc_nel_certificato(rsa_key: rsa.RSAPrivateKey) -> None:
    ext = x509.UnrecognizedExtension(x509.ObjectIdentifier(OID_QC_STATEMENTS), _qc_statements())
    info = _single(rsa_key, ext)
    assert info.name == "qcStatements"
    assert info.decoded
    assert info.values[0].startswith("QcCompliance")
    assert info.nodes[1].children[0].label == "Limite di valore"


def test_qc_malformato_nel_certificato_ricade_nel_generico(rsa_key: rsa.RSAPrivateKey) -> None:
    ext = x509.UnrecognizedExtension(x509.ObjectIdentifier(OID_QC_STATEMENTS), b"\x04\x01\x00")
    info = _single(rsa_key, ext)
    assert not info.decoded
    assert info.values[-1] == "DER (esadecimale): 04:01:00"


# --- policy ---


def test_certificate_policies_con_qualificatori(rsa_key: rsa.RSAPrivateKey) -> None:
    policies = x509.CertificatePolicies(
        [
            x509.PolicyInformation(
                x509.ObjectIdentifier("0.4.0.194112.1.2"),
                [
                    "https://qtsp.test/cps",
                    x509.UserNotice(x509.NoticeReference("QTSP", [1, 2]), "Avviso"),
                ],
            ),
            x509.PolicyInformation(x509.ObjectIdentifier("2.5.29.32.0"), None),
        ]
    )
    info = _single(rsa_key, policies)
    assert info.name == "certificatePolicies"
    assert info.decoded
    assert info.values == (
        "Policy: QCP-n-qscd (ETSI EN 319 411-2) (0.4.0.194112.1.2)",
        "  CPS: https://qtsp.test/cps",
        "  User Notice",
        "    Riferimento: QTSP [1, 2]",
        "    Testo: Avviso",
        "Policy: anyPolicy (2.5.29.32.0)",
    )


# --- CRL e AIA ---


def test_crl_distribution_points(rsa_key: rsa.RSAPrivateKey) -> None:
    point = x509.DistributionPoint(
        full_name=[x509.UniformResourceIdentifier("http://crl.test/a.crl")],
        relative_name=None,
        reasons=frozenset({x509.ReasonFlags.key_compromise, x509.ReasonFlags.superseded}),
        crl_issuer=[x509.DirectoryName(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")]))],
    )
    info = _single(rsa_key, x509.CRLDistributionPoints([point]))
    assert info.values == (
        "Punto di distribuzione 1",
        "  Nome completo",
        "    URI: http://crl.test/a.crl",
        "  Motivi coperti: compromissione della chiave, sostituito",
        "  Emittente della CRL",
        "    Directory: CN=CA",
    )


def test_aia(rsa_key: rsa.RSAPrivateKey) -> None:
    aia = x509.AuthorityInformationAccess(
        [
            x509.AccessDescription(
                AuthorityInformationAccessOID.OCSP,
                x509.UniformResourceIdentifier("http://ocsp.test"),
            ),
            x509.AccessDescription(
                AuthorityInformationAccessOID.CA_ISSUERS,
                x509.UniformResourceIdentifier("http://ca.test/ca.cer"),
            ),
        ]
    )
    info = _single(rsa_key, aia)
    assert info.values == (
        "OCSP (1.3.6.1.5.5.7.48.1): URI: http://ocsp.test",
        "CA Issuers (1.3.6.1.5.5.7.48.2): URI: http://ca.test/ca.cer",
    )


def test_name_constraints_e_policy_constraints(rsa_key: rsa.RSAPrivateKey) -> None:
    nc = x509.NameConstraints(
        permitted_subtrees=[x509.DNSName(".esempio.it")],
        excluded_subtrees=[x509.DNSName(".vietato.it")],
    )
    info = _single(rsa_key, nc, critical=True)
    assert info.values == (
        "Sottoalberi ammessi",
        "  DNS: .esempio.it",
        "Sottoalberi esclusi",
        "  DNS: .vietato.it",
    )
    pc = x509.PolicyConstraints(require_explicit_policy=2, inhibit_policy_mapping=None)
    assert _single(rsa_key, pc, critical=True).values == (
        "Policy esplicita richiesta dopo: 2 certificati",
    )


def test_ocsp_no_check_e_tls_feature(rsa_key: rsa.RSAPrivateKey) -> None:
    assert _single(rsa_key, x509.OCSPNoCheck()).values == (
        "Presente (il controllo OCSP non è richiesto)",
    )
    feature = x509.TLSFeature([x509.TLSFeatureType.status_request])
    assert _single(rsa_key, feature).values == ("status_request",)


# --- decodifica generica ---


def test_dump_di_una_struttura_mista() -> None:
    data = seq(
        oid("1.3.6.1.5.5.7.48.1"),
        utf8("testo"),
        integer(300),
        der.encode_tlv(0x01, b"\xff"),
        der.encode_tlv(0x05, b""),
        der.encode_tlv(0x17, b"260101000000Z"),
        der.encode_tlv(0xA0, utf8("dentro")),
        der.encode_tlv(0x80, b"abc"),
        der.encode_tlv(0x03, b"\x04\xf0"),
        der.encode_tlv(0x04, seq(integer(7))),
    )
    assert flatten_nodes(dump_der(data)) == [
        "SEQUENCE",
        "  OID: OCSP (1.3.6.1.5.5.7.48.1)",
        "  UTF8String: 'testo'",
        "  INTEGER: 300",
        "  BOOLEAN: TRUE",
        "  NULL",
        "  UTCTime: 260101000000Z",
        "  [0]",
        "    UTF8String: 'dentro'",
        "  [0]: 61:62:63  «abc»",
        "  BIT STRING: 1111",
        "  OCTET STRING",
        "    SEQUENCE",
        "      INTEGER: 7",
    ]


def test_dump_di_dati_non_validi_non_solleva() -> None:
    assert flatten_nodes(dump_der(b"\x30\xff")) == ["Dati non decodificabili: 30:FF"]
    assert flatten_nodes(dump_der(b"")) == ["Dati non decodificabili"]


def test_dump_limita_la_profondita() -> None:
    data = b"\x05\x00"
    for _ in range(40):
        data = seq(data)
    lines = flatten_nodes(dump_der(data))
    assert len(lines) <= 20  # si ferma invece di annidare all'infinito


def test_dump_interi_grandi_in_esadecimale() -> None:
    big = der.encode_tlv(0x02, bytes([0x01]) + bytes(15))
    assert flatten_nodes(dump_der(big))[0].startswith("INTEGER: 01:00")
