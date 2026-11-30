"""Marche temporali RFC 3161: lettura, controlli, confronto con un file e finestra."""

import hashlib
import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from asn1crypto import cms, core, tsp  # noqa: E402
from asn1crypto import x509 as asn1_x509  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox  # noqa: E402

from certool.core.certificate import load_certificates  # noqa: E402
from certool.core.details import timestamp_asn1, timestamp_tree  # noqa: E402
from certool.core.detect import ContentKind, detect_format  # noqa: E402
from certool.core.errors import FormatNotRecognizedError  # noqa: E402
from certool.core.models import DetailNode, flatten_nodes  # noqa: E402
from certool.core.timestamp import (  # noqa: E402
    CheckResult,
    compare_imprint,
    describe_timestamp,
    load_timestamp,
)
from certool.services.timestamp import (  # noqa: E402
    check_timestamp_against_file,
    inspect_timestamp_bytes,
    inspect_timestamp_file,
    recheck_with_certificates,
    save_timestamp_bytes,
)
from certool.ui.main_window import MainWindow  # noqa: E402

DER, PEM = serialization.Encoding.DER, serialization.Encoding.PEM
NOW = datetime.now(UTC).replace(microsecond=0)
PAYLOAD = b"contenuto di prova da marcare\n"
OPENSSL = shutil.which("openssl")


# --- costruzione di marche di prova ---


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca(cn: str = "CA TSA Prova") -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(65537, 2048)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - timedelta(days=30))
        .not_valid_after(NOW + timedelta(days=300))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _tsa(
    ca_key: rsa.RSAPrivateKey,
    ca: x509.Certificate,
    *,
    ec_key: bool = False,
    eku: list[x509.ObjectIdentifier] | None = None,
    critical: bool = True,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
) -> tuple[rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey, x509.Certificate]:
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey = (
        ec.generate_private_key(ec.SECP256R1()) if ec_key else rsa.generate_private_key(65537, 2048)
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name("TSA Prova"))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(0x1234)
        .not_valid_before(not_before or NOW - timedelta(days=5))
        .not_valid_after(not_after or NOW + timedelta(days=100))
    )
    usages = eku if eku is not None else [ExtendedKeyUsageOID.TIME_STAMPING]
    if usages:
        builder = builder.add_extension(x509.ExtendedKeyUsage(usages), critical=critical)
    return key, builder.sign(ca_key, hashes.SHA256())


def _digest(name: str, data: bytes) -> bytes:
    return hashlib.new(name, data).digest()


def make_token(
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    cert: x509.Certificate,
    *,
    payload: bytes = PAYLOAD,
    imprint_hash: str = "sha256",
    sign_hash: str = "sha256",
    gen_time: datetime | None = None,
    include_cert: bool = True,
    ess: str | None = "v2",
    ess_cert: x509.Certificate | None = None,
    pss: bool = False,
    nonce: int | None = 123456789,
    serial: int = 7,
) -> bytes:
    gen_time = gen_time or NOW
    tst = tsp.TSTInfo(
        {
            "version": "v1",
            "policy": "1.2.3.4.1",
            "message_imprint": {
                "hash_algorithm": {"algorithm": imprint_hash},
                "hashed_message": _digest(imprint_hash, payload),
            },
            "serial_number": serial,
            "gen_time": gen_time,
            "accuracy": {"seconds": 1, "millis": 500},
            "ordering": True,
            "nonce": nonce,
        }
    )
    tst_der = tst.dump()
    attrs: list[dict[str, object]] = [
        {"type": "content_type", "values": ["tst_info"]},
        {"type": "signing_time", "values": [cms.Time(name="utc_time", value=gen_time)]},
        {"type": "message_digest", "values": [_digest(sign_hash, tst_der)]},
    ]
    ess_target = (ess_cert or cert).public_bytes(DER)
    if ess == "v2":
        attrs.append(
            {
                "type": "signing_certificate_v2",
                "values": [
                    {
                        "certs": [
                            {
                                "hash_algorithm": {"algorithm": "sha256"},
                                "cert_hash": hashlib.sha256(ess_target).digest(),
                            }
                        ]
                    }
                ],
            }
        )
    elif ess == "v1":
        attrs.append(
            {
                "type": "signing_certificate",
                "values": [{"certs": [{"cert_hash": hashlib.sha1(ess_target).digest()}]}],
            }
        )
    signed_attrs = cms.CMSAttributes(attrs)
    to_sign = b"\x31" + signed_attrs.dump()[1:]
    hash_cls = {"sha1": hashes.SHA1, "sha256": hashes.SHA256}[sign_hash]()
    if isinstance(key, ec.EllipticCurvePrivateKey):
        signature = key.sign(to_sign, ec.ECDSA(hash_cls))
        sig_algorithm = {"algorithm": f"{sign_hash}_ecdsa"}
    elif pss:
        signature = key.sign(to_sign, padding.PSS(padding.MGF1(hash_cls), 32), hash_cls)
        sig_algorithm = {
            "algorithm": "rsassa_pss",
            "parameters": {
                "hash_algorithm": {"algorithm": sign_hash},
                "mask_gen_algorithm": {
                    "algorithm": "mgf1",
                    "parameters": {"algorithm": sign_hash},
                },
                "salt_length": 32,
            },
        }
    else:
        signature = key.sign(to_sign, padding.PKCS1v15(), hash_cls)
        sig_algorithm = {"algorithm": "rsassa_pkcs1v15"}
    asn1_cert = asn1_x509.Certificate.load(cert.public_bytes(DER))
    signer = cms.SignerInfo(
        {
            "version": "v1",
            "sid": cms.SignerIdentifier(
                name="issuer_and_serial_number",
                value={"issuer": asn1_cert.issuer, "serial_number": cert.serial_number},
            ),
            "digest_algorithm": {"algorithm": sign_hash},
            "signed_attrs": signed_attrs,
            "signature_algorithm": sig_algorithm,
            "signature": signature,
        }
    )
    signed_data = {
        "version": "v3",
        "digest_algorithms": [{"algorithm": sign_hash}],
        "encap_content_info": {
            "content_type": "tst_info",
            "content": core.ParsableOctetString(tst_der),
        },
        "signer_infos": [signer],
    }
    if include_cert:
        signed_data["certificates"] = [asn1_cert]
    content_info = cms.ContentInfo({"content_type": "signed_data", "content": signed_data})
    return bytes(content_info.dump())


def wrap_response(token: bytes, status: str = "granted") -> bytes:
    response = tsp.TimeStampResp(
        {"status": {"status": status}, "time_stamp_token": cms.ContentInfo.load(token)}
    )
    return bytes(response.dump())


@pytest.fixture(scope="module")
def pki() -> dict[str, object]:
    ca_key, ca = _ca()
    key, cert = _tsa(ca_key, ca)
    return {"ca_key": ca_key, "ca": ca, "key": key, "cert": cert}


def _results(
    data: bytes, candidates: list[x509.Certificate] | None = None
) -> dict[str, CheckResult]:
    info = describe_timestamp(load_timestamp(data), candidates)
    return {c.name: c.result for c in info.checks}


def _result_of(results: dict[str, CheckResult], fragment: str) -> CheckResult:
    matches = [v for k, v in results.items() if fragment in k]
    assert len(matches) == 1, (fragment, list(results))
    return matches[0]


# --- OpenSSL: una marca vera ---

_TS_CONFIG = """\
[ tsa ]
default_tsa = tsa_config
[ tsa_config ]
dir = .
serial = ./serial
crypto_device = builtin
signer_cert = ./tsa.pem
certs = ./ca.pem
signer_key = ./tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.5
digests = sha256, sha384
accuracy = secs:1, millisecs:500, microsecs:100
ordering = yes
tsa_name = yes
ess_cert_id_chain = yes
ess_cert_id_alg = sha256
[ v3_tsa ]
extendedKeyUsage = critical, timeStamping
basicConstraints = CA:FALSE
[ v3_ca ]
basicConstraints = critical, CA:TRUE
keyUsage = keyCertSign, cRLSign
subjectKeyIdentifier = hash
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = x
"""


def _run(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "MSYS_NO_PATHCONV": "1"}
    return subprocess.run(  # noqa: S603
        [OPENSSL or "openssl", *args], cwd=cwd, capture_output=True, text=True, env=env, check=False
    )


@pytest.fixture(scope="module")
def openssl_tsr(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if OPENSSL is None:
        pytest.skip("openssl non disponibile")
    work = tmp_path_factory.mktemp("ossl")
    (work / "ts.cnf").write_text(_TS_CONFIG)
    (work / "serial").write_text("01\n")
    (work / "data.txt").write_bytes(PAYLOAD)
    steps = [
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
         "-subj", "/CN=CA TSA Prova", "-days", "30", "-config", "ts.cnf", "-extensions", "v3_ca"],
        ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.csr",
         "-subj", "/CN=TSA Prova/O=Test", "-config", "ts.cnf"],
        ["x509", "-req", "-in", "tsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
         "-out", "tsa.pem", "-days", "10", "-extfile", "ts.cnf", "-extensions", "v3_tsa"],
        ["ts", "-query", "-data", "data.txt", "-sha256", "-cert", "-out", "q.tsq"],
        ["ts", "-reply", "-queryfile", "q.tsq", "-config", "ts.cnf", "-out", "r.tsr"],
        ["ts", "-reply", "-in", "r.tsr", "-token_out", "-out", "r.tst"],
    ]  # fmt: skip
    for step in steps:
        done = _run(*step, cwd=work)
        if done.returncode != 0:
            pytest.skip(f"openssl non riesce a creare la marca: {done.stderr[-200:]}")
    return work


def test_marca_vera_di_openssl_tutti_i_controlli_riusciti(openssl_tsr: Path) -> None:
    data = (openssl_tsr / "r.tsr").read_bytes()
    ca = load_certificates((openssl_tsr / "ca.pem").read_bytes())
    info = describe_timestamp(load_timestamp(data), ca)
    assert info.is_response and info.status == "granted" and info.has_token
    assert info.policy == "1.2.3.4.1"
    assert info.hash_algorithm == "sha256"
    assert info.imprint.replace(":", "").lower() == hashlib.sha256(PAYLOAD).hexdigest()
    assert info.accuracy == "1 s + 500 ms + 100 µs"
    assert info.ordering and info.nonce is not None
    assert info.signer == "O=Test,CN=TSA Prova" or "TSA Prova" in (info.signer or "")
    assert info.tsa is not None and "TSA Prova" in info.tsa
    assert len(info.certificates) == 2
    assert [c.result for c in info.checks if c.result is not CheckResult.OK] == []
    assert len(info.checks) == 8


def test_marca_vera_senza_la_ca_l_emittente_resta_da_controllare(openssl_tsr: Path) -> None:
    results = _results((openssl_tsr / "r.tsr").read_bytes())
    assert _result_of(results, "Emittente") is CheckResult.NOT_DONE
    assert _result_of(results, "Firma della marca") is CheckResult.OK


def test_solo_il_token_senza_risposta(openssl_tsr: Path) -> None:
    info = describe_timestamp(load_timestamp((openssl_tsr / "r.tst").read_bytes()))
    assert not info.is_response and info.status is None and info.has_token
    assert (
        _result_of({c.name: c.result for c in info.checks}, "Firma della marca") is CheckResult.OK
    )
    assert "Risposta della TSA" not in {c.name for c in info.checks}


def test_marca_vera_confronto_con_il_file(openssl_tsr: Path, tmp_path: Path) -> None:
    inspection = inspect_timestamp_file(openssl_tsr / "r.tsr")
    good = check_timestamp_against_file(inspection, openssl_tsr / "data.txt")
    assert good.matches and good.algorithm == "sha256"
    other = tmp_path / "altro.txt"
    other.write_bytes(PAYLOAD + b"x")
    bad = check_timestamp_against_file(inspection, other)
    assert not bad.matches and bad.expected != bad.actual


def test_openssl_accetta_le_nostre_marche_costruite(pki: dict[str, object], tmp_path: Path) -> None:
    """Controllo incrociato: una marca costruita dal test viene verificata da `openssl ts`."""
    if OPENSSL is None:
        pytest.skip("openssl non disponibile")
    token = make_token(pki["key"], pki["cert"])  # type: ignore[arg-type]
    (tmp_path / "t.tst").write_bytes(token)
    (tmp_path / "data.txt").write_bytes(PAYLOAD)
    ca = pki["ca"]
    assert isinstance(ca, x509.Certificate)
    (tmp_path / "ca.pem").write_bytes(ca.public_bytes(PEM))
    done = _run(
        "ts", "-verify", "-in", "t.tst", "-token_in", "-data", "data.txt", "-CAfile", "ca.pem",
        cwd=tmp_path,
    )  # fmt: skip
    assert "Verification: OK" in done.stdout + done.stderr
    (tmp_path / "data.txt").write_bytes(PAYLOAD + b"!")
    bad = _run(
        "ts", "-verify", "-in", "t.tst", "-token_in", "-data", "data.txt", "-CAfile", "ca.pem",
        cwd=tmp_path,
    )  # fmt: skip
    assert bad.returncode != 0


# --- marche costruite ---


@pytest.mark.parametrize(
    ("ec_key", "sign_hash", "pss", "ess"),
    [
        (False, "sha256", False, "v2"),
        (False, "sha1", False, "v1"),
        (False, "sha256", True, "v2"),
        (True, "sha256", False, "v2"),
    ],
)
def test_algoritmi_di_firma_diversi(
    pki: dict[str, object], ec_key: bool, sign_hash: str, pss: bool, ess: str
) -> None:
    ca_key, ca = pki["ca_key"], pki["ca"]
    assert isinstance(ca_key, rsa.RSAPrivateKey) and isinstance(ca, x509.Certificate)
    key, cert = _tsa(ca_key, ca, ec_key=ec_key)
    token = make_token(key, cert, sign_hash=sign_hash, pss=pss, ess=ess)
    results = _results(token, [ca])
    assert {k: v for k, v in results.items() if v is not CheckResult.OK} == {}, results


def test_campi_della_marca(pki: dict[str, object]) -> None:
    token = make_token(pki["key"], pki["cert"], serial=0xABC, nonce=99)  # type: ignore[arg-type]
    info = describe_timestamp(load_timestamp(token))
    assert info.serial_hex == "ABC" and info.nonce == "63"
    assert info.gen_time == NOW
    assert info.version == "v1" and info.policy == "1.2.3.4.1"
    assert info.accuracy == "1 s + 500 ms"
    assert info.signer == "CN=TSA Prova"
    assert info.digest_algorithm == "sha256"
    assert not info.is_response and info.status is None
    assert info.certificates == ("CN=TSA Prova",)


def test_contenuto_modificato_e_firma_modificata(pki: dict[str, object]) -> None:
    token = make_token(pki["key"], pki["cert"], serial=0x55)  # type: ignore[arg-type]
    # il numero di serie 0x55 compare una volta nel TSTInfo: lo si cambia
    index = token.index(b"\x02\x01\x55")
    changed = bytearray(token)
    changed[index + 2] = 0x56
    results = _results(bytes(changed))
    assert _result_of(results, "Integrità") is CheckResult.FAILED
    assert _result_of(results, "Firma della marca") is CheckResult.OK  # gli attributi sono intatti
    broken = bytearray(token)
    broken[-5] ^= 0xFF  # dentro la firma (è l'ultimo elemento)
    assert _result_of(_results(bytes(broken)), "Firma della marca") is CheckResult.FAILED


def test_senza_certificato_incluso_serve_il_file_della_tsa(pki: dict[str, object]) -> None:
    token = make_token(pki["key"], pki["cert"], include_cert=False)  # type: ignore[arg-type]
    before = _results(token)
    assert _result_of(before, "Firma della marca") is CheckResult.NOT_DONE
    assert "Uso del certificato" not in " ".join(before)
    cert, ca = pki["cert"], pki["ca"]
    assert isinstance(cert, x509.Certificate) and isinstance(ca, x509.Certificate)
    after = _results(token, [cert, ca])
    assert {k: v for k, v in after.items() if v is not CheckResult.OK} == {}


@pytest.mark.parametrize(
    ("eku", "critical", "expected"),
    [
        ([], True, CheckResult.FAILED),
        ([ExtendedKeyUsageOID.CODE_SIGNING], True, CheckResult.FAILED),
        ([ExtendedKeyUsageOID.TIME_STAMPING], False, CheckResult.WARNING),
        (
            [ExtendedKeyUsageOID.TIME_STAMPING, ExtendedKeyUsageOID.CLIENT_AUTH],
            True,
            CheckResult.WARNING,
        ),
    ],
)
def test_uso_del_certificato_della_tsa(
    pki: dict[str, object],
    eku: list[x509.ObjectIdentifier],
    critical: bool,
    expected: CheckResult,
) -> None:
    ca_key, ca = pki["ca_key"], pki["ca"]
    assert isinstance(ca_key, rsa.RSAPrivateKey) and isinstance(ca, x509.Certificate)
    key, cert = _tsa(ca_key, ca, eku=eku, critical=critical)
    results = _results(make_token(key, cert))
    assert _result_of(results, "Uso del certificato") is expected
    assert _result_of(results, "Firma della marca") is CheckResult.OK  # il resto non cambia


def test_attributo_signing_certificate_assente_o_per_un_altro_certificato(
    pki: dict[str, object],
) -> None:
    key, cert, ca = pki["key"], pki["cert"], pki["ca"]
    assert isinstance(cert, x509.Certificate) and isinstance(ca, x509.Certificate)
    missing = _results(make_token(key, cert, ess=None))  # type: ignore[arg-type]
    assert _result_of(missing, "signingCertificate") is CheckResult.FAILED
    other = _results(make_token(key, cert, ess_cert=ca))  # type: ignore[arg-type]
    assert _result_of(other, "signingCertificate") is CheckResult.FAILED


def test_data_fuori_dalla_validita_del_certificato(pki: dict[str, object]) -> None:
    key, cert = pki["key"], pki["cert"]
    late = _results(make_token(key, cert, gen_time=NOW + timedelta(days=200)))  # type: ignore[arg-type]
    assert _result_of(late, "periodo di validità") is CheckResult.FAILED
    early = _results(make_token(key, cert, gen_time=NOW - timedelta(days=60)))  # type: ignore[arg-type]
    assert _result_of(early, "periodo di validità") is CheckResult.FAILED


def test_impronta_con_sha1_e_un_avviso(pki: dict[str, object]) -> None:
    results = _results(make_token(pki["key"], pki["cert"], imprint_hash="sha1"))  # type: ignore[arg-type]
    assert _result_of(results, "Algoritmo dell'impronta") is CheckResult.WARNING


def test_ca_sbagliata_e_ca_con_lo_stesso_nome(pki: dict[str, object]) -> None:
    token = make_token(pki["key"], pki["cert"])  # type: ignore[arg-type]
    _, other = _ca("Un'altra CA")
    assert _result_of(_results(token, [other]), "Emittente") is CheckResult.NOT_DONE
    _, impostor = _ca("CA TSA Prova")  # stesso nome, chiave diversa
    assert _result_of(_results(token, [impostor]), "Emittente") is CheckResult.FAILED


def test_risposta_rifiutata() -> None:
    data = tsa_rejection()
    assert detect_format(data).kind is ContentKind.TIMESTAMP
    info = describe_timestamp(load_timestamp(data))
    assert info.is_response and not info.has_token
    assert info.status == "rejection" and info.status_text == "RIFIUTATA"
    assert info.status_messages == ("Algoritmo non supportato",)
    assert info.fail_info == ("bad_alg",)
    assert [(c.name, c.result) for c in info.checks] == [("Risposta della TSA", CheckResult.FAILED)]
    nodes = flatten_nodes(timestamp_tree(load_timestamp(data), info))
    assert any("Motivo del rifiuto: bad_alg" in line for line in nodes)
    assert any("RIFIUTATA" in line for line in nodes)


def test_risposta_concessa_con_la_marca(pki: dict[str, object]) -> None:
    token = make_token(pki["key"], pki["cert"])  # type: ignore[arg-type]
    info = describe_timestamp(load_timestamp(wrap_response(token)))
    assert info.is_response and info.status == "granted" and info.has_token
    assert info.checks[0].name == "Risposta della TSA"
    assert info.checks[0].result is CheckResult.OK


def test_formati_pem_e_base64(pki: dict[str, object]) -> None:
    import base64

    token = make_token(pki["key"], pki["cert"])  # type: ignore[arg-type]
    pem = b"-----BEGIN PKCS7-----\n" + base64.encodebytes(token) + b"-----END PKCS7-----\n"
    for data in (token, pem, base64.b64encode(token)):
        assert describe_timestamp(load_timestamp(data)).has_token
    assert inspect_timestamp_bytes(pem, "a.pem").source_format == "PEM"
    assert inspect_timestamp_bytes(base64.b64encode(token), "a.b64").source_format == "Base64"


def test_dati_che_non_sono_una_marca(pki: dict[str, object]) -> None:
    cert = pki["cert"]
    assert isinstance(cert, x509.Certificate)
    token = make_token(pki["key"], cert)  # type: ignore[arg-type]
    for data in (b"", b"testo", cert.public_bytes(DER), token[:50], token[:-30]):
        with pytest.raises(FormatNotRecognizedError):
            load_timestamp(data)
    # un p7m che non è una marca (contenuto firmato qualunque)
    plain = cms.ContentInfo(
        {
            "content_type": "signed_data",
            "content": {
                "version": "v1",
                "digest_algorithms": [],
                "encap_content_info": {"content_type": "data"},
                "signer_infos": [],
            },
        }
    ).dump()
    with pytest.raises(FormatNotRecognizedError):
        load_timestamp(bytes(plain))


def test_impronta_confronto() -> None:
    token = make_token(*_tsa(*_ca()))  # type: ignore[arg-type]
    parsed = load_timestamp(token)
    good = compare_imprint(parsed, hashlib.sha256(PAYLOAD).digest())
    assert good.matches and good.algorithm == "sha256"
    bad = compare_imprint(parsed, hashlib.sha256(b"altro").digest())
    assert not bad.matches
    no_token = load_timestamp(tsa_rejection())
    with pytest.raises(FormatNotRecognizedError):
        compare_imprint(no_token, b"x")


def tsa_rejection(message: str = "Algoritmo non supportato") -> bytes:
    """TimeStampResp di rifiuto, scritta a mano: PKIStatusInfo senza marca, failInfo badAlg."""
    from certool.core import der

    text = der.encode_tlv(0x0C, message.encode())
    status = der.encode_tlv(
        der.TAG_SEQUENCE,
        der.encode_tlv(der.TAG_INTEGER, b"\x02")
        + der.encode_tlv(der.TAG_SEQUENCE, text)
        + der.encode_tlv(der.TAG_BIT_STRING, b"\x07\x80"),
    )
    return der.encode_tlv(der.TAG_SEQUENCE, status)


# --- albero e ASN.1 ---


def _walk(nodes: tuple[DetailNode, ...]) -> list[DetailNode]:
    out = []
    for node in nodes:
        out.append(node)
        out.extend(_walk(node.children))
    return out


def test_albero_e_asn1(pki: dict[str, object]) -> None:
    token = wrap_response(make_token(pki["key"], pki["cert"]))  # type: ignore[arg-type]
    parsed = load_timestamp(token)
    info = describe_timestamp(parsed)
    text = "\n".join(flatten_nodes(timestamp_tree(parsed, info)))
    for expected in (
        "Esito della richiesta: concessa",
        "Policy della TSA: 1.2.3.4.1",
        "Algoritmo di hash: sha256",
        "Numero di serie: 7",
        "Precisione: 1 s + 500 ms",
        "Ordinamento garantito: sì",
        "Nonce: 75BCD15",
        "Attributi firmati (4)",
        "message-digest",
        "signing-certificate-v2",
        "Controlli (",
        "Certificati inclusi (1)",
        "Soggetto: CN=TSA Prova",
    ):
        assert expected in text, expected
    labels = [n.label for n in _walk(timestamp_asn1(parsed))]
    for name in (
        "TimeStampResp",
        "status",
        "ContentInfo",
        "contentType",
        "signedData",
        "digestAlgorithms",
        "encapContentInfo",
        "eContentType",
        "TSTInfo",
        "messageImprint",
        "serialNumber",
        "genTime",
        "accuracy",
        "ordering",
        "nonce",
        "certificates",
        "signerInfos",
        "signerInfo",
        "sid",
        "signedAttrs",
        "signatureAlgorithm",
        "signature",
    ):
        assert any(f"— {name}" in label for label in labels), name
    bare = load_timestamp(make_token(pki["key"], pki["cert"]))  # type: ignore[arg-type]
    bare_labels = [n.label for n in _walk(timestamp_asn1(bare))]
    assert bare_labels[0].startswith("SEQUENCE — ContentInfo")


# --- servizio ---


def test_servizio_file_ricontrollo_e_salvataggio(pki: dict[str, object], tmp_path: Path) -> None:
    token = make_token(pki["key"], pki["cert"], include_cert=False)  # type: ignore[arg-type]
    path = tmp_path / "marca.tst"
    path.write_bytes(token)
    inspection = inspect_timestamp_file(path)
    assert inspection.file_name == "marca.tst" and inspection.source_format == "DER"
    assert not inspection.info.signer
    certs = tmp_path / "tsa.pem"
    cert, ca = pki["cert"], pki["ca"]
    assert isinstance(cert, x509.Certificate) and isinstance(ca, x509.Certificate)
    certs.write_bytes(cert.public_bytes(PEM) + ca.public_bytes(PEM))
    updated = recheck_with_certificates(inspection, certs)
    assert updated.info.signer == "CN=TSA Prova"
    assert all(c.result is CheckResult.OK for c in updated.info.checks)
    assert updated.data == inspection.data
    junk = tmp_path / "x.pem"
    junk.write_bytes(b"niente")
    with pytest.raises(FormatNotRecognizedError):
        recheck_with_certificates(inspection, junk)
    out = tmp_path / "copia.tst"
    save_timestamp_bytes(inspection.data, out)
    assert out.read_bytes() == token


def test_confronto_con_un_file_grande_letto_a_blocchi(
    pki: dict[str, object], tmp_path: Path
) -> None:
    big = tmp_path / "grande.bin"
    block = bytes(range(256)) * 4096  # 1 MiB
    with big.open("wb") as stream:
        for _ in range(12):  # 12 MiB: oltre il limite di lettura dei certificati
            stream.write(block)
    key, cert = pki["key"], pki["cert"]
    token = make_token(key, cert, payload=block * 12)  # type: ignore[arg-type]
    inspection = inspect_timestamp_bytes(token, "t.tst")
    assert check_timestamp_against_file(inspection, big).matches


def test_confronto_con_un_file_che_manca_o_con_hash_ignoto(
    pki: dict[str, object], tmp_path: Path
) -> None:
    from certool.core.errors import CerToolError

    inspection = inspect_timestamp_bytes(make_token(pki["key"], pki["cert"]), "t")  # type: ignore[arg-type]
    with pytest.raises(CerToolError, match="non esiste"):
        check_timestamp_against_file(inspection, tmp_path / "manca.bin")
    rejected = inspect_timestamp_bytes(tsa_rejection(), "r")
    with pytest.raises(FormatNotRecognizedError):
        check_timestamp_against_file(rejected, tmp_path / "x")


# --- interfaccia ---


@pytest.fixture
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])  # type: ignore[return-value]


@pytest.fixture
def messages(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    seen: list[tuple[str, str]] = []
    for name in ("information", "warning"):
        monkeypatch.setattr(
            QMessageBox, name, lambda parent, title, text, _s=seen: _s.append((title, text))
        )
    return seen


def _choose(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(path), ""))
    )


def _summary_rows(window: MainWindow) -> dict[str, str]:
    from PySide6.QtWidgets import QFormLayout, QLabel

    form = window._detail.summary._form
    rows: dict[str, str] = {}
    for i in range(form.rowCount()):
        label = form.itemAt(i, QFormLayout.ItemRole.LabelRole)
        field = form.itemAt(i, QFormLayout.ItemRole.FieldRole)
        if label is not None and field is not None:
            name, value = label.widget(), field.widget()
            assert isinstance(name, QLabel) and isinstance(value, QLabel)
            rows[name.text().replace("<b>", "").replace("</b>", "")] = value.text()
    return rows


def test_apertura_dalla_finestra_e_riepilogo(
    qapp: QApplication,
    pki: dict[str, object],
    tmp_path: Path,
    messages: list[tuple[str, str]],
) -> None:
    path = tmp_path / "strano.bin"
    path.write_bytes(wrap_response(make_token(pki["key"], pki["cert"])))  # type: ignore[arg-type]
    window = MainWindow()
    window.open_path(path)
    assert messages == []
    assert window._ts is not None and window._crl is None and window._ocsp is None
    assert window._chain.item(0).text().startswith("Marca: ")
    assert window._verify_signature_action.isEnabled()
    assert window._compare_imprint_action.isEnabled()
    rows = _summary_rows(window)
    assert rows["Esito della richiesta"] == "Concessa"
    assert rows["Nome della TSA"] == "non indicato"
    assert rows["Certificato della TSA"] == "CN=TSA Prova"
    assert rows["Firma della marca"].startswith("✔")
    assert rows["Emittente del certificato della TSA"].startswith("○")
    assert rows["Impronta del file"].startswith("Non confrontata")
    panel = window._detail
    assert panel.tree.top_level_labels()[0] == "Esito della richiesta"
    window._chain.setCurrentRow(-1)
    window._chain.setCurrentRow(0)
    assert panel.tree.top_level_labels()


def test_confronto_con_un_file_dal_menu(
    qapp: QApplication,
    pki: dict[str, object],
    tmp_path: Path,
    messages: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "m.tst"
    path.write_bytes(make_token(pki["key"], pki["cert"]))  # type: ignore[arg-type]
    window = MainWindow()
    window.open_path(path)
    good = tmp_path / "documento.txt"
    good.write_bytes(PAYLOAD)
    _choose(monkeypatch, good)
    window._compare_timestamp_file()
    assert _summary_rows(window)["Impronta del file"].startswith("Corrisponde ✔")
    assert messages[-1][0] == "Confronto con il file"
    bad = tmp_path / "modificato.txt"
    bad.write_bytes(PAYLOAD + b"!")
    _choose(monkeypatch, bad)
    window._compare_timestamp_file()
    assert _summary_rows(window)["Impronta del file"].startswith("NON corrisponde ✘")
    _choose(monkeypatch, tmp_path / "manca.txt")
    window._compare_timestamp_file()
    assert messages[-1][0] == "Confronto non possibile"


def test_ricontrollo_con_i_certificati_dal_menu(
    qapp: QApplication,
    pki: dict[str, object],
    tmp_path: Path,
    messages: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "m.tst"
    path.write_bytes(make_token(pki["key"], pki["cert"]))  # type: ignore[arg-type]
    window = MainWindow()
    window.open_path(path)
    ca = pki["ca"]
    assert isinstance(ca, x509.Certificate)
    ca_path = tmp_path / "ca.pem"
    ca_path.write_bytes(ca.public_bytes(PEM))
    _choose(monkeypatch, ca_path)
    window._verify_signature()
    assert _summary_rows(window)["Emittente del certificato della TSA"].startswith("✔")
    assert messages[-1][0] == "Controlli sulla marca temporale"
    assert "Nessun errore" in messages[-1][1]
    junk = tmp_path / "junk.pem"
    junk.write_bytes(b"niente")
    _choose(monkeypatch, junk)
    window._verify_signature()
    assert messages[-1][0] == "Verifica non possibile"


def test_risposta_rifiutata_non_abilita_le_verifiche(qapp: QApplication, tmp_path: Path) -> None:
    path = tmp_path / "no.tsr"
    path.write_bytes(tsa_rejection())
    window = MainWindow()
    window.open_path(path)
    assert window._ts is not None
    assert not window._verify_signature_action.isEnabled()
    assert not window._compare_imprint_action.isEnabled()
    assert _summary_rows(window)["Esito della richiesta"] == "RIFIUTATA"


def test_aprire_altro_azzera_lo_stato_della_marca(
    qapp: QApplication, pki: dict[str, object], tmp_path: Path
) -> None:
    window = MainWindow()
    window.show_downloaded_timestamp(make_token(pki["key"], pki["cert"]), "m")  # type: ignore[arg-type]
    assert window._ts is not None
    cert = pki["cert"]
    assert isinstance(cert, x509.Certificate)
    path = tmp_path / "c.pem"
    path.write_bytes(cert.public_bytes(PEM))
    window.open_path(path)
    assert window._ts is None
    assert not window._compare_imprint_action.isEnabled()
    assert not window._verify_signature_action.isEnabled()
