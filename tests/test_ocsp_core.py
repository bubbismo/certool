from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from certool.core.errors import FormatNotRecognizedError
from certool.core.ocsp import (
    OcspUnsuccessfulError,
    ResponderRole,
    build_ocsp_request,
    evaluate_ocsp,
)
from certool.core.revocation import RevocationStatus

NOW = datetime.now(UTC).replace(microsecond=0)  # produced_at lo fissa la libreria: ora reale
DER = serialization.Encoding.DER


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    subject: str,
    key: Any,
    issuer: str,
    issuer_key: Any,
    serial: int,
    *extensions: tuple[x509.ExtensionType, bool],
    not_after: datetime = NOW + timedelta(days=100),
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOW - timedelta(days=100))
        .not_valid_after(not_after)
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


def _response(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    signer: Any,
    signer_cert: x509.Certificate,
    *,
    status: ocsp.OCSPCertStatus = ocsp.OCSPCertStatus.GOOD,
    this_update: datetime = NOW - timedelta(hours=1),
    next_update: datetime | None = NOW + timedelta(days=1),
    revocation_time: datetime | None = None,
    reason: x509.ReasonFlags | None = None,
    algorithm: hashes.HashAlgorithm | None = None,
    by_hash: bool = False,
    include: list[x509.Certificate] | None = None,
    sign_hash: hashes.HashAlgorithm | None = None,
) -> bytes:
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=cert,
        issuer=issuer,
        algorithm=algorithm or hashes.SHA1(),
        cert_status=status,
        this_update=this_update,
        next_update=next_update,
        revocation_time=revocation_time,
        revocation_reason=reason,
    )
    encoding = ocsp.OCSPResponderEncoding.HASH if by_hash else ocsp.OCSPResponderEncoding.NAME
    builder = builder.responder_id(encoding, signer_cert)
    if include:
        builder = builder.certificates(include)
    algo = sign_hash if sign_hash is not None else hashes.SHA256()
    return builder.sign(
        signer, None if isinstance(signer, ed25519.Ed25519PrivateKey) else algo
    ).public_bytes(DER)


# --- richiesta ---


def test_la_richiesta_contiene_solo_l_identificativo_del_certificato(
    ca: x509.Certificate, leaf: x509.Certificate
) -> None:
    request = ocsp.load_der_ocsp_request(build_ocsp_request(leaf, ca))
    assert request.serial_number == leaf.serial_number
    assert isinstance(request.hash_algorithm, hashes.SHA1)
    assert len(request.extensions) == 0  # nessun nonce né altre estensioni
    reference = ocsp.OCSPRequestBuilder().add_certificate(leaf, ca, hashes.SHA1()).build()
    assert request.issuer_name_hash == reference.issuer_name_hash
    assert request.issuer_key_hash == reference.issuer_key_hash


def test_la_richiesta_non_contiene_dati_del_certificato(
    ca: x509.Certificate, leaf: x509.Certificate
) -> None:
    data = build_ocsp_request(leaf, ca)
    assert leaf.public_bytes(DER) not in data
    assert b"Foglia" not in data  # il nome del certificato non viaggia
    assert len(data) < 120  # una richiesta minima: CertID e poco altro


# --- stati ---


def test_certificato_valido_firmato_dall_emittente(ca_key: Any, ca: Any, leaf: Any) -> None:
    check = evaluate_ocsp(_response(leaf, ca, ca_key, ca), leaf, ca, NOW)
    assert check.status is RevocationStatus.GOOD
    assert check.signature_valid
    assert check.responder_role is ResponderRole.ISSUER
    assert check.responder == "CN=CA Prova"
    assert check.entry is None
    assert check.warnings == ()
    assert abs(check.produced_at - datetime.now(UTC)) < timedelta(minutes=5)  # la fissa la libreria
    assert check.this_update == NOW - timedelta(hours=1)
    assert check.next_update == NOW + timedelta(days=1)
    assert check.signature_algorithm == "sha256WithRSAEncryption"


def test_certificato_revocato_con_motivo_e_data(ca_key: Any, ca: Any, leaf: Any) -> None:
    when = NOW - timedelta(days=3)
    data = _response(
        leaf,
        ca,
        ca_key,
        ca,
        status=ocsp.OCSPCertStatus.REVOKED,
        revocation_time=when,
        reason=x509.ReasonFlags.key_compromise,
    )
    check = evaluate_ocsp(data, leaf, ca, NOW)
    assert check.status is RevocationStatus.REVOKED
    assert check.entry is not None
    assert check.entry.date == when
    assert check.entry.reason == "compromissione della chiave"
    assert check.entry.reason_code == "key_compromise"


def test_revocato_senza_motivo(ca_key: Any, ca: Any, leaf: Any) -> None:
    data = _response(leaf, ca, ca_key, ca, status=ocsp.OCSPCertStatus.REVOKED, revocation_time=NOW)
    check = evaluate_ocsp(data, leaf, ca, NOW)
    assert check.status is RevocationStatus.REVOKED
    assert check.entry is not None
    assert check.entry.reason is None


def test_certificato_sospeso(ca_key: Any, ca: Any, leaf: Any) -> None:
    data = _response(
        leaf,
        ca,
        ca_key,
        ca,
        status=ocsp.OCSPCertStatus.REVOKED,
        revocation_time=NOW - timedelta(days=1),
        reason=x509.ReasonFlags.certificate_hold,
    )
    assert evaluate_ocsp(data, leaf, ca, NOW).status is RevocationStatus.ON_HOLD


def test_certificato_sconosciuto_al_server(ca_key: Any, ca: Any, leaf: Any) -> None:
    data = _response(leaf, ca, ca_key, ca, status=ocsp.OCSPCertStatus.UNKNOWN)
    check = evaluate_ocsp(data, leaf, ca, NOW)
    assert check.status is RevocationStatus.UNKNOWN
    assert any("non conoscere" in w for w in check.warnings)


# --- identificativo del risponditore e algoritmi ---


@pytest.mark.parametrize("by_hash", [False, True])
def test_risponditore_identificato_per_nome_o_per_hash_della_chiave(
    ca_key: Any, ca: Any, leaf: Any, by_hash: bool
) -> None:
    check = evaluate_ocsp(_response(leaf, ca, ca_key, ca, by_hash=by_hash), leaf, ca, NOW)
    assert check.signature_valid
    assert check.responder_role is ResponderRole.ISSUER
    if by_hash:
        assert check.responder.startswith("chiave ")


@pytest.mark.parametrize("algorithm", [hashes.SHA1(), hashes.SHA256(), hashes.SHA384()])
def test_hash_diversi_nel_certid(
    ca_key: Any, ca: Any, leaf: Any, algorithm: hashes.HashAlgorithm
) -> None:
    data = _response(leaf, ca, ca_key, ca, algorithm=algorithm)
    assert evaluate_ocsp(data, leaf, ca, NOW).status is RevocationStatus.GOOD


@pytest.mark.parametrize("sign_hash", [hashes.SHA256(), hashes.SHA384(), hashes.SHA512()])
def test_hash_diversi_nella_firma(
    ca_key: Any, ca: Any, leaf: Any, sign_hash: hashes.HashAlgorithm
) -> None:
    data = _response(leaf, ca, ca_key, ca, sign_hash=sign_hash)
    assert evaluate_ocsp(data, leaf, ca, NOW).signature_valid


def test_ca_con_chiave_ec() -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    ec_ca = _cert("CA EC", key, "CA EC", key, 1)
    cert = _cert("F", ec.generate_private_key(ec.SECP256R1()), "CA EC", key, 5)
    check = evaluate_ocsp(_response(cert, ec_ca, key, ec_ca), cert, ec_ca, NOW)
    assert check.status is RevocationStatus.GOOD
    assert check.signature_valid
    assert check.signature_algorithm == "ecdsa-with-SHA256"


# --- risponditore delegato ---


def _delegate(
    ca_key: Any,
    *,
    eku: bool = True,
    issuer_name: str = "CA Prova",
    issued_by: Any = None,
    not_after: datetime = NOW + timedelta(days=30),
) -> tuple[Any, x509.Certificate]:
    key = rsa.generate_private_key(65537, 2048)
    extensions: list[tuple[x509.ExtensionType, bool]] = []
    if eku:
        extensions.append((x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), False))
    cert = _cert(
        "Risponditore OCSP",
        key,
        issuer_name,
        issued_by or ca_key,
        7,
        *extensions,
        not_after=not_after,
    )
    return key, cert


def test_risponditore_delegato_valido(ca_key: Any, ca: Any, leaf: Any) -> None:
    key, delegate = _delegate(ca_key)
    data = _response(leaf, ca, key, delegate, include=[delegate])
    check = evaluate_ocsp(data, leaf, ca, NOW)
    assert check.status is RevocationStatus.GOOD
    assert check.signature_valid
    assert check.responder_role is ResponderRole.DELEGATED
    assert check.responder == "CN=Risponditore OCSP"


def test_risponditore_delegato_identificato_per_hash(ca_key: Any, ca: Any, leaf: Any) -> None:
    key, delegate = _delegate(ca_key)
    data = _response(leaf, ca, key, delegate, include=[delegate], by_hash=True)
    assert evaluate_ocsp(data, leaf, ca, NOW).responder_role is ResponderRole.DELEGATED


def test_delegato_senza_uso_firma_ocsp_non_vale(ca_key: Any, ca: Any, leaf: Any) -> None:
    key, delegate = _delegate(ca_key, eku=False)
    check = evaluate_ocsp(_response(leaf, ca, key, delegate, include=[delegate]), leaf, ca, NOW)
    assert not check.signature_valid
    assert check.status is RevocationStatus.UNKNOWN
    assert check.responder_role is ResponderRole.UNVERIFIED
    assert any("firma OCSP" in w for w in check.warnings)


def test_delegato_emesso_da_un_altra_ca_non_vale(ca_key: Any, ca: Any, leaf: Any) -> None:
    other = rsa.generate_private_key(65537, 2048)
    key, delegate = _delegate(ca_key, issued_by=other)
    check = evaluate_ocsp(_response(leaf, ca, key, delegate, include=[delegate]), leaf, ca, NOW)
    assert not check.signature_valid
    assert any("non è stato emesso dalla CA emittente" in w for w in check.warnings)


def test_delegato_scaduto_non_vale(ca_key: Any, ca: Any, leaf: Any) -> None:
    key, delegate = _delegate(ca_key, not_after=NOW - timedelta(days=1))
    check = evaluate_ocsp(_response(leaf, ca, key, delegate, include=[delegate]), leaf, ca, NOW)
    assert not check.signature_valid
    assert any("scaduto" in w for w in check.warnings)


def test_delegato_non_incluso_nella_risposta(ca_key: Any, ca: Any, leaf: Any) -> None:
    key, delegate = _delegate(ca_key)
    check = evaluate_ocsp(_response(leaf, ca, key, delegate), leaf, ca, NOW)  # senza include
    assert not check.signature_valid
    assert check.responder_role is ResponderRole.UNVERIFIED
    assert any("identificare chi ha firmato" in w for w in check.warnings)


# --- affidabilità ---


def test_firma_non_valida(ca_key: Any, ca: Any, leaf: Any) -> None:
    impostor = rsa.generate_private_key(65537, 2048)
    fake_ca = _cert("CA Prova", impostor, "CA Prova", impostor, 1)  # stesso nome, altra chiave
    data = _response(
        leaf, ca, impostor, fake_ca, status=ocsp.OCSPCertStatus.REVOKED, revocation_time=NOW
    )  # dichiara di essere «CA Prova», ma firma con un'altra chiave
    check = evaluate_ocsp(data, leaf, ca, NOW)
    assert not check.signature_valid
    assert check.status is RevocationStatus.UNKNOWN  # nemmeno la revoca è creduta
    assert check.entry is None
    assert any("firma della risposta NON è valida" in w for w in check.warnings)


def test_risposta_per_un_altro_numero_di_serie(ca_key: Any, ca: Any, leaf: Any) -> None:
    other = _cert("Altro", ec.generate_private_key(ec.SECP256R1()), "CA Prova", ca_key, 555)
    data = _response(other, ca, ca_key, ca)  # valida e firmata bene, ma per un altro certificato
    check = evaluate_ocsp(data, leaf, ca, NOW)
    assert check.status is RevocationStatus.UNKNOWN
    assert any("altro certificato" in w for w in check.warnings)


def test_risposta_per_un_altro_emittente(ca_key: Any, ca: Any, leaf: Any) -> None:
    other_key = rsa.generate_private_key(65537, 2048)
    other_ca = _cert("Altra CA", other_key, "Altra CA", other_key, 1)
    same_serial = _cert("F", ec.generate_private_key(ec.SECP256R1()), "Altra CA", other_key, 100)
    data = _response(same_serial, other_ca, other_key, other_ca)  # stesso seriale, altra CA
    check = evaluate_ocsp(data, leaf, ca, NOW)
    assert check.status is RevocationStatus.UNKNOWN
    assert any("altro certificato o un'altra CA" in w for w in check.warnings)


# --- validità nel tempo ---


def test_risposta_scaduta_con_certificato_valido_e_indeterminata(
    ca_key: Any, ca: Any, leaf: Any
) -> None:
    data = _response(
        leaf,
        ca,
        ca_key,
        ca,
        this_update=NOW - timedelta(days=5),
        next_update=NOW - timedelta(days=1),
    )
    check = evaluate_ocsp(data, leaf, ca, NOW)
    assert check.status is RevocationStatus.UNKNOWN
    assert any("SCADUTA" in w for w in check.warnings)


def test_risposta_scaduta_ma_revocato_resta_revocato(ca_key: Any, ca: Any, leaf: Any) -> None:
    data = _response(
        leaf,
        ca,
        ca_key,
        ca,
        status=ocsp.OCSPCertStatus.REVOKED,
        revocation_time=NOW - timedelta(days=9),
        this_update=NOW - timedelta(days=5),
        next_update=NOW - timedelta(days=1),
    )
    check = evaluate_ocsp(data, leaf, ca, NOW)
    assert check.status is RevocationStatus.REVOKED
    assert any("SCADUTA" in w for w in check.warnings)


@pytest.mark.parametrize("hours_left", [48, 1, 0.01])
def test_risposta_che_scade_a_breve_non_genera_avvisi(
    ca_key: Any, ca: Any, leaf: Any, hours_left: float
) -> None:
    data = _response(leaf, ca, ca_key, ca, next_update=NOW + timedelta(hours=hours_left))
    check = evaluate_ocsp(data, leaf, ca, NOW)
    assert check.status is RevocationStatus.GOOD
    assert check.warnings == ()


def test_risposta_senza_next_update(ca_key: Any, ca: Any, leaf: Any) -> None:
    check = evaluate_ocsp(_response(leaf, ca, ca_key, ca, next_update=None), leaf, ca, NOW)
    assert check.next_update is None
    assert check.status is RevocationStatus.GOOD
    assert check.warnings == ()


def test_data_nel_futuro(ca_key: Any, ca: Any, leaf: Any) -> None:
    data = _response(
        leaf,
        ca,
        ca_key,
        ca,
        this_update=NOW + timedelta(hours=3),
        next_update=NOW + timedelta(days=1),
    )
    assert any("orologio" in w for w in evaluate_ocsp(data, leaf, ca, NOW).warnings)


# --- risposte non riuscite o illeggibili ---


@pytest.mark.parametrize(
    ("status", "fragment"),
    [
        (ocsp.OCSPResponseStatus.MALFORMED_REQUEST, "malformata"),
        (ocsp.OCSPResponseStatus.INTERNAL_ERROR, "errore interno"),
        (ocsp.OCSPResponseStatus.TRY_LATER, "riprova più tardi"),
        (ocsp.OCSPResponseStatus.SIG_REQUIRED, "firmata"),
        (ocsp.OCSPResponseStatus.UNAUTHORIZED, "non può rispondere"),
    ],
)
def test_esiti_non_riusciti(
    ca: Any, leaf: Any, status: ocsp.OCSPResponseStatus, fragment: str
) -> None:
    data = ocsp.OCSPResponseBuilder.build_unsuccessful(status).public_bytes(DER)
    with pytest.raises(OcspUnsuccessfulError, match=fragment):
        evaluate_ocsp(data, leaf, ca, NOW)


@pytest.mark.parametrize("data", [b"", b"<html>Errore</html>", b"\x30\x03\x02\x01\x01"])
def test_risposta_illeggibile(ca: Any, leaf: Any, data: bytes) -> None:
    with pytest.raises(FormatNotRecognizedError, match="OCSP"):
        evaluate_ocsp(data, leaf, ca, NOW)
