"""Marche temporali RFC 3161: lettura, controlli e verifica contro un'impronta.

Lavora solo su byte e oggetti in memoria: nessuna rete. Per leggere le strutture CMS e
TSTInfo usa `asn1crypto` (la libreria `cryptography` non le espone).

La verifica controlla la marca in sé: integrità del contenuto firmato, firma, certificato
della TSA (uso «timeStamping», coerenza con l'attributo signingCertificate, validità alla
data della marca). Il percorso fino a una radice di fiducia si controlla solo se si danno
i certificati della CA, e solo per un livello: la validazione completa è un'altra funzione.
"""

import base64
import binascii
import contextlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum

from asn1crypto import cms, core, tsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from certool.core import der
from certool.core.errors import FormatNotRecognizedError

_PEM = re.compile(
    rb"-----BEGIN (?:PKCS7|CMS|TIMESTAMP)-----(.*?)-----END (?:PKCS7|CMS|TIMESTAMP)-----", re.DOTALL
)
_OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"

_HASHES: dict[str, type[hashes.HashAlgorithm]] = {
    "md5": hashes.MD5,
    "sha1": hashes.SHA1,
    "sha224": hashes.SHA224,
    "sha256": hashes.SHA256,
    "sha384": hashes.SHA384,
    "sha512": hashes.SHA512,
    "sha3_224": hashes.SHA3_224,
    "sha3_256": hashes.SHA3_256,
    "sha3_384": hashes.SHA3_384,
    "sha3_512": hashes.SHA3_512,
}
WEAK_HASHES = {"md5": "non è più sicuro", "sha1": "è deprecato"}

_STATUS_TEXT = {
    "granted": "concessa",
    "granted_with_mods": "concessa con modifiche",
    "rejection": "RIFIUTATA",
    "waiting": "in attesa",
    "revocation_warning": "avviso di revoca imminente",
    "revocation_notification": "revoca avvenuta",
}


class CheckResult(Enum):
    OK = "ok"
    FAILED = "non riuscito"
    WARNING = "avviso"
    NOT_DONE = "non eseguito"


@dataclass(frozen=True)
class Check:
    """Un controllo sulla marca, con esito e spiegazione."""

    name: str
    result: CheckResult
    detail: str = ""


@dataclass(frozen=True)
class TimestampInfo:
    is_response: bool  # il file è una TimeStampResp (con esito) e non solo la marca
    status: str | None  # es. «granted»
    status_text: str | None
    status_messages: tuple[str, ...]
    fail_info: tuple[str, ...]
    sha256: str  # impronta del file della marca, così com'è
    # TSTInfo (vuoti se la risposta è stata rifiutata e non c'è la marca)
    has_token: bool = False
    version: str = ""
    policy: str = ""
    hash_algorithm: str = ""
    imprint: str = ""  # esadecimale con i due punti
    serial_hex: str = ""
    gen_time: datetime | None = None
    accuracy: str | None = None
    ordering: bool = False
    nonce: str | None = None
    tsa: str | None = None
    # firmatario
    signer: str | None = None  # soggetto del certificato che ha firmato
    digest_algorithm: str = ""
    signature_algorithm: str = ""
    certificates: tuple[str, ...] = ()
    checks: tuple[Check, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ImprintCheck:
    """Confronto tra l'impronta contenuta nella marca e quella di un file."""

    matches: bool
    algorithm: str
    expected: str
    actual: str


@dataclass(frozen=True)
class ParsedTimestamp:
    """Marca letta: la risposta (se c'era) e il ContentInfo con la marca (se presente)."""

    response: tsp.PKIStatusInfo | None  # lo stato della risposta, se il file è una TimeStampResp
    token: cms.ContentInfo | None
    raw: bytes


# --- lettura ---


def _hex(data: bytes) -> str:
    return ":".join(f"{b:02X}" for b in data)


def _raw_der(data: bytes) -> bytes | None:
    pem = _PEM.search(data)
    text = pem.group(1) if pem is not None else data
    if pem is None and der.parse_single(text) is not None:
        return text
    try:
        decoded = base64.b64decode(b"".join(text.split()), validate=True)
    except (binascii.Error, ValueError):
        return None
    return decoded if der.parse_single(decoded) is not None else None


def load_timestamp(data: bytes) -> ParsedTimestamp:
    """Legge una marca (ContentInfo) o una risposta completa (TimeStampResp), in DER/PEM/Base64."""
    raw = _raw_der(data)
    root = der.parse_single(raw) if raw is not None else None
    kids = der.children(root) if root else None
    if raw is None or root is None or not kids:
        raise FormatNotRecognizedError("Il file non è una marca temporale (DER, PEM o Base64).")
    try:
        if kids[0].tag == der.TAG_OID:
            token = cms.ContentInfo.load(raw)
            _ = token["content"]["encap_content_info"]  # forza la lettura: sbaglia se non CMS
            parsed = ParsedTimestamp(None, token, raw)
        else:
            # asn1crypto non sa leggere una TimeStampResp senza marca (rifiuto): si leggono
            # lo stato e, se c'è, la marca separatamente
            status = tsp.PKIStatusInfo.load(_slice(raw, root, kids[0]))
            _ = status["status"].native
            token_obj = None
            if len(kids) > 1:
                token_obj = cms.ContentInfo.load(_slice(raw, root, kids[1]))
                _ = token_obj["content"]["encap_content_info"]
            parsed = ParsedTimestamp(status, token_obj, raw)
    except (ValueError, TypeError, KeyError) as exc:
        raise FormatNotRecognizedError("La marca temporale è danneggiata o incompleta.") from exc
    if parsed.token is not None:
        try:
            signed_data(parsed.token)
            tst_info(parsed.token)
        except (ValueError, TypeError, KeyError) as exc:
            raise FormatNotRecognizedError(
                "Il file è una struttura CMS ma non contiene una marca temporale (TSTInfo)."
            ) from exc
    return parsed


def _slice(raw: bytes, root: der.Tlv, child: der.Tlv) -> bytes:
    """I byte di `child` (figlio di `root`) così come sono scritti nel file."""
    start = root.header_length + child.offset
    return raw[start : start + child.header_length + len(child.value)]


def encoding_of(data: bytes) -> str:
    if _PEM.search(data):
        return "PEM"
    return "DER" if der.parse_single(data) is not None else "Base64"


def signed_data(token: cms.ContentInfo) -> cms.SignedData:
    if token["content_type"].native != "signed_data":
        raise ValueError("non è un SignedData")
    return token["content"]


def tst_info(token: cms.ContentInfo) -> tsp.TSTInfo:
    encap = signed_data(token)["encap_content_info"]
    if encap["content_type"].native != "tst_info" or encap["content"].parsed is None:
        raise ValueError("manca il TSTInfo")
    return encap["content"].parsed


def tst_info_bytes(token: cms.ContentInfo) -> bytes:
    """I byte DER del TSTInfo, quelli su cui è calcolato il message-digest."""
    return bytes(signed_data(token)["encap_content_info"]["content"].contents)


# --- certificati ---


def _to_crypto(cert: asn1_x509.Certificate) -> x509.Certificate | None:
    try:
        return x509.load_der_x509_certificate(cert.dump())
    except ValueError:
        return None


def embedded_certificates(token: cms.ContentInfo) -> list[x509.Certificate]:
    result = []
    certificates = signed_data(token)["certificates"]
    for choice in certificates if certificates.native is not None else []:
        if choice.name == "certificate":
            converted = _to_crypto(choice.chosen)
            if converted is not None:
                result.append(converted)
    return result


def _ski(cert: x509.Certificate) -> bytes:
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    except x509.ExtensionNotFound:
        return x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest


def _matches_sid(cert: x509.Certificate, sid: cms.SignerIdentifier) -> bool:
    if sid.name == "issuer_and_serial_number":
        value = sid.chosen
        return bool(
            cert.serial_number == value["serial_number"].native
            and cert.issuer.public_bytes() == value["issuer"].dump()
        )
    return bool(_ski(cert) == sid.chosen.native)


def find_signer(token: cms.ContentInfo, extra: list[x509.Certificate]) -> x509.Certificate | None:
    """Il certificato del firmatario, tra quelli inclusi nella marca e quelli forniti."""
    sid = signer_info(token)["sid"]
    for cert in [*embedded_certificates(token), *extra]:
        if _matches_sid(cert, sid):
            return cert
    return None


def signer_info(token: cms.ContentInfo) -> cms.SignerInfo:
    infos = signed_data(token)["signer_infos"]
    if len(infos) < 1:
        raise ValueError("nessun firmatario")
    return infos[0]


# --- firma ---


def _hash(name: str) -> hashes.HashAlgorithm | None:
    cls = _HASHES.get(name)
    return cls() if cls is not None else None


def _signed_attrs_bytes(info: cms.SignerInfo) -> bytes | None:
    """Gli attributi firmati come SET OF (tag 0x31): la forma su cui è calcolata la firma."""
    attrs = info["signed_attrs"]
    if attrs.native is None:
        return None
    raw: bytes = attrs.dump()
    return b"\x31" + raw[1:]  # nel SignerInfo hanno il tag [0] implicito


def _verify_signature(public_key: object, info: cms.SignerInfo, signed: bytes) -> bool:
    signature = bytes(info["signature"].native)
    sig_algorithm = info["signature_algorithm"]
    try:
        kind = sig_algorithm.signature_algo
    except ValueError:
        return False
    digest_name = info["digest_algorithm"]["algorithm"].native
    with contextlib.suppress(ValueError):  # rsaEncryption «nudo»: vale il campo digestAlgorithm
        digest_name = sig_algorithm.hash_algo
    algorithm = _hash(digest_name)
    try:
        if isinstance(public_key, rsa.RSAPublicKey) and algorithm is not None:
            if kind == "rsassa_pss":
                params = sig_algorithm["parameters"]
                pss_hash = _hash(params["hash_algorithm"]["algorithm"].native) or algorithm
                mgf_hash = _hash(params["mask_gen_algorithm"]["parameters"]["algorithm"].native)
                salt = params["salt_length"].native
                public_key.verify(
                    signature,
                    signed,
                    padding.PSS(padding.MGF1(mgf_hash or pss_hash), salt),
                    pss_hash,
                )
            else:
                public_key.verify(signature, signed, padding.PKCS1v15(), algorithm)
        elif isinstance(public_key, ec.EllipticCurvePublicKey) and algorithm is not None:
            public_key.verify(signature, signed, ec.ECDSA(algorithm))
        elif isinstance(public_key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            public_key.verify(signature, signed)
        else:
            return False
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError, KeyError):
        return False
    return True


def _attribute(info: cms.SignerInfo, name: str) -> core.Asn1Value | None:
    attrs = info["signed_attrs"]
    if attrs.native is None:
        return None
    for attr in attrs:
        if attr["type"].native == name:
            return attr["values"][0]
    return None


# --- controlli ---


def _check_signing_certificate(info: cms.SignerInfo, cert: x509.Certificate) -> Check:
    name = "Certificato indicato nella marca (signingCertificate)"
    from cryptography.hazmat.primitives.serialization import Encoding

    der_cert = cert.public_bytes(Encoding.DER)
    for attr_name, default_hash in (
        ("signing_certificate_v2", "sha256"),
        ("signing_certificate", "sha1"),
    ):
        value = _attribute(info, attr_name)
        if value is None:
            continue
        certs = value["certs"]
        if len(certs) == 0:
            return Check(name, CheckResult.FAILED, "l'attributo non indica nessun certificato")
        first = certs[0]
        hash_name = (
            first["hash_algorithm"]["algorithm"].native
            if attr_name.endswith("v2")
            else default_hash
        )
        algorithm = _hash(hash_name)
        if algorithm is None:
            return Check(name, CheckResult.NOT_DONE, f"algoritmo {hash_name} non supportato")
        digest = hashes.Hash(algorithm)
        digest.update(der_cert)
        if digest.finalize() != bytes(first["cert_hash"].native):
            return Check(
                name,
                CheckResult.FAILED,
                "l'impronta nell'attributo non corrisponde al certificato che ha firmato",
            )
        issuer_serial = first["issuer_serial"]
        if issuer_serial.native is not None and (
            issuer_serial["serial_number"].native != cert.serial_number
        ):
            return Check(name, CheckResult.FAILED, "il numero di serie indicato è diverso")
        return Check(name, CheckResult.OK, f"impronta {hash_name} coerente con il certificato")
    return Check(
        name,
        CheckResult.FAILED,
        "manca l'attributo signingCertificate, obbligatorio nelle marche RFC 3161",
    )


def _check_tsa_usage(cert: x509.Certificate) -> Check:
    name = "Uso del certificato della TSA (timeStamping)"
    try:
        extension = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        return Check(name, CheckResult.FAILED, "manca l'uso esteso della chiave «timeStamping»")
    usages = list(extension.value)
    if ExtendedKeyUsageOID.TIME_STAMPING not in usages:
        return Check(name, CheckResult.FAILED, "l'uso «timeStamping» non è presente")
    if not extension.critical:
        return Check(
            name, CheckResult.WARNING, "l'uso «timeStamping» c'è ma l'estensione non è critica"
        )
    if len(usages) > 1:
        return Check(
            name, CheckResult.WARNING, "il certificato ha anche altri usi oltre a «timeStamping»"
        )
    return Check(name, CheckResult.OK, "estensione critica, solo «timeStamping»")


def _check_validity(cert: x509.Certificate, gen_time: datetime) -> Check:
    name = "Data della marca nel periodo di validità del certificato"
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    if gen_time < start:
        return Check(name, CheckResult.FAILED, "la marca è anteriore all'inizio di validità")
    if gen_time > end:
        return Check(
            name, CheckResult.FAILED, "la marca è posteriore alla scadenza del certificato"
        )
    return Check(name, CheckResult.OK, "il certificato era valido all'ora della marca")


def _check_issuer(cert: x509.Certificate, candidates: list[x509.Certificate]) -> Check:
    name = "Emittente del certificato della TSA"
    if not candidates:
        return Check(
            name,
            CheckResult.NOT_DONE,
            "scegli il file della CA per controllare chi ha emesso il certificato della TSA",
        )
    named = [c for c in candidates if c.subject == cert.issuer]
    if not named:
        return Check(name, CheckResult.NOT_DONE, "il file scelto non contiene la CA emittente")
    for ca in named:
        try:
            cert.verify_directly_issued_by(ca)
        except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
            continue
        return Check(
            name,
            CheckResult.OK,
            f"firma del certificato verificata con «{ca.subject.rfc4514_string()}» "
            "(un solo livello: il percorso fino alla radice non è controllato)",
        )
    return Check(name, CheckResult.FAILED, "la firma del certificato non corrisponde alla CA")


def _accuracy_text(accuracy: core.Asn1Value) -> str | None:
    value = accuracy.native
    if not value:
        return None
    parts = []
    if value.get("seconds"):
        parts.append(f"{value['seconds']} s")
    if value.get("millis"):
        parts.append(f"{value['millis']} ms")
    if value.get("micros"):
        parts.append(f"{value['micros']} µs")
    return " + ".join(parts) or "0 s"


def _tsa_text(tst: tsp.TSTInfo) -> str | None:
    tsa = tst["tsa"]
    if tsa.native is None:
        return None
    chosen = tsa.chosen
    if tsa.name == "directory_name":
        return str(chosen.human_friendly)
    return str(tsa.native)


def _signer_checks(
    parsed: ParsedTimestamp,
    token: cms.ContentInfo,
    tst: tsp.TSTInfo,
    candidates: list[x509.Certificate],
) -> tuple[list[Check], x509.Certificate | None]:
    checks: list[Check] = []
    encap_type = signed_data(token)["encap_content_info"]["content_type"].dotted
    ok_type = encap_type == _OID_TST_INFO
    checks.append(
        Check(
            "Tipo del contenuto firmato",
            CheckResult.OK if ok_type else CheckResult.FAILED,
            "TSTInfo" if ok_type else f"è {encap_type}, non un TSTInfo",
        )
    )
    info = signer_info(token)
    # integrità: il message-digest firmato è l'hash del TSTInfo
    digest_name = info["digest_algorithm"]["algorithm"].native
    algorithm = _hash(digest_name)
    expected = _attribute(info, "message_digest")
    if algorithm is None:
        checks.append(
            Check(
                "Integrità del contenuto",
                CheckResult.NOT_DONE,
                f"hash {digest_name} non supportato",
            )
        )
    elif expected is None:
        checks.append(
            Check("Integrità del contenuto", CheckResult.FAILED, "manca l'attributo message-digest")
        )
    else:
        digest = hashes.Hash(algorithm)
        digest.update(tst_info_bytes(token))
        good = digest.finalize() == bytes(expected.native)
        checks.append(
            Check(
                "Integrità del contenuto (message-digest)",
                CheckResult.OK if good else CheckResult.FAILED,
                f"l'hash {digest_name} del TSTInfo coincide con quello firmato"
                if good
                else "il contenuto della marca è stato modificato",
            )
        )
    cert = find_signer(token, candidates)
    if cert is None:
        checks.append(
            Check(
                "Firma della marca",
                CheckResult.NOT_DONE,
                "il certificato della TSA non è nella marca: scegli il file con il suo certificato",
            )
        )
        return checks, None
    signed = _signed_attrs_bytes(info)
    if signed is None:
        signed = tst_info_bytes(token)
    valid = _verify_signature(cert.public_key(), info, signed)
    checks.append(
        Check(
            "Firma della marca",
            CheckResult.OK if valid else CheckResult.FAILED,
            f"verificata con il certificato «{cert.subject.rfc4514_string()}»"
            if valid
            else "la firma NON corrisponde al certificato della TSA",
        )
    )
    checks.append(_check_tsa_usage(cert))
    checks.append(_check_signing_certificate(info, cert))
    checks.append(_check_validity(cert, tst["gen_time"].native))
    checks.append(_check_issuer(cert, candidates))
    return checks, cert


def describe_timestamp(
    parsed: ParsedTimestamp,
    candidates: list[x509.Certificate] | None = None,
    now: datetime | None = None,
) -> TimestampInfo:
    """Campi e controlli. `candidates`: certificati della TSA/CA forniti dall'utente."""
    _ = now or datetime.now(UTC)
    candidates = candidates or []
    import hashlib

    sha256 = _hex(hashlib.sha256(parsed.raw).digest())
    response = parsed.response
    status = status_text = None
    messages: tuple[str, ...] = ()
    fail: tuple[str, ...] = ()
    checks: list[Check] = []
    if response is not None:
        status = response["status"].native
        status_text = _STATUS_TEXT.get(status, status)
        raw_messages = response["status_string"].native
        messages = tuple(str(m) for m in raw_messages or [])
        fail = tuple(sorted(response["fail_info"].native or []))
        granted = status in ("granted", "granted_with_mods")
        checks.append(
            Check(
                "Risposta della TSA",
                CheckResult.OK if granted else CheckResult.FAILED,
                f"marca {status_text}",
            )
        )
    if parsed.token is None:
        return TimestampInfo(
            is_response=response is not None,
            status=status,
            status_text=status_text,
            status_messages=messages,
            fail_info=fail,
            sha256=sha256,
            checks=tuple(checks),
        )
    token = parsed.token
    tst = tst_info(token)
    imprint = tst["message_imprint"]
    hash_name = imprint["hash_algorithm"]["algorithm"].native
    if hash_name in WEAK_HASHES:
        checks.append(
            Check(
                "Algoritmo dell'impronta",
                CheckResult.WARNING,
                f"{hash_name} {WEAK_HASHES[hash_name]}",
            )
        )
    signer_checks, signer = _signer_checks(parsed, token, tst, candidates)
    checks.extend(signer_checks)
    info = signer_info(token)
    signature_name = info["signature_algorithm"]["algorithm"].native
    nonce = tst["nonce"].native
    return TimestampInfo(
        is_response=response is not None,
        status=status,
        status_text=status_text,
        status_messages=messages,
        fail_info=fail,
        sha256=sha256,
        has_token=True,
        version=str(tst["version"].native),
        policy=tst["policy"].dotted,
        hash_algorithm=hash_name,
        imprint=_hex(bytes(imprint["hashed_message"].native)),
        serial_hex=f"{tst['serial_number'].native:X}",
        gen_time=tst["gen_time"].native.astimezone(UTC),
        accuracy=_accuracy_text(tst["accuracy"]),
        ordering=bool(tst["ordering"].native),
        nonce=f"{nonce:X}" if nonce is not None else None,
        tsa=_tsa_text(tst),
        signer=signer.subject.rfc4514_string() if signer is not None else None,
        digest_algorithm=info["digest_algorithm"]["algorithm"].native,
        signature_algorithm=signature_name,
        certificates=tuple(c.subject.rfc4514_string() for c in embedded_certificates(token)),
        checks=tuple(checks),
    )


def hash_algorithm_name(parsed: ParsedTimestamp) -> str | None:
    """Nome dell'algoritmo dell'impronta (come lo conosce hashlib), None se non c'è la marca."""
    if parsed.token is None:
        return None
    return str(tst_info(parsed.token)["message_imprint"]["hash_algorithm"]["algorithm"].native)


def expected_imprint(parsed: ParsedTimestamp) -> bytes | None:
    if parsed.token is None:
        return None
    return bytes(tst_info(parsed.token)["message_imprint"]["hashed_message"].native)


def compare_imprint(parsed: ParsedTimestamp, actual: bytes) -> ImprintCheck:
    """Confronta l'impronta calcolata sul file con quella contenuta nella marca."""
    expected = expected_imprint(parsed)
    if expected is None:
        raise FormatNotRecognizedError("Il file non contiene una marca temporale da confrontare.")
    return ImprintCheck(
        matches=expected == actual,
        algorithm=hash_algorithm_name(parsed) or "",
        expected=_hex(expected),
        actual=_hex(actual),
    )
