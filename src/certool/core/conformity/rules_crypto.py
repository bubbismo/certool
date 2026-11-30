"""Controlli B-03, B-04, B-04a e B-04b: algoritmi e chiavi (docs/controlli-etsi.md, gruppo B).

Le due basi danno esiti diversi (docs/controlli-etsi.md, B-03):
- edizione del Regolamento 2025/1943: obbligo («shall») di rispettare gli ECCG Agreed
  Cryptographic Mechanisms v2.0 (ACM); ciò che non vi è elencato è non conforme, come
  esito derivato (la mappatura sull'algoritmo del certificato è un'interpretazione);
- ultima edizione ETSI: raccomandazione («should») di seguire TS 119 312 V2.1.1; ciò che è
  fuori tabella è un avviso.
Gli ACM v2.0 e TS 119 312 V2.1.1 non coincidono (SHA-224, RSA < 3000 bit, EdDSA).
"""

from datetime import UTC, datetime

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import SignatureAlgorithmOID as Oid

from certool.core.conformity import common as k
from certool.core.conformity.common import check
from certool.core.conformity.context import CertContext
from certool.core.conformity.model import Basis, Outcome, Verdict

ACM_LEGACY_END = datetime(2025, 12, 31, 23, 59, 59, tzinfo=UTC)  # L[2025]: ACM v2.0, nota 30
TS_RSA_LAST_ISSUE = datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)  # TS 119 312 §8.4
TS_RSA_LAST_END = datetime(2028, 12, 31, 23, 59, 59, tzinfo=UTC)
TS_SHA224_END = datetime(2028, 12, 31, 23, 59, 59, tzinfo=UTC)

R_HASHES = {"sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512"}
SHA224_FAMILY = {"sha224", "sha512-224"}
WEAK_HASHES = {"md5", "sha1"}

_RSA_PKCS1 = {
    Oid.RSA_WITH_MD5, Oid.RSA_WITH_SHA1, Oid.RSA_WITH_SHA224, Oid.RSA_WITH_SHA256,
    Oid.RSA_WITH_SHA384, Oid.RSA_WITH_SHA512, Oid.RSA_WITH_SHA3_224, Oid.RSA_WITH_SHA3_256,
    Oid.RSA_WITH_SHA3_384, Oid.RSA_WITH_SHA3_512,
}  # fmt: skip
_ECDSA = {
    Oid.ECDSA_WITH_SHA1, Oid.ECDSA_WITH_SHA224, Oid.ECDSA_WITH_SHA256, Oid.ECDSA_WITH_SHA384,
    Oid.ECDSA_WITH_SHA512, Oid.ECDSA_WITH_SHA3_224, Oid.ECDSA_WITH_SHA3_256,
    Oid.ECDSA_WITH_SHA3_384, Oid.ECDSA_WITH_SHA3_512,
}  # fmt: skip
_DSA = {
    Oid.DSA_WITH_SHA1,
    Oid.DSA_WITH_SHA224,
    Oid.DSA_WITH_SHA256,
    Oid.DSA_WITH_SHA384,
    Oid.DSA_WITH_SHA512,
}
_EDDSA = {Oid.ED25519, Oid.ED448}
_ML_DSA = {Oid.ML_DSA_44, Oid.ML_DSA_65, Oid.ML_DSA_87}

# Curve ammesse: ACM v2.0 §4.3 e TS 119 312 Table 3 (FRP256v1 non è supportata dalla libreria)
AGREED_CURVES = {
    "secp256r1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "brainpoolP256r1": "brainpoolP256r1",
    "brainpoolP384r1": "brainpoolP384r1",
    "brainpoolP512r1": "brainpoolP512r1",
}

_RANK = {Verdict.PASS: 0, Verdict.INFO: 1, Verdict.WARN: 2, Verdict.FAIL: 3}
_ACM = "ECCG Agreed Cryptographic Mechanisms v2.0"
_TS = "ETSI TS 119 312 V2.1.1"


def _day(moment: datetime) -> str:
    return f"{moment:%d/%m/%Y}"


def _reg(ctx: CertContext) -> bool:
    return ctx.edition == "reg"


def _verdict_for_not_agreed(ctx: CertContext) -> Verdict:
    """Ciò che non è nei meccanismi ammessi: non conforme (Regolamento) o avviso (ultima)."""
    return Verdict.FAIL if _reg(ctx) else Verdict.WARN


def _combine(ctx: CertContext, parts: list[tuple[Verdict, str]], ok: str) -> Outcome:
    """L'esito peggiore tra le parti, con tutti i motivi; `ok` se non c'è nulla da segnalare."""
    problems = [(v, t) for v, t in parts if v is not Verdict.PASS]
    if not problems:
        return Outcome(Verdict.PASS, ok, basis=Basis.DERIVED if _reg(ctx) else None)
    worst = max((v for v, _ in problems), key=lambda v: _RANK[v])
    text = "; ".join(t for _, t in problems) + "."
    return Outcome(worst, text, basis=Basis.DERIVED if _reg(ctx) else None)


def _source_note(ctx: CertContext) -> str:
    return f"Base: {_ACM}" if _reg(ctx) else f"Base: {_TS}"


# --- B-03: algoritmo di firma del certificato ---


def _hash_part(ctx: CertContext, name: str) -> tuple[Verdict, str]:
    start = ctx.cert.not_valid_before_utc
    if name in R_HASHES:
        return Verdict.PASS, ""
    if _reg(ctx):
        if name in SHA224_FAMILY:
            if start > ACM_LEGACY_END:
                return Verdict.FAIL, (
                    f"hash {name}: L[2025], non più agreed dal 31/12/2025, e il certificato "
                    f"è del {_day(start)} ({_ACM} §2.3)"
                )
            return (
                Verdict.WARN,
                f"hash {name}: meccanismo legacy L[2025], agreed fino al 31/12/2025 ({_ACM} §2.3)",
            )
        if name in WEAK_HASHES:
            return Verdict.FAIL, f"hash {name}: non è una funzione hash agreed ({_ACM} §2.3)"
        return Verdict.WARN, (
            f"hash {name}: non elencato tra quelli agreed nella sintesi del catalogo "
            f"(SHA-256/384/512, SHA3-256/384/512): da riscontrare sul testo degli ACM ({_ACM} §2.3)"
        )
    if name == "sha224":
        if start <= TS_SHA224_END:
            return Verdict.INFO, f"hash sha224: L[2028] ({_TS} Table 1)"
        return Verdict.WARN, f"hash sha224: L[2028], oltre il termine ({_TS} Table 1)"
    if name in WEAK_HASHES:
        return Verdict.WARN, f"hash {name}: fuori tabella, da evitare ({_TS} §5.1, §7)"
    return Verdict.WARN, f"hash {name}: fuori tabella ({_TS} Table 1)"


def _scheme_part(ctx: CertContext, oid: object) -> tuple[Verdict, str, str]:
    """(esito, motivo, nome dello schema)."""
    if oid == Oid.RSASSA_PSS:
        return Verdict.PASS, "", "RSA-PSS"
    if oid in _ECDSA:
        return Verdict.PASS, "", "ECDSA"
    if oid in _DSA:
        return Verdict.PASS, "", "DSA"
    if oid in _ML_DSA:
        return Verdict.PASS, "", "ML-DSA"
    if oid in _RSA_PKCS1:
        if _reg(ctx):
            return (
                Verdict.WARN,
                f"RSA PKCS#1 v1.5: meccanismo legacy, non un errore ({_ACM} §5.2, note 46-48)",
                "RSA PKCS#1 v1.5",
            )
        return (
            Verdict.INFO,
            f"RSA PKCS#1 v1.5: legacy, ammesso per interoperabilità ({_TS} Table 4)",
            "RSA PKCS#1 v1.5",
        )
    if oid in _EDDSA:
        if _reg(ctx):
            return (
                Verdict.FAIL,
                f"EdDSA non è elencato negli {_ACM} (§4.3, §5.2); TS 119 312 V2.1.1 lo classifica "
                "raccomandato, ma per il Regolamento valgono gli ACM",
                "EdDSA",
            )
        return Verdict.PASS, "", "EdDSA"
    return Verdict.PASS, "", ""


@check("B-03")
def b03(ctx: CertContext) -> Outcome:
    oid = ctx.cert.signature_algorithm_oid
    try:
        hash_algorithm = ctx.cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return k.unassessable(
            f"Algoritmo di firma {oid.dotted_string} non riconosciuto dallo strumento.",
            "una classificazione di questo algoritmo negli ACM o in TS 119 312",
        )
    scheme_verdict, scheme_text, scheme = _scheme_part(ctx, oid)
    if not scheme and oid not in _EDDSA:
        return k.unassessable(
            f"Algoritmo di firma {oid.dotted_string} ({getattr(oid, '_name', 'sconosciuto')}) non classificato.",
            "una classificazione di questo algoritmo negli ACM o in TS 119 312",
        )
    parts: list[tuple[Verdict, str]] = [(scheme_verdict, scheme_text)]
    if hash_algorithm is not None:
        verdict, text = _hash_part(ctx, hash_algorithm.name)
        parts.append((verdict, text))
    hash_name = hash_algorithm.name if hash_algorithm is not None else "senza hash separato"
    ok = (
        f"Firma {scheme} con {hash_name}: meccanismo raccomandato. "
        f"I parametri della chiave dell'emittente non si vedono da questo certificato. {_source_note(ctx)}."
    )
    return _combine(ctx, parts, ok)


# --- B-04: chiave pubblica del soggetto ---


def _public_key(ctx: CertContext) -> object | None:
    try:
        return ctx.cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return None


@check("B-04")
def b04(ctx: CertContext) -> Outcome:
    key = _public_key(ctx)
    bad = _verdict_for_not_agreed(ctx)
    source = f"{_ACM} §4" if _reg(ctx) else f"{_TS} Table 3, §8.4"
    if isinstance(key, rsa.RSAPublicKey):
        bits = key.key_size
        if bits >= 3000:
            return _combine(ctx, [], f"RSA di {bits} bit: raccomandato ({source}).")
        if bits >= 1900:
            return k.informed(
                f"RSA di {bits} bit: meccanismo legacy; la data di scadenza ammessa si valuta in B-04b."
            )
        return Outcome(
            bad,
            f"RSA di {bits} bit: sotto i 1900 bit, non agreed ({source}).",
            basis=Basis.DERIVED if _reg(ctx) else None,
        )
    if isinstance(key, ec.EllipticCurvePublicKey):
        curve = key.curve.name
        if curve in AGREED_CURVES:
            return _combine(ctx, [], f"Curva {AGREED_CURVES[curve]}: ammessa ({source}).")
        return Outcome(
            bad,
            f"Curva {curve}: non è tra quelle ammesse ({', '.join(sorted(set(AGREED_CURVES.values())))}; {source}).",
            basis=Basis.DERIVED if _reg(ctx) else None,
        )
    if isinstance(key, dsa.DSAPublicKey):
        p_bits = key.key_size
        q_bits = key.parameters().parameter_numbers().q.bit_length()
        if p_bits >= 3000 and q_bits >= 250:
            return _combine(
                ctx, [], f"DSA con p di {p_bits} bit e q di {q_bits} bit: raccomandato ({source})."
            )
        if p_bits >= 1900 and q_bits >= 200:
            return k.informed(
                f"DSA con p di {p_bits} bit e q di {q_bits} bit: legacy; la scadenza si valuta in B-04b."
            )
        return Outcome(
            bad,
            f"DSA con p di {p_bits} bit e q di {q_bits} bit: sotto i valori ammessi ({source}).",
            basis=Basis.DERIVED if _reg(ctx) else None,
        )
    if isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
        name = "Ed25519" if isinstance(key, ed25519.Ed25519PublicKey) else "Ed448"
        if _reg(ctx):
            return Outcome(
                Verdict.FAIL,
                f"{name}: EdDSA non è elencato negli {_ACM}; per il Regolamento non è agreed "
                "(TS 119 312 V2.1.1 lo classifica raccomandato).",
                basis=Basis.DERIVED,
            )
        return k.passed(f"{name}: raccomandato ({_TS}).")
    return k.unassessable(
        "Tipo di chiave pubblica non riconosciuto dallo strumento.",
        "una classificazione di questo tipo di chiave negli ACM o in TS 119 312",
    )


@check("B-04a")
def b04a(ctx: CertContext) -> Outcome:
    key = _public_key(ctx)
    if not isinstance(key, rsa.RSAPublicKey):
        return k.not_applicable("La chiave del soggetto non è RSA.")
    e = key.public_numbers().e
    problems = []
    if e <= 2**16:
        problems.append("l'esponente non è maggiore di 2^16")
    if e % 2 == 0:
        problems.append("l'esponente è pari")
    if e >= 2**256:
        problems.append("l'esponente non è minore di 2^256")
    if problems:
        return Outcome(
            _verdict_for_not_agreed(ctx),
            f"Esponente pubblico RSA {e}: "
            + "; ".join(problems)
            + f" ({_ACM} §4.1; {_TS} §6.2.2.1).",
            basis=Basis.DERIVED if _reg(ctx) else None,
        )
    return k.passed(f"Esponente pubblico RSA {e}: dispari, maggiore di 2^16 e minore di 2^256.")


@check("B-04b")
def b04b(ctx: CertContext) -> Outcome:
    key = _public_key(ctx)
    if isinstance(key, rsa.RSAPublicKey):
        legacy = 1900 <= key.key_size < 3000
        what = f"RSA di {key.key_size} bit"
    elif isinstance(key, dsa.DSAPublicKey):
        q_bits = key.parameters().parameter_numbers().q.bit_length()
        legacy = (key.key_size >= 1900 and q_bits >= 200) and not (
            key.key_size >= 3000 and q_bits >= 250
        )
        what = f"DSA con p di {key.key_size} bit e q di {q_bits} bit"
    else:
        return k.not_applicable("La chiave del soggetto non è RSA né DSA.")
    if not legacy:
        return k.not_applicable(f"{what}: non rientra nella fascia legacy (1900-2999 bit).")
    start, end = ctx.cert.not_valid_before_utc, ctx.cert.not_valid_after_utc
    today = _day(ctx.now)
    if _reg(ctx):
        if start > ACM_LEGACY_END:
            return Outcome(
                Verdict.FAIL,
                f"{what}: legacy con termine il 31/12/2025 ({_ACM} §4.1, nota 30); il certificato "
                f"è del {_day(start)}. La proroga nazionale prevista dagli ACM riguarda solo "
                f"l'autenticazione di utente o dati, non i certificati. Valutazione del {today}.",
                basis=Basis.DERIVED,
            )
        return Outcome(
            Verdict.INFO,
            f"{what}: legacy, agreed fino al 31/12/2025; il certificato è del {_day(start)} "
            f"({_ACM} §4.1, nota 30). Valutazione del {today}.",
            basis=Basis.DERIVED,
        )
    if start > TS_RSA_LAST_ISSUE:
        return k.warned(
            f"{what}: dal 01/01/2027 non è ammesso per nuovi certificati; questo è del "
            f"{_day(start)} ({_TS} §8.4, Table 6). Valutazione del {today}."
        )
    if end > TS_RSA_LAST_END:
        return k.warned(
            f"{what}: i certificati emessi entro il 31/12/2026 devono scadere entro il 31/12/2028; "
            f"questo scade il {_day(end)} ({_TS} §8.4). Valutazione del {today}."
        )
    return k.informed(
        f"{what}: ammesso fino al 31/12/2026 con scadenza entro il 31/12/2028; dal 01/01/2027 non "
        f"più per nuovi certificati, e la stessa coppia di chiavi non va ricertificata dopo la "
        f"scadenza ({_TS} §8.4, Table 6). Valutazione del {today}."
    )
