"""I controlli: ciascuno legge il contesto e restituisce un esito motivato.

Regole generali (docs/controlli-etsi.md, §1): mai FAIL su un «may»; mai FAIL se la condizione
non si può valutare dal certificato (allora NOT_ASSESSABLE, con i dati che servirebbero).
"""

import re
from collections.abc import Callable
from urllib.parse import urlsplit

from cryptography import x509

from certool.core import der
from certool.core.conformity import context as c
from certool.core.conformity import criticality as crit
from certool.core.conformity.context import CertContext
from certool.core.conformity.model import (
    Basis,
    CertKind,
    Outcome,
    SubjectKind,
    Verdict,
)
from certool.core.oids import oid_text

REGISTRY: dict[str, Callable[[CertContext], Outcome]] = {}


def check(
    check_id: str,
) -> Callable[[Callable[[CertContext], Outcome]], Callable[[CertContext], Outcome]]:
    def register(function: Callable[[CertContext], Outcome]) -> Callable[[CertContext], Outcome]:
        REGISTRY[check_id] = function
        return function

    return register


# --- scorciatoie per costruire gli esiti ---


def _pass(found: str, *evidence: str) -> Outcome:
    return Outcome(Verdict.PASS, found, evidence)


def _fail(found: str, *evidence: str, basis: Basis | None = None) -> Outcome:
    return Outcome(Verdict.FAIL, found, evidence, basis=basis)


def _warn(found: str, *evidence: str, basis: Basis | None = None) -> Outcome:
    return Outcome(Verdict.WARN, found, evidence, basis=basis)


def _info(found: str, *evidence: str) -> Outcome:
    return Outcome(Verdict.INFO, found, evidence)


def _na(reason: str) -> Outcome:
    return Outcome(Verdict.NOT_APPLICABLE, reason)


def _unassessable(found: str, *needs: str) -> Outcome:
    return Outcome(Verdict.NOT_ASSESSABLE, found, needs=needs)


def _names(oids: list[str]) -> str:
    return ", ".join(oid_text(o) for o in oids)


# --- A. Profilazione ---


@check("P-01")
def p01(ctx: CertContext) -> Outcome:
    kind = ctx.profile.kind
    basic = ctx.ext(c.OID_BASIC_CONSTRAINTS)
    evidence = (f"basicConstraints: {'presente' if basic else 'assente'}",)
    if kind is CertKind.END_ENTITY:
        return _info(
            "Certificato di utente finale: si applicano tutte le regole sulle estensioni.",
            *evidence,
        )
    return _info(
        f"{kind.value}: le regole sulle estensioni e sull'AIA degli utenti finali non si applicano.",
        *evidence,
    )


@check("P-02")
def p02(ctx: CertContext) -> Outcome:
    profile = ctx.profile
    signals = tuple(f"{name} → {value}" for name, value in profile.signals)
    if profile.subject is SubjectKind.UNKNOWN:
        return Outcome(
            Verdict.NOT_ASSESSABLE,
            "Nessun segnale permette di dire se il soggetto è una persona fisica o giuridica.",
            needs=("indica il tipo di soggetto nelle opzioni di conformità",),
        )
    origin = (
        "scelto dall'utente"
        if profile.overridden
        else f"rilevato, affidabilità {profile.confidence}"
    )
    rule = (
        "si applicano le regole di EN 319 412-2 §4.2.4"
        if profile.subject is SubjectKind.NATURAL
        else "si applicano le regole di EN 319 412-3 §4.2.1 (non quelle di 412-2 §4.2.4)"
    )
    return Outcome(Verdict.INFO, f"Soggetto: {profile.subject.value} ({origin}); {rule}.", signals)


@check("P-03")
def p03(ctx: CertContext) -> Outcome:
    qualified = ctx.qc.has(c.QC_COMPLIANCE)
    if qualified:
        return _pass(
            "QcCompliance (0.4.0.1862.1.1) presente: il certificato si dichiara qualificato."
        )
    if ctx.config.expected_qualified:
        return _fail(
            "Il certificato dovrebbe essere qualificato ma QcCompliance (0.4.0.1862.1.1) manca."
        )
    return _info(
        "Il certificato non è qualificato e non è atteso tale: i controlli su QCStatements e policy sono saltati."
    )


# --- C. Estensioni standard ---


def _critical_extensions(ctx: CertContext) -> list[str]:
    return [oid for oid, ext in ctx.extensions.items() if ext.critical]


@check("C-01")
def c01(ctx: CertContext) -> Outcome:
    """Criticità vietata se non «explicitly allowed or required» (GEN-4.1-2), con la ragione."""
    allowed: list[str] = []
    problems: list[str] = []
    evidence: list[str] = []
    derived = False
    for oid in _critical_extensions(ctx):
        if oid in crit.ALLOWED_CRITICAL:
            item = crit.ALLOWED_CRITICAL[oid]
            allowed.append(f"{item.name} ({item.source})")
        elif oid in crit.FORBIDDEN_CRITICAL:
            forbidden = crit.FORBIDDEN_CRITICAL[oid]
            problems.append(f"{forbidden.name}: {forbidden.reason}")
            evidence.append(f"{forbidden.name} [critica]")
            derived = derived or forbidden.basis is Basis.DERIVED
        elif oid in crit.HANDLED_ELSEWHERE:
            continue
        else:
            name = oid_text(oid)
            problems.append(f"{name}: {crit.UNLISTED_REASON}")
            evidence.append(f"{name} [critica]")
            derived = True
    san = ctx.ext(c.OID_SAN)
    if san is not None and san.critical and not list(ctx.cert.subject):
        problems.append(
            "il subject è vuoto: RFC 5280 §4.1.2.6 richiederebbe subjectAltName critical, ma "
            "EN 319 412-2 GEN-4.3.5-1 lo vieta e prevale perché più specifica"
        )
    if problems:
        found = f"{crit.GEN_4_1_2}. La criticità non è consentita per: " + "; ".join(problems) + "."
        return Outcome(
            Verdict.FAIL,
            found,
            tuple(evidence),
            basis=Basis.DERIVED if derived else Basis.TEXT,
        )
    if allowed:
        return _pass(
            "Nessuna estensione critica non consentita. Critiche presenti e consentite: "
            + "; ".join(allowed)
            + "."
        )
    return _pass("Nessuna estensione è marcata critical.")


@check("C-02")
def c02(ctx: CertContext) -> Outcome:
    ext = ctx.ext(c.OID_AKI)
    if ext is None or not isinstance(ext.value, x509.AuthorityKeyIdentifier):
        return _fail("authorityKeyIdentifier assente.")
    if ext.value.key_identifier is None:
        return _fail("authorityKeyIdentifier presente ma senza keyIdentifier.")
    return _pass("authorityKeyIdentifier presente con keyIdentifier.")


def key_usage_type(ctx: CertContext) -> str | None:
    """Il tipo (A-F) della Table 1 di 412-2 §4.3.2, o None se la combinazione non è prevista."""
    ku = ctx.key_usage
    if not ku.present or ku.other or (ku.key_encipherment and ku.key_agreement):
        return None
    nr, ds = ku.non_repudiation, ku.digital_signature
    enc = ku.key_encipherment or ku.key_agreement
    table = {
        (True, False, False): "A",
        (True, True, False): "B",
        (False, True, False): "C",
        (False, True, True): "D",
        (False, False, True): "E",
        (True, True, True): "F",
    }
    return table.get((nr, ds, enc))


def _bits_text(ctx: CertContext) -> str:
    ku = ctx.key_usage
    names = [
        ("nonRepudiation", ku.non_repudiation),
        ("digitalSignature", ku.digital_signature),
        ("keyEncipherment", ku.key_encipherment),
        ("keyAgreement", ku.key_agreement),
    ]
    bits = [n for n, on in names if on] + list(ku.other)
    return ", ".join(bits) if bits else "nessun bit"


@check("C-03")
def c03(ctx: CertContext) -> Outcome:
    if not ctx.key_usage.present:
        return _fail("keyUsage assente.")
    kind = key_usage_type(ctx)
    bits = _bits_text(ctx)
    if kind is not None:
        return _pass(f"keyUsage di tipo {kind} ({bits}).", f"keyUsage: {bits}")
    if ctx.key_usage.other:
        return _fail(
            f"keyUsage ha bit fuori dalla Table 1 ({', '.join(ctx.key_usage.other)}): {bits}.",
            f"keyUsage: {bits}",
            basis=Basis.DERIVED,
        )
    if ctx.key_usage.key_encipherment and ctx.key_usage.key_agreement:
        return _warn(
            f"keyUsage ha sia keyEncipherment sia keyAgreement ({bits}): la Table 1 riporta "
            "«(keyEncipherment o keyAgreement)» e io la leggo come una sola colonna; è "
            "un'interpretazione, da riscontrare sulla norma.",
            f"keyUsage: {bits}",
            basis=Basis.DERIVED,
        )
    return _fail(
        f"keyUsage non corrisponde a nessun tipo A-F della Table 1: {bits}.", f"keyUsage: {bits}"
    )


def _commitment(ctx: CertContext) -> str | None:
    """Perché si ritiene che il certificato valida un impegno (firma/sigillo), o None."""
    types = ctx.qc_types & {"esign", "eseal"}
    if types:
        return "QcType " + "/".join(sorted(types))
    if ctx.classes:
        return "policy " + ", ".join(sorted(ctx.classes))
    return None


@check("C-04")
def c04(ctx: CertContext) -> Outcome:
    kind = key_usage_type(ctx)
    if kind is None:
        return _na("keyUsage non classificabile (vedi C-03).")
    if kind in "ACE":
        return _pass(f"keyUsage di tipo {kind}: nessun uso misto.")
    return _warn(
        f"keyUsage di tipo {kind}: usi misti; sono da preferire i tipi A, C o E.",
        f"keyUsage: {_bits_text(ctx)}",
    )


@check("C-05")
def c05(ctx: CertContext) -> Outcome:
    why = _commitment(ctx)
    if why is None:
        return _na(
            "Il certificato non risulta valido un impegno su contenuto firmato o sigillato (nessun QcType esign/eseal, nessuna policy QCP)."
        )
    kind = key_usage_type(ctx)
    base = Basis.DERIVED
    if kind is None:
        return Outcome(
            Verdict.FAIL,
            f"Il certificato valida un impegno ({why}) ma keyUsage non è classificabile: {_bits_text(ctx)}.",
            basis=base,
        )
    if kind in "ABF":
        return Outcome(
            Verdict.PASS,
            f"Impegno su firma/sigillo ({why}): keyUsage di tipo {kind}, ammesso.",
            basis=base,
        )
    return Outcome(
        Verdict.FAIL,
        f"Impegno su firma/sigillo ({why}) ma keyUsage di tipo {kind}: servono A, B o F (nonRepudiation).",
        (f"keyUsage: {_bits_text(ctx)}",),
        basis=base,
    )


@check("C-06")
def c06(ctx: CertContext) -> Outcome:
    if _commitment(ctx) is None:
        return _na("Il certificato non risulta valido un impegno su contenuto firmato o sigillato.")
    kind = key_usage_type(ctx)
    if kind == "A":
        return _pass("keyUsage di tipo A, il preferito.")
    if kind in ("B", "F"):
        return _warn(
            f"keyUsage di tipo {kind}: ammesso, ma è preferito il tipo A.",
            f"keyUsage: {_bits_text(ctx)}",
        )
    return _na("keyUsage di un tipo non ammesso per l'impegno (vedi C-05).")


@check("C-07")
def c07(ctx: CertContext) -> Outcome:
    if not ctx.policy_oids:
        return _fail("certificatePolicies assente o senza policy.")
    return _pass(
        f"certificatePolicies con {len(ctx.policy_oids)} policy.",
        *[oid_text(o) for o in ctx.policy_oids],
    )


@check("C-08")
def c08(ctx: CertContext) -> Outcome:
    ext = ctx.ext(c.OID_POLICIES)
    if ext is None:
        return _na("certificatePolicies assente.")
    if ext.critical:
        return _warn("certificatePolicies è marcata critica.")
    return _pass("certificatePolicies non critica.")


@check("C-09")
def c09(ctx: CertContext) -> Outcome:
    forbidden = {
        c.OID_POLICY_MAPPINGS: "policyMappings",
        c.OID_NAME_CONSTRAINTS: "nameConstraints",
        c.OID_POLICY_CONSTRAINTS: "policyConstraints",
        c.OID_INHIBIT_ANY: "inhibitAnyPolicy",
    }
    present = [name for oid, name in forbidden.items() if ctx.ext(oid) is not None]
    if present:
        return _fail(f"Estensioni non ammesse presenti: {', '.join(present)}.")
    return _pass(
        "Nessuna tra policyMappings, nameConstraints, policyConstraints, inhibitAnyPolicy."
    )


@check("C-10")
def c10(ctx: CertContext) -> Outcome:
    names = {c.OID_SAN: "subjectAltName", c.OID_IAN: "issuerAltName", c.OID_EKU: "extendedKeyUsage"}
    present = [n for oid, n in names.items() if ctx.ext(oid) is not None]
    critical = [n for oid, n in names.items() if (ext := ctx.ext(oid)) is not None and ext.critical]
    if critical:
        return _fail(f"Estensioni marcate critiche: {', '.join(critical)}.")
    if not present:
        return _na("subjectAltName, issuerAltName ed extendedKeyUsage sono assenti.")
    return _pass(f"Non critiche: {', '.join(present)}.")


@check("C-11")
def c11(ctx: CertContext) -> Outcome:
    ext = ctx.ext(c.OID_SDA)
    if ext is None:
        return _na("subjectDirectoryAttributes assente.")
    raw = ext.value.value if isinstance(ext.value, x509.UnrecognizedExtension) else b""
    root = der.parse_single(raw)
    items = der.children(root) if root else None
    if items is None:
        return _unassessable(
            "subjectDirectoryAttributes non decodificabile.", "contenuto DER valido"
        )
    found = []
    for attribute in items:
        parts = der.children(attribute)
        if parts and parts[0].tag == der.TAG_OID:
            oid = der.decode_oid(parts[0].value)
            if oid in c.IDENTIFICATION_ATTRIBUTES:
                found.append(oid)
    if found:
        return Outcome(
            Verdict.WARN,
            f"subjectDirectoryAttributes contiene attributi che sembrano di identificazione: "
            f"{_names(found)}. L'elenco degli attributi di identificazione è una scelta dello "
            "strumento (il requisito non lo riporta): da confrontare con EN 319 412-2 §4.2.4.",
            tuple(oid_text(o) for o in found),
            basis=Basis.DERIVED,
        )
    return Outcome(
        Verdict.PASS,
        "subjectDirectoryAttributes senza attributi di identificazione.",
        basis=Basis.DERIVED,
    )


@check("C-12")
def c12(ctx: CertContext) -> Outcome:
    ext = ctx.ext(c.OID_SAN)
    if ext is None or not isinstance(ext.value, x509.SubjectAlternativeName):
        return _na("subjectAltName assente.")
    names = ext.value.get_values_for_type(x509.DirectoryName)
    if not names:
        return _na("Nessun directoryName nel subjectAltName.")
    return _info(
        f"subjectAltName contiene {len(names)} directoryName (nome in un'altra codifica: ammesso).",
        *[n.rfc4514_string() for n in names],
    )


# --- E. QCStatements ---


def _qc_gate(ctx: CertContext) -> Outcome | None:
    """Se non ci sono QCStatements leggibili, tutti i controlli su di essi cadono qui."""
    if not ctx.qc.present:
        return _na("L'estensione qcStatements è assente (vedi E-01).")
    if ctx.qc.error is not None:
        return _unassessable(
            f"qcStatements non decodificabile: {ctx.qc.error} (vedi E-02).", "contenuto DER valido"
        )
    return None


@check("E-01")
def e01(ctx: CertContext) -> Outcome:
    if ctx.qc.present:
        return _pass("Estensione qcStatements (1.3.6.1.5.5.7.1.3) presente.")
    return _fail(
        "Estensione qcStatements (1.3.6.1.5.5.7.1.3) assente in un certificato qualificato."
    )


@check("E-02")
def e02(ctx: CertContext) -> Outcome:
    if not ctx.qc.present:
        return _na("L'estensione qcStatements è assente (vedi E-01).")
    if ctx.qc.error is not None:
        return _fail(f"Struttura dei QCStatements non valida: {ctx.qc.error}.")
    unknown = [s.oid for s in ctx.qc.statements if s.oid not in c.KNOWN_STATEMENTS]
    evidence = tuple(oid_text(s.oid) for s in ctx.qc.statements)
    if unknown:
        return Outcome(
            Verdict.INFO,
            f"Struttura valida, {len(ctx.qc.statements)} statement; non definiti da EN 319 412-5 (ammessi, il modulo è estensibile): {_names(unknown)}.",
            evidence,
        )
    return _pass(f"Struttura valida, {len(ctx.qc.statements)} statement.", *evidence)


@check("E-03")
def e03(ctx: CertContext) -> Outcome:
    if not ctx.qc.present:
        return _na("L'estensione qcStatements è assente (vedi E-01).")
    if ctx.qc.critical:
        return _fail("qcStatements è marcata critica.")
    return _pass("qcStatements non critica.")


@check("E-04")
def e04(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    counts: dict[str, int] = {}
    for statement in ctx.qc.statements:
        if statement.oid in c.KNOWN_STATEMENTS:
            counts[statement.oid] = counts.get(statement.oid, 0) + 1
    repeated = [oid for oid, n in counts.items() if n > 1]
    if repeated:
        return _fail(f"Statement ripetuti: {_names(repeated)}.", *[oid_text(o) for o in repeated])
    return _pass("Nessuno statement definito dalla norma è ripetuto.")


@check("E-05")
def e05(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    problems = []
    if not ctx.qc.has(c.QC_COMPLIANCE):
        problems.append("QcCompliance (…1.1) manca")
    if ctx.qc.has(c.QC_CC_LEGISLATION):
        problems.append("QcCClegislation (…1.7) è presente ma è vietato per i QC dell'UE")
    if problems:
        return _fail("; ".join(problems) + ".")
    return _pass("QcCompliance presente e QcCClegislation assente.")


@check("E-06")
def e06(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    has_sscd = ctx.qc.has(c.QC_SSCD)
    classes = ctx.classes
    qscd = classes & c.QSCD_CLASSES
    needs = (
        "policy_map: la classe ETSI delle policy del TSP",
        "conferma che la chiave sia in un QSCD",
    )
    if qscd:
        if has_sscd:
            return _pass(f"QcSSCD presente, coerente con la policy {', '.join(sorted(qscd))}.")
        return _fail(
            f"La policy {', '.join(sorted(qscd))} richiede un QSCD ma QcSSCD (…1.4) manca."
        )
    if has_sscd:
        if classes:
            return _fail(
                f"QcSSCD presente ma la policy ({', '.join(sorted(classes))}) non è QCP-n-qscd né QCP-l-qscd."
            )
        return _unassessable(
            "QcSSCD presente: serve la classe della policy per sapere se è ammesso.", *needs
        )
    if classes:
        return _pass(f"QcSSCD assente, coerente con la policy {', '.join(sorted(classes))}.")
    return _unassessable(
        "QcSSCD assente: non si sa se la chiave sia in un QSCD né a quale classe appartenga la policy.",
        *needs,
    )


@check("E-07")
def e07(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    statements = ctx.qc.get(c.QC_TYPE)
    legal = ctx.profile.subject is SubjectKind.LEGAL
    if not statements:
        if legal:
            return _fail("QcType (…1.6) manca: per i sigilli è obbligatorio.")
        return _info(
            "QcType (…1.6) assente: per la firma elettronica è implicito esign, ma conviene indicarlo."
        )
    try:
        oids = c.read_oid_sequence(statements[0].info)
    except ValueError as exc:
        return _fail(f"QcType non decodificabile: {exc}.")
    if len(oids) != 1:
        return _fail(
            f"QcType deve contenere esattamente un OID, ne contiene {len(oids)}.",
            *[oid_text(o) for o in oids],
        )
    if oids[0] not in c.QC_TYPES:
        return _fail(f"QcType contiene un OID non previsto: {oids[0]}.")
    return _pass(f"QcType = {c.QC_TYPES[oids[0]]} ({oids[0]}).")


@check("E-08")
def e08(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    statements = ctx.qc.get(c.QC_PDS)
    if not statements:
        return _na("QcPDS (…1.5) assente.")
    try:
        locations = c.read_pds(statements[0].info)
    except ValueError as exc:
        return _fail(f"QcPDS non decodificabile: {exc}.")
    problems = []
    languages = [lang for _, lang in locations]
    if "en" not in [lang.lower() for lang in languages]:
        problems.append("manca un PDS in inglese (language «en»)")
    repeated = sorted({lang for lang in languages if languages.count(lang) > 1})
    if repeated:
        problems.append(f"più PDS per la stessa lingua: {', '.join(repeated)}")
    style = []
    for url, lang in locations:
        if not re.fullmatch(r"[A-Za-z]{2}", lang):
            problems.append(f"lingua «{lang}» non è un codice a 2 lettere (ISO 639 Set 1)")
        elif lang != lang.lower():
            style.append(
                f"lingua «{lang}» in maiuscolo: i codici ISO 639-1 si scrivono in minuscolo, "
                "ma il requisito dice solo «2 caratteri»"
            )
        if urlsplit(url).scheme.lower() != "https":
            problems.append(f"l'URL {url} non usa lo schema https")
    evidence = tuple(f"{lang}: {url}" for url, lang in locations)
    if problems:
        return _fail("; ".join(problems + style) + ".", *evidence)
    if style:
        return _warn(
            "; ".join(style) + " (forma non convenzionale, non una violazione).", *evidence
        )
    return _pass(f"{len(locations)} PDS, uno almeno in inglese, tutti https.", *evidence)


@check("E-09")
def e09(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    if not ctx.qc.has(c.QC_PDS):
        return _na("QcPDS (…1.5) assente.")
    return _unassessable(
        "La struttura del documento PDS non si può controllare dal certificato.",
        "scaricare il documento PDS (sonda di rete opzionale, non ancora prevista)",
    )


_CURRENCY = re.compile(r"[A-Z]{3}")


@check("E-10")
def e10(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    statements = ctx.qc.get(c.QC_LIMIT_VALUE)
    if not statements:
        return _na("QcLimitValue (…1.2) assente.")
    try:
        currency, amount, exponent = c.read_limit_value(statements[0].info)
    except ValueError as exc:
        return _fail(f"QcLimitValue non decodificabile: {exc}.")
    value = f"{amount} × 10^{exponent}"
    if isinstance(currency, int):
        if not 1 <= currency <= 999:
            return _fail(
                f"Codice valuta numerico {currency} fuori dall'intervallo 1-999 di ISO 4217."
            )
        return _warn(
            f"Valuta in forma numerica ({currency}), valore {value}: è preferita la forma alfabetica ISO 4217."
        )
    if _CURRENCY.fullmatch(currency):
        return _pass(f"Valuta {currency}, valore {value}.")
    if re.fullmatch(r"[A-Za-z]{3}", currency):
        return _warn(
            f"Valuta «{currency}» scritta in minuscolo o misto: i codici ISO 4217 sono in "
            "maiuscolo, ma il requisito dice solo «3 lettere» (forma non convenzionale, "
            "non una violazione)."
        )
    return _fail(f"Valuta «{currency}» non è un codice a 3 lettere (ISO 4217).")


@check("E-11")
def e11(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    statements = ctx.qc.get(c.QC_RETENTION)
    if not statements:
        return _na("QcRetentionPeriod (…1.3) assente.")
    try:
        years = c.read_integer(statements[0].info)
    except ValueError as exc:
        return _fail(f"QcRetentionPeriod non decodificabile: {exc}.")
    return _info(f"Conservazione della documentazione: {years} anni dopo la scadenza.")


@check("E-12")
def e12(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    statements = ctx.qc.get(c.QC_IDENT_METHOD)
    if not statements:
        return _na("QcIdentMethod (…1.8) assente.")
    try:
        oids = c.read_oid_sequence(statements[0].info)
    except ValueError as exc:
        return _fail(f"QcIdentMethod non decodificabile: {exc}.")
    if len(oids) != 1 or oids[0] not in c.QC_IDENT_METHODS:
        return _fail(
            f"QcIdentMethod deve contenere un solo OID tra {', '.join(sorted(c.QC_IDENT_METHODS))}: trovato {', '.join(oids) or 'nulla'}."
        )
    return Outcome(
        Verdict.NOT_ASSESSABLE,
        f"QcIdentMethod ben formato ({oids[0]}); che corrisponda al metodo di identificazione davvero usato non si vede dal certificato.",
        (oid_text(oids[0]),),
        ("dati di registrazione del soggetto",),
    )


@check("E-13")
def e13(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    statements = ctx.qc.get(c.QC_QSCD_LEGISLATION)
    if not statements:
        return _na("QcQSCDlegislation (…1.9) assente.")
    try:
        countries = c.read_string_sequence(statements[0].info)
    except ValueError as exc:
        return _fail(f"QcQSCDlegislation non decodificabile: {exc}.")
    bad_format = [x for x in countries if not re.fullmatch(r"[A-Za-z]{2}", x)]
    lowercase = [x for x in countries if re.fullmatch(r"[a-z]{2}", x)]
    inside = [x for x in countries if x.upper() in ctx.config.eu_eea_codes]
    problems = []
    if bad_format:
        problems.append(f"non sono codici ISO 3166-1 alpha-2: {', '.join(bad_format)}")
    if inside:
        problems.append(f"paesi dell'UE/SEE (o «EU»), non ammessi: {', '.join(inside)}")
    if problems:
        return _fail("; ".join(problems) + ".", *countries)
    if lowercase:
        return _warn(
            f"Codici paese in minuscolo ({', '.join(lowercase)}): ISO 3166-1 usa le maiuscole, "
            "ma il requisito non lo dice (forma non convenzionale, non una violazione).",
            *countries,
        )
    return _pass(f"Paesi della legislazione del QSCD: {', '.join(countries)} (fuori da UE e SEE).")


@check("E-14")
def e14(ctx: CertContext) -> Outcome:
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    if not ctx.qc.has(c.RFC3739_SEMANTICS):
        return _na("Nessuno statement RFC 3739 (semantics identifier) presente.")
    return _info(
        "È presente il qcStatement-2 di RFC 3739 (semantics identifier, 1.3.6.1.5.5.7.11.2): "
        "non va confuso con QcLimitValue (esi4-qcStatement-2, 0.4.0.1862.1.2)."
    )


# --- F. Policy e coerenza ---


@check("F-01")
def f01(ctx: CertContext) -> Outcome:
    if ctx.direct_etsi:
        names = [c.ETSI_POLICIES[o] for o in ctx.direct_etsi]
        return _pass(
            f"Policy ETSI presente: {', '.join(names)}.", *[oid_text(o) for o in ctx.direct_etsi]
        )
    if not ctx.policy_oids:
        return _fail("Nessuna policy nel certificato: manca una policy ETSI QCP.")
    if ctx.classes:
        mapped = ", ".join(f"{o} → {k}" for o, k in ctx.policy_classes.items())
        return _warn(
            f"Nessuna policy ETSI diretta; le policy del TSP sono ricondotte alla classe ({mapped}) tramite la mappa dell'utente.",
            *ctx.policy_oids,
        )
    return _unassessable(
        "Le policy presenti non sono quelle ETSI e non c'è una mappa per ricondurle a una classe QCP.",
        "policy_map: la classe ETSI (QCP-n, QCP-l, QCP-n-qscd, QCP-l-qscd) di ciascuna policy del TSP",
    )


@check("F-02")
def f02(ctx: CertContext) -> Outcome:
    classes = ctx.classes
    if not classes:
        return _unassessable(
            "Senza una policy riconducibile a una classe QCP non si può controllare la coerenza con i QCStatements.",
            "policy_map",
        )
    if (gate := _qc_gate(ctx)) is not None:
        return gate
    problems = []
    has_sscd = ctx.qc.has(c.QC_SSCD)
    if classes & c.QSCD_CLASSES and not has_sscd:
        problems.append("la policy è «-qscd» ma QcSSCD manca")
    if classes - c.QSCD_CLASSES and not classes & c.QSCD_CLASSES and has_sscd:
        problems.append("la policy non è «-qscd» ma QcSSCD è presente")
    derived: list[str] = []
    types = ctx.qc_types
    if classes & c.LEGAL_CLASSES and types and "eseal" not in types:
        derived.append("la policy è per persone giuridiche (QCP-l*) ma QcType non è eseal")
    if classes & c.NATURAL_CLASSES and "eseal" in types:
        derived.append("la policy è per persone fisiche (QCP-n*) ma QcType è eseal")
    if problems:
        return _fail("; ".join(problems + derived) + ".")
    if derived:
        return Outcome(Verdict.FAIL, "; ".join(derived) + ".", basis=Basis.DERIVED)
    return _pass(f"Policy {', '.join(sorted(classes))} coerente con QcSSCD e QcType.")


@check("F-03")
def f03(ctx: CertContext) -> Outcome:
    profile = ctx.profile
    if not profile.signals:
        return _na("Nessun segnale sul tipo di soggetto da confrontare.")
    if profile.conflicting:
        detail = "; ".join(f"{name} → {value}" for name, value in profile.signals)
        return Outcome(
            Verdict.WARN,
            f"I segnali sul tipo di soggetto sono in conflitto: {detail}. Si può forzare il tipo nelle opzioni di conformità.",
            basis=Basis.DERIVED,
        )
    return Outcome(Verdict.PASS, "I segnali sul tipo di soggetto concordano.", basis=Basis.DERIVED)
