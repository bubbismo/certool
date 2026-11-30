"""Controlli del gruppo B sui campi base: versione, numero di serie e nomi di emittente e soggetto."""

import re
import unicodedata

from cryptography import x509

from certool.core.conformity import common as k
from certool.core.conformity import context as c
from certool.core.conformity.common import check
from certool.core.conformity.context import CertContext, name_values
from certool.core.conformity.model import Basis, Outcome, SubjectKind, Verdict

C = "2.5.4.6"
O = "2.5.4.10"  # noqa: E741
OU = "2.5.4.11"
CN = "2.5.4.3"
GN = "2.5.4.42"
SN = "2.5.4.4"
SERIAL = "2.5.4.5"
PSEUDONYM = c.OID_PSEUDONYM
ORG_ID = c.OID_ORGANIZATION_IDENTIFIER

_NAMES = {
    C: "countryName",
    O: "organizationName",
    OU: "organizationalUnitName",
    CN: "commonName",
    GN: "givenName",
    SN: "surname",
    SERIAL: "serialNumber",
    PSEUDONYM: "pseudonym",
    ORG_ID: "organizationIdentifier",
}
_REGISTRY_NEEDS = "il registro ufficiale delle imprese o la trusted list del QTSP"


def _label(oid: str) -> str:
    return _NAMES.get(oid, oid)


def _count(name: x509.Name, oid: str) -> int:
    return len(name_values(name, oid))


def _missing_or_repeated(name: x509.Name, oids: list[str]) -> list[str]:
    """Per ciascun attributo richiesto: manca (0 istanze) o è ripetuto (più di una)."""
    problems = []
    for oid in oids:
        n = _count(name, oid)
        if n == 0:
            problems.append(f"{_label(oid)} manca")
        elif n > 1:
            problems.append(f"{_label(oid)} compare {n} volte")
    return problems


def _issuer_is_natural(ctx: CertContext) -> bool:
    """Ramo «persona fisica» dell'emittente: niente organizationName e nomi di persona."""
    issuer = ctx.cert.issuer
    return not name_values(issuer, O) and bool(
        name_values(issuer, GN) or name_values(issuer, SN) or name_values(issuer, PSEUDONYM)
    )


def _natural_subject(ctx: CertContext) -> Outcome | None:
    if ctx.profile.subject is SubjectKind.NATURAL:
        return None
    return k.not_applicable(
        f"Il soggetto è {ctx.profile.subject.value}: la regola vale per le persone fisiche "
        "(EN 319 412-2 §4.2.4)."
    )


def _legal_subject(ctx: CertContext) -> Outcome | None:
    if ctx.profile.subject is SubjectKind.LEGAL:
        return None
    return k.not_applicable(
        f"Il soggetto è {ctx.profile.subject.value}: la regola vale per le persone giuridiche "
        "(EN 319 412-3 §4.2.1)."
    )


# --- campi base ---


@check("B-01")
def b01(ctx: CertContext) -> Outcome:
    version = ctx.cert.version
    if version is x509.Version.v3:
        return k.passed("version = v3 (intero 2).")
    return k.failed(f"version = {version.name} (intero {version.value}): serve v3 (intero 2).")


@check("B-02")
def b02(ctx: CertContext) -> Outcome:
    serial = ctx.cert.serial_number
    octets = (serial.bit_length() + 8) // 8
    problems = []
    if serial <= 0:
        problems.append("il numero di serie non è un intero positivo")
    if octets > 20:
        problems.append(f"il numero di serie occupa {octets} ottetti, il massimo è 20")
    if problems:
        return k.failed("; ".join(problems) + " (RFC 5280 §4.1.2.2).")
    found = (
        f"Numero di serie positivo di {octets} ottetti (massimo 20): RFC 5280 §4.1.2.2 rispettato."
    )
    if ctx.edition == "reg":
        return Outcome(
            Verdict.PASS,
            found + " Il Regolamento aggiunge GEN-4.2.6-01: il numero di serie deve essere "
            "unico per ogni certificato rilasciato dal TSP.",
            needs=(
                "l'elenco dei numeri di serie emessi dal TSP (o un archivio di certificati dello stesso emittente)",
            ),
        )
    return k.passed(found)


# --- emittente ---


@check("B-05")
def b05(ctx: CertContext) -> Outcome:
    if _issuer_is_natural(ctx):
        return k.not_applicable("L'emittente è una persona fisica: vale B-08.")
    problems = _missing_or_repeated(ctx.cert.issuer, [C, O, CN])
    if problems:
        return k.failed("Emittente (persona giuridica): " + "; ".join(problems) + ".")
    return k.passed("Emittente con countryName, organizationName e commonName, una volta ciascuno.")


@check("B-06")
def b06(ctx: CertContext) -> Outcome:
    if _issuer_is_natural(ctx):
        return k.not_applicable("L'emittente è una persona fisica: vale B-08.")
    issuer = ctx.cert.issuer
    ids = name_values(issuer, ORG_ID)
    if not ids:
        return Outcome(
            Verdict.NOT_ASSESSABLE,
            "organizationIdentifier dell'emittente assente: se esista un numero di registrazione "
            "appropriato non si vede dal solo certificato.",
            needs=(_REGISTRY_NEEDS,),
        )
    names = name_values(issuer, O)
    if names and ids[0] in names:
        return k.failed(
            "organizationIdentifier dell'emittente è uguale a organizationName: deve essere diverso."
        )
    found = f"organizationIdentifier dell'emittente presente ({ids[0]}) e diverso dal nome."
    if ctx.edition == "reg":
        return Outcome(
            Verdict.PASS,
            found
            + " Il Regolamento vuole il numero di registrazione quale indicato nel registro ufficiale.",
            needs=(_REGISTRY_NEEDS,),
        )
    return k.passed(found)


@check("B-07")
def b07(ctx: CertContext) -> Outcome:
    if _issuer_is_natural(ctx):
        return k.not_applicable("L'emittente è una persona fisica: vale B-08.")
    return Outcome(
        Verdict.NOT_ASSESSABLE,
        "Che organizationName sia la denominazione registrata completa e countryName il paese di "
        "stabilimento non si vede dal certificato.",
        needs=(_REGISTRY_NEEDS,),
    )


@check("B-08")
def b08(ctx: CertContext) -> Outcome:
    if not _issuer_is_natural(ctx):
        return k.not_applicable("L'emittente non è una persona fisica: valgono B-05…B-07.")
    issuer = ctx.cert.issuer
    problems = _missing_or_repeated(issuer, [C, SERIAL, CN])
    has_names = bool(name_values(issuer, GN) or name_values(issuer, SN))
    has_pseudo = bool(name_values(issuer, PSEUDONYM))
    if not (has_names or has_pseudo):
        problems.append("mancano givenName/surname o pseudonym")
    if problems:
        return k.failed("Emittente (persona fisica): " + "; ".join(problems) + ".")
    if has_pseudo:
        return k.warned(
            "L'emittente usa uno pseudonym: contrario a eIDAS per un emittente persona fisica "
            "(NOTE 2 di GEN-4.2.3.2)."
        )
    return k.passed("Emittente persona fisica con tutti gli attributi richiesti.")


# --- soggetto persona fisica ---


@check("B-09")
def b09(ctx: CertContext) -> Outcome:
    if (gate := _natural_subject(ctx)) is not None:
        return gate
    subject = ctx.cert.subject
    problems = []
    if not name_values(subject, C):
        problems.append("countryName manca")
    if not name_values(subject, CN):
        problems.append("commonName manca")
    if not (
        name_values(subject, GN) or name_values(subject, SN) or name_values(subject, PSEUDONYM)
    ):
        problems.append("mancano givenName/surname oppure pseudonym")
    if problems:
        return k.failed("Soggetto persona fisica: " + "; ".join(problems) + ".")
    return k.passed("countryName, commonName e (givenName/surname oppure pseudonym) presenti.")


@check("B-10")
def b10(ctx: CertContext) -> Outcome:
    if (gate := _natural_subject(ctx)) is not None:
        return gate
    repeated = [_label(o) for o in (CN, C) if _count(ctx.cert.subject, o) > 1]
    if repeated:
        return k.failed(f"Attributi ripetuti nel soggetto: {', '.join(repeated)}.")
    return k.passed("commonName e countryName compaiono al più una volta.")


@check("B-11")
def b11(ctx: CertContext) -> Outcome:
    if (gate := _natural_subject(ctx)) is not None:
        return gate
    subject = ctx.cert.subject
    if name_values(subject, PSEUDONYM) and (name_values(subject, GN) or name_values(subject, SN)):
        return k.failed("pseudonym presente insieme a givenName/surname: non è ammesso.")
    return k.passed("pseudonym non compare insieme a givenName/surname.")


@check("B-12")
def b12(ctx: CertContext) -> Outcome:
    if (gate := _natural_subject(ctx)) is not None:
        return gate
    if not name_values(ctx.cert.subject, SERIAL):
        return k.informed(
            "serialNumber assente: serve se è necessario garantire l'unicità del nome nel "
            "contesto dell'emittente."
        )
    return Outcome(
        Verdict.NOT_ASSESSABLE,
        "Che nome e cognome siano quelli del documento d'identità e che serialNumber basti a "
        "rendere unico il nome non si vede dal certificato.",
        needs=("dati di registrazione del soggetto",),
    )


@check("B-13")
def b13(ctx: CertContext) -> Outcome:
    if (gate := _natural_subject(ctx)) is not None:
        return gate
    return Outcome(
        Verdict.NOT_ASSESSABLE,
        "Se il nome ha richiesto una traslitterazione (ICAO Doc 9303, Parte 3) e il motivo siano "
        "stati registrati non si vede dal certificato.",
        needs=("i log degli eventi di registrazione del TSP",),
    )


def _scripts(text: str) -> set[str]:
    result = set()
    for ch in text:
        if ch.isalpha():
            try:
                result.add(unicodedata.name(ch).split()[0])
            except ValueError:
                continue
    return result


@check("B-14")
def b14(ctx: CertContext) -> Outcome:
    if (gate := _natural_subject(ctx)) is not None:
        return gate
    scripts: dict[str, set[str]] = {}
    for oid in (GN, SN, CN):
        for value in name_values(ctx.cert.subject, oid):
            if found := _scripts(value):
                scripts[_label(oid)] = found
    union = set().union(*scripts.values()) if scripts else set()
    if len(union) > 1:
        detail = "; ".join(f"{n}: {', '.join(sorted(s))}" for n, s in scripts.items())
        return k.warned(
            f"givenName, surname e commonName usano alfabeti diversi ({detail}): da evitare.",
            basis=Basis.DERIVED,
        )
    return k.passed("givenName, surname e commonName usano lo stesso alfabeto.")


# --- soggetto persona giuridica ---


@check("B-15")
def b15(ctx: CertContext) -> Outcome:
    if (gate := _legal_subject(ctx)) is not None:
        return gate
    problems = _missing_or_repeated(ctx.cert.subject, [C, O, ORG_ID, CN])
    if problems:
        return k.failed("Soggetto persona giuridica: " + "; ".join(problems) + ".")
    return k.passed(
        "countryName, organizationName, organizationIdentifier e commonName, una volta ciascuno."
    )


_STRUCTURE = re.compile(r"^([A-Z]{3})([A-Z]{2})-.+$")
_LOCAL = re.compile(r"^[A-Z0-9]{2}:.+$")


@check("B-16")
def b16(ctx: CertContext) -> Outcome:
    if (gate := _legal_subject(ctx)) is not None:
        return gate
    subject = ctx.cert.subject
    ids = name_values(subject, ORG_ID)
    if not ids:
        return k.failed("organizationIdentifier assente nel soggetto persona giuridica.")
    names = name_values(subject, O)
    if names and ids[0] in names:
        return k.failed("organizationIdentifier è uguale a organizationName: deve essere diverso.")
    value = ids[0]
    if not (_STRUCTURE.match(value) or _LOCAL.match(value)):
        return k.warned(
            f"organizationIdentifier «{value}» non ha la struttura prevista dal semantics "
            "identifier (<tipo a 3 lettere><paese a 2 lettere>-<identificativo>); vedi G-06.",
            basis=Basis.DERIVED,
        )
    found = f"organizationIdentifier «{value}» presente, diverso dal nome e ben strutturato."
    if ctx.edition == "reg":
        return Outcome(
            Verdict.PASS,
            found
            + " Il Regolamento vuole il numero di registrazione quale indicato nel registro ufficiale.",
            needs=(_REGISTRY_NEEDS,),
        )
    return k.passed(found)


@check("B-17")
def b17(ctx: CertContext) -> Outcome:
    if (gate := _legal_subject(ctx)) is not None:
        return gate
    subject = ctx.cert.subject
    countries = name_values(subject, C)
    ids = name_values(subject, ORG_ID)
    match = _STRUCTURE.match(ids[0]) if ids else None
    if (
        match
        and countries
        and match.group(2) != countries[0]
        and match.group(2) not in ("XG", "EU", "UN")
    ):
        return k.warned(
            f"countryName ({countries[0]}) diverge dal paese del prefisso di organizationIdentifier "
            f"({match.group(2)}).",
            basis=Basis.DERIVED,
        )
    return Outcome(
        Verdict.NOT_ASSESSABLE,
        "Che organizationName sia la denominazione registrata completa e countryName il paese di "
        "stabilimento non si vede dal certificato.",
        needs=(_REGISTRY_NEEDS,),
    )


# --- regole negative ---


@check("B-18")
def b18(ctx: CertContext) -> Outcome:
    if ctx.profile.subject is not SubjectKind.LEGAL:
        return k.not_applicable("Il soggetto non è una persona giuridica.")
    return k.informed(
        "Soggetto persona giuridica: si applicano i requisiti di EN 319 412-3 §4.2.1 e non quelli "
        "di EN 319 412-2 §4.2.4 (controlli B-09…B-14 non applicati)."
    )


_LIMITS = {CN: 64, O: 64, OU: 64, PSEUDONYM: 128}


@check("B-19")
def b19(ctx: CertContext) -> Outcome:
    long_values = []
    for oid, limit in _LIMITS.items():
        for value in name_values(ctx.cert.subject, oid):
            if len(value) > limit:
                long_values.append(
                    f"{_label(oid)} ({len(value)} caratteri, limite RFC 5280: {limit})"
                )
    if not long_values:
        return k.not_applicable("Nessun attributo supera i limiti di lunghezza della RFC 5280.")
    return k.informed(
        "Attributi oltre i limiti di lunghezza della RFC 5280: " + "; ".join(long_values) + ". "
        "Le norme ETSI li consentono (non è un errore); eventuali limiti applicati vanno dichiarati nel CPS."
    )
