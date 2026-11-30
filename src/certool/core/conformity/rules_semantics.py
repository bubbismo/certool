"""Controlli del gruppo G: semantics identifier e struttura di serialNumber e organizationIdentifier.

(EN 319 412-1 §5.1; docs/controlli-etsi.md, gruppo G). Gli identificatori semantici stanno nello
statement RFC 3739 «id-qcs-pkixQCSyntax-v2» di qcStatements.
"""

import re
from dataclasses import dataclass

from certool.core.conformity import common as k
from certool.core.conformity import context as c
from certool.core.conformity.common import check
from certool.core.conformity.context import CertContext, name_values
from certool.core.conformity.model import Basis, Outcome, Verdict

NATURAL_TYPES = ("PAS", "IDC", "PNO", "TAX", "TIN", "EID")
LEGAL_TYPES_REG = ("VAT", "NTR", "PSD", "LEI")
LEGAL_TYPES_LATEST = (*LEGAL_TYPES_REG, "EOR", "EXC")  # EOR ed EXC esistono solo in V1.7.1
GLOBAL_CODES = ("EU", "UN", "XG")  # identificatori globali ammessi al posto di un paese
VAT_PREFIXES = ("EL", "XI")  # Dir. 2006/112/CE art. 215: ammessi al posto di ISO 3166-1

_STRUCTURED = re.compile(r"^(?P<type>[A-Za-z]{3})(?P<country>[A-Za-z]{2})-(?P<id>.+)$")
_LOCAL = re.compile(r"^(?P<prefix>[A-Za-z0-9]{2}):(?P<id>.+)$")
_NTR = re.compile(r"^NTR(?P<cc>[A-Za-z]{2})(?:\+(?P<sub>[A-Za-z0-9]{1,3}))?-(?P<id>.+)$")


@dataclass(frozen=True)
class Identifier:
    """Il valore di serialNumber o organizationIdentifier e la sua struttura."""

    attribute: str  # «serialNumber» o «organizationIdentifier»
    value: str
    type: str | None = None  # «TIN», «VAT»...
    country: str | None = None
    local_prefix: str | None = None  # per gli schemi locali «XX:»

    @property
    def structured(self) -> bool:
        return self.type is not None or self.local_prefix is not None


def _parse(attribute: str, value: str) -> Identifier:
    match = _STRUCTURED.match(value)
    if match:
        return Identifier(attribute, value, match.group("type"), match.group("country"))
    local = _LOCAL.match(value)
    if local:
        return Identifier(attribute, value, None, None, local.group("prefix"))
    if value.upper().startswith("NTR") and value[3:5].isalpha():
        # NTR con sottodivisione («NTRIT+MI-...») o malformato: lo giudica G-08
        return Identifier(attribute, value, "NTR", value[3:5])
    return Identifier(attribute, value)


def natural_identifier(ctx: CertContext) -> Identifier | None:
    values = name_values(ctx.cert.subject, "2.5.4.5")
    return _parse("serialNumber", values[0]) if values else None


def legal_identifier(ctx: CertContext) -> Identifier | None:
    values = name_values(ctx.cert.subject, c.OID_ORGANIZATION_IDENTIFIER)
    return _parse("organizationIdentifier", values[0]) if values else None


def _has_natural(ctx: CertContext) -> bool:
    return bool(set(ctx.semantics) & c.SEMANTICS_NATURAL)


def _has_legal(ctx: CertContext) -> bool:
    return bool(set(ctx.semantics) & c.SEMANTICS_LEGAL)


def _structured_identifiers(ctx: CertContext) -> list[Identifier]:
    """Gli identificatori che hanno il relativo semantics identifier e una struttura."""
    result = []
    if _has_natural(ctx) and (ident := natural_identifier(ctx)) is not None and ident.structured:
        result.append(ident)
    if _has_legal(ctx) and (ident := legal_identifier(ctx)) is not None and ident.structured:
        result.append(ident)
    return result


# --- G-01: codici paese ---


@check("G-01")
def g01(ctx: CertContext) -> Outcome:
    idents = [i for i in _structured_identifiers(ctx) if i.country is not None]
    if not idents:
        return k.not_applicable("Nessun identificatore con semantics identifier e codice paese.")
    problems = []
    style = []
    for ident in idents:
        country = ident.country or ""
        if country in GLOBAL_CODES:
            continue
        if country != country.upper():
            style.append(f"{ident.attribute}: «{country}» in minuscolo")
    for ident in idents:
        country = (ident.country or "").upper()
        if not re.fullmatch(r"[A-Z]{2}", country):
            problems.append(f"{ident.attribute}: «{ident.country}» non è un codice a 2 lettere")
    evidence = tuple(f"{i.attribute}: {i.value}" for i in idents)
    if problems:
        return k.failed("; ".join(problems) + ".", *evidence)
    if style:
        return k.warned(
            "; ".join(style) + ": ISO 3166-1 usa le maiuscole, ma il requisito non lo dice "
            "(forma non convenzionale).",
            *evidence,
        )
    return k.passed(
        "Codici paese a 2 lettere (o identificatori globali EU, UN, XG). Che il codice sia "
        "assegnato in ISO 3166-1 non è verificato (nessun elenco ISO caricato).",
        *evidence,
    )


# --- identificatori di persona fisica ---


def _natural_gate(ctx: CertContext) -> Outcome | None:
    if not _has_natural(ctx):
        return k.not_applicable("Nessun semantics identifier per persona fisica (Natural).")
    if natural_identifier(ctx) is None:
        return k.not_applicable("Il soggetto non ha serialNumber.")
    return None


@check("G-02")
def g02(ctx: CertContext) -> Outcome:
    if (gate := _natural_gate(ctx)) is not None:
        return gate
    ident = natural_identifier(ctx)
    assert ident is not None
    if ident.local_prefix is not None:
        return k.passed(f"serialNumber con schema locale «{ident.local_prefix}:».", ident.value)
    if ident.type is None:
        return k.failed(
            f"serialNumber «{ident.value}» non ha la struttura <tipo a 3 lettere><paese a 2 "
            "lettere>-<identificativo> né uno schema locale «XX:».",
            ident.value,
        )
    if ident.type.upper() not in NATURAL_TYPES:
        return k.failed(
            f"serialNumber «{ident.value}»: tipo «{ident.type}» non previsto "
            f"({', '.join(NATURAL_TYPES)} o schema locale).",
            ident.value,
        )
    return k.passed(f"serialNumber con tipo {ident.type.upper()}: struttura corretta.", ident.value)


@check("G-03")
def g03(ctx: CertContext) -> Outcome:
    if (gate := _natural_gate(ctx)) is not None:
        return gate
    ident = natural_identifier(ctx)
    assert ident is not None
    if ident.type is not None and ident.type.upper() == "TAX":
        return k.warned("Il tipo «TAX» è deprecato: usare «TIN».", ident.value)
    return k.not_applicable("Il serialNumber non usa il tipo «TAX».")


@check("G-04")
def g04(ctx: CertContext) -> Outcome:
    if (gate := _natural_gate(ctx)) is not None:
        return gate
    ident = natural_identifier(ctx)
    assert ident is not None
    if ident.type and ident.type.upper() == "TIN" and (ident.country or "").upper() == "EL":
        return k.informed(
            "TIN con paese «EL»: per la Grecia è ammesso al posto di «GR».", ident.value
        )
    return k.not_applicable("Non è un TIN della Grecia.")


# --- schemi locali (persone fisiche e giuridiche) ---


@check("G-05")
def g05(ctx: CertContext) -> Outcome:
    local = [
        i
        for i in (
            natural_identifier(ctx) if _has_natural(ctx) else None,
            legal_identifier(ctx) if _has_legal(ctx) else None,
        )
        if i is not None and i.local_prefix is not None
    ]
    if not local:
        return k.not_applicable("Nessun identificatore con schema locale («XX:»).")
    if not ctx.registration_urls:
        return k.failed(
            "Identificatore con schema locale ma nameRegistrationAuthorities manca o non contiene "
            "nessun uniformResourceIdentifier.",
            *[i.value for i in local],
        )
    return Outcome(
        Verdict.PASS,
        "Schema locale con nameRegistrationAuthorities (URI presente). Che il prefisso sia "
        "univoco nel contesto di quell'URI non si vede dal certificato.",
        tuple(ctx.registration_urls),
        ("il registro o l'autorità indicata dall'URI",),
    )


# --- identificatori di persona giuridica ---


def _legal_gate(ctx: CertContext) -> Outcome | None:
    if not _has_legal(ctx):
        return k.not_applicable("Nessun semantics identifier per persona giuridica (Legal).")
    if legal_identifier(ctx) is None:
        return k.not_applicable("Il soggetto non ha organizationIdentifier.")
    return None


@check("G-06")
def g06(ctx: CertContext) -> Outcome:
    if (gate := _legal_gate(ctx)) is not None:
        return gate
    ident = legal_identifier(ctx)
    assert ident is not None
    if ident.local_prefix is not None:
        return k.passed(
            f"organizationIdentifier con schema locale «{ident.local_prefix}:».", ident.value
        )
    if ident.type is None:
        return k.failed(
            f"organizationIdentifier «{ident.value}» non ha la struttura <tipo a 3 lettere>"
            "<paese a 2 lettere>-<identificativo> né uno schema locale «XX:».",
            ident.value,
        )
    kind = ident.type.upper()
    if kind in ("EOR", "EXC"):
        if ctx.edition == "reg":
            return k.failed(
                f"Il tipo «{kind}» non esiste nell'edizione richiamata dal Regolamento (EN 319 "
                "412-1 V1.6.1): è riservato a modifiche future. Esiste solo nell'ultima edizione "
                "(V1.7.1).",
                ident.value,
            )
        return k.passed(f"Tipo «{kind}» ammesso dall'ultima edizione (V1.7.1).", ident.value)
    types = LEGAL_TYPES_REG
    if kind not in types:
        return k.failed(
            f"organizationIdentifier: tipo «{ident.type}» non previsto ({', '.join(types)} o "
            "schema locale).",
            ident.value,
        )
    return k.passed(f"organizationIdentifier con tipo {kind}, previsto dalla norma.", ident.value)


@check("G-07")
def g07(ctx: CertContext) -> Outcome:
    if (gate := _legal_gate(ctx)) is not None:
        return gate
    ident = legal_identifier(ctx)
    assert ident is not None
    kind = (ident.type or "").upper()
    country = (ident.country or "").upper()
    if kind == "LEI":
        if country != "XG":
            return k.failed(
                f"Per il tipo LEI il paese deve essere «XG»: trovato «{ident.country}».",
                ident.value,
            )
        return k.passed("LEI con paese «XG».", ident.value)
    if kind == "PSD":
        return Outcome(
            Verdict.NOT_ASSESSABLE,
            "Tipo PSD: la struttura estesa è definita da ETSI TS 119 495 §5.2.1 (non caricata). "
            "Controllato solo il prefisso.",
            (ident.value,),
            ("ETSI TS 119 495 (struttura dell'identificativo PSD)",),
        )
    if kind == "VAT":
        if country in VAT_PREFIXES or re.fullmatch(r"[A-Z]{2}", country):
            return k.passed(
                f"VAT con prefisso «{country}» (ISO 3166-1, o EL/XI ammessi dalla Dir. 2006/112/CE art. 215).",
                ident.value,
            )
        return k.failed(f"Prefisso VAT «{ident.country}» non valido.", ident.value)
    return k.not_applicable("Il tipo di identificatore non è LEI, PSD né VAT.")


@check("G-08")
def g08(ctx: CertContext) -> Outcome:
    if (gate := _legal_gate(ctx)) is not None:
        return gate
    ident = legal_identifier(ctx)
    assert ident is not None
    if (ident.type or "").upper() != "NTR":
        return k.not_applicable("Il tipo di identificatore non è NTR.")
    match = _NTR.match(ident.value.upper())
    if match is None:
        return k.failed(
            f"NTR «{ident.value}»: la forma deve essere NTR<paese>-<id> oppure "
            "NTR<paese>+<sottodivisione ISO 3166-2, al più 3 caratteri>-<id>.",
            ident.value,
        )
    kind = "EUID (<registro>.<numero>)" if "." in match.group("id") else "identificativo nazionale"
    sub = f", sottodivisione {match.group('sub')}" if match.group("sub") else ""
    return k.passed(f"NTR ben formato ({kind}{sub}).", ident.value)


# --- identificatori eIDAS e identificatori senza semantics ---


@check("G-09")
def g09(ctx: CertContext) -> Outcome:
    eidas = set(ctx.semantics) & {"0.4.0.194121.1.3", "0.4.0.194121.1.4"}
    if not eidas:
        return k.not_applicable("Nessun semantics identifier eIDAS (eIDASNatural / eIDASLegal).")
    return Outcome(
        Verdict.NOT_ASSESSABLE,
        "Con un semantics identifier eIDAS serialNumber/organizationIdentifier devono seguire "
        "PersonIdentifier/LegalPersonIdentifier: il formato è nell'eIDAS SAML Attribute Profile "
        "v1.2 (non caricato).",
        tuple(sorted(eidas)),
        ("eIDAS SAML Attribute Profile v1.2",),
    )


@check("G-10")
def g10(ctx: CertContext) -> Outcome:
    found = []
    natural = natural_identifier(ctx)
    if (
        not _has_natural(ctx)
        and natural is not None
        and natural.type is not None
        and natural.type.upper() in NATURAL_TYPES
    ):
        found.append(f"serialNumber «{natural.value}»")
    legal = legal_identifier(ctx)
    if (
        not _has_legal(ctx)
        and legal is not None
        and legal.type is not None
        and legal.type.upper() in LEGAL_TYPES_LATEST
    ):
        found.append(f"organizationIdentifier «{legal.value}»")
    if not found:
        return k.not_applicable(
            "Nessun valore con struttura codificata privo del semantics identifier."
        )
    return k.warned(
        "Struttura codificata senza il relativo semantics identifier: " + "; ".join(found) + ". "
        "Euristica: il semantics identifier dichiara che il valore segue la struttura di EN 319 412-1 §5.1.",
        basis=Basis.DERIVED,
    )
