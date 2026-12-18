"""Modelli del motore di conformità ETSI EN 319 412 (vedi docs/controlli-etsi.md, §1)."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from certool.core.conformity.sources import Citation


class Verdict(Enum):
    PASS = "conforme"
    FAIL = "non conforme"
    WARN = "avviso"
    INFO = "informazione"
    NOT_ASSESSABLE = "non verificabile"
    NOT_APPLICABLE = "non applicabile"


class Basis(Enum):
    TEXT = "testo"  # «shall / shall not» letterale
    DERIVED = "derivata"  # regola derivata o condizione dedotta


class Modal(Enum):
    SHALL = "shall"
    SHALL_NOT = "shall not"
    SHOULD = "should"
    SHOULD_NOT = "should not"
    MAY = "may"
    CONDITIONAL = "condizionale"
    NOTE = "nota"  # nota implementativa, nessun requisito


class EditionBasis(Enum):
    REGULATION = "regolamento"  # edizioni richiamate dal Reg. di esecuzione (UE) 2025/1943
    LATEST = "ultima"  # ultima edizione ETSI
    BOTH = "entrambe"


class CertKind(Enum):
    END_ENTITY = "certificato di utente finale"
    CA = "certificato di CA"
    OCSP_RESPONDER = "certificato di risponditore OCSP"


class SubjectKind(Enum):
    NATURAL = "persona fisica"
    LEGAL = "persona giuridica"
    UNKNOWN = "non determinato"


class Group(Enum):
    PROFILE = "A"
    BASE = "B"
    EXTENSIONS = "C"
    REVOCATION = "D"
    QCSTATEMENTS = "E"
    POLICY = "F"
    SEMANTICS = "G"
    VALIDITY_ASSURED = "H"
    EXTERNAL = "I"


# nomi dei gruppi per l'utente (le lettere A-I sono sigle interne e non si mostrano da sole)
GROUP_TITLES: dict[Group, str] = {
    Group.PROFILE: "Profilazione del certificato",
    Group.BASE: "Campi base",
    Group.EXTENSIONS: "Estensioni standard",
    Group.REVOCATION: "Revoca e accesso alle informazioni della CA",
    Group.QCSTATEMENTS: "QCStatements",
    Group.POLICY: "Policy e coerenza",
    Group.SEMANTICS: "Semantics identifier",
    Group.VALIDITY_ASSURED: "Validity assured (breve durata)",
    Group.EXTERNAL: "Da verificare con evidenze esterne",
}


class Applies(Enum):
    ALWAYS = "sempre"
    END_ENTITY = "end-entity"
    QUALIFIED = "end-entity qualificato"  # gruppi E/F: solo se qualificato o atteso tale


DEFAULT_EU_EEA_CODES = frozenset(
    {
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE",
        "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
        "IS", "LI", "NO", "EU", "EL",
    }
)  # fmt: skip

POLICY_CLASSES = ("QCP-n", "QCP-l", "QCP-n-qscd", "QCP-l-qscd")


@dataclass(frozen=True)
class Ref:
    """Riferimento a una fonte: sigla breve («412-2») o chiave del registro, e requisiti."""

    standard: str
    ids: str


@dataclass(frozen=True)
class Rule:
    """Un controllo del catalogo: dati, non codice."""

    check_id: str
    group: Group
    title: str  # il controllo, in una frase
    modal: Modal
    basis: Basis
    refs: tuple[Ref, ...]
    applies: Applies = Applies.END_ENTITY
    in_reg: bool = True  # esiste nell'edizione richiamata dal Reg. 2025/1943
    in_latest: bool = True
    eidas: str = ""  # punto dell'Allegato I/III del Reg. 910/2014 (informativo)
    reg_note: str = ""  # differenza rispetto all'edizione del Regolamento, se c'è
    # il controllo dà esiti diversi secondo l'edizione (algoritmi, identificatori)
    edition_aware: bool = False


@dataclass(frozen=True)
class Outcome:
    """Ciò che un controllo trova: l'esito e il motivo, prima di legarlo alla regola."""

    verdict: Verdict
    found: str
    evidence: tuple[str, ...] = ()
    needs: tuple[str, ...] = ()  # per NOT_ASSESSABLE: quali dati esterni servirebbero
    basis: Basis | None = None  # se diversa da quella della regola


@dataclass(frozen=True)
class Finding:
    """L'esito di un controllo su un certificato, con tutto ciò che serve a motivarlo."""

    check_id: str
    group: Group
    title: str
    verdict: Verdict
    basis: Basis
    modal: Modal
    requirement: str  # norma, edizione e requisito
    edition: str  # etichetta leggibile dell'edizione valutata
    found: str
    rationale: str  # testo completo in italiano
    eidas: str = ""
    reg_note: str = ""
    sources: tuple[Citation, ...] = ()
    evidence: tuple[str, ...] = ()
    needs: tuple[str, ...] = ()


@dataclass(frozen=True)
class ConformityConfig:
    """Opzioni di valutazione (docs/controlli-etsi.md, §2)."""

    edition_basis: EditionBasis = EditionBasis.REGULATION
    expected_qualified: bool = True
    ca_supports_crl: bool = True
    ca_supports_ocsp: bool = True
    subject_override: SubjectKind | None = None  # None = rilevamento automatico
    policy_map: tuple[tuple[str, str], ...] = ()  # (OID della policy del TSP, classe ETSI)
    eu_eea_codes: frozenset[str] = DEFAULT_EU_EEA_CODES
    # ritardo massimo di revoca dichiarato nel CPS, in ore (None = non indicato)
    cps_max_revocation_delay_hours: float | None = None


@dataclass(frozen=True)
class ProfileInfo:
    kind: CertKind
    subject: SubjectKind
    qualified: bool
    signals: tuple[tuple[str, str], ...]  # (fonte, valore) dei segnali usati per il soggetto
    conflicting: bool
    confidence: str  # «alta», «media», «bassa» o «nessuna»
    overridden: bool = False


@dataclass(frozen=True)
class ConformityReport:
    catalog_version: str
    evaluated_at: datetime
    config: ConformityConfig
    profile: ProfileInfo
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def count(self, verdict: Verdict) -> int:
        return sum(1 for f in self.findings if f.verdict is verdict)
