"""Modelli del motore di conformità ETSI EN 319 412 (vedi docs/controlli-etsi.md, §1)."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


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
    B04 = "B04"  # edizioni rese obbligatorie dal Reg. (UE) 2025/1943
    LATEST = "ultima"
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


class Applies(Enum):
    ALWAYS = "sempre"
    END_ENTITY = "end-entity"
    QUALIFIED = "end-entity qualificato"  # gruppi E/F: solo se qualificato o atteso tale


# edizione ultima / edizione B04 di ciascuna norma (docs/controlli-etsi.md, §0.1)
EDITIONS: dict[str, tuple[str, str]] = {
    "412-1": ("V1.7.1", "V1.6.1"),
    "412-2": ("V2.5.1", "V2.4.1"),
    "412-3": ("V1.4.1", "V1.3.1"),
    "412-5": ("V2.6.1", "V2.5.1"),
    "411-1": ("V1.5.1", "V1.5.1"),
    "411-2": ("V2.6.1", "V2.6.1"),
}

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
    """Riferimento a una norma: sigla (es. «412-2») e identificatori dei requisiti."""

    standard: str
    ids: str

    def text(self, edition: str | None = None) -> str:
        version = ""
        if edition is not None and self.standard in EDITIONS:
            latest, b04 = EDITIONS[self.standard]
            version = f" {b04 if edition == 'B04' else latest}"
        return f"EN 319 {self.standard}{version} {self.ids}"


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
    in_b04: bool = True
    in_latest: bool = True
    eidas: str = ""  # punto dell'Allegato I/III del Reg. 910/2014 (informativo)
    b04_note: str = ""  # differenza rispetto all'edizione B04, se c'è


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
    edition: str  # «B04», «ultima» o «B04 e ultima»
    found: str
    rationale: str  # testo completo in italiano
    eidas: str = ""
    b04_note: str = ""
    evidence: tuple[str, ...] = ()
    needs: tuple[str, ...] = ()


@dataclass(frozen=True)
class ConformityConfig:
    """Opzioni di valutazione (docs/controlli-etsi.md, §2)."""

    edition_basis: EditionBasis = EditionBasis.B04
    expected_qualified: bool = True
    ca_supports_crl: bool = True
    ca_supports_ocsp: bool = True
    subject_override: SubjectKind | None = None  # None = rilevamento automatico
    policy_map: tuple[tuple[str, str], ...] = ()  # (OID della policy del TSP, classe ETSI)
    eu_eea_codes: frozenset[str] = DEFAULT_EU_EEA_CODES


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
