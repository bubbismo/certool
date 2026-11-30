"""Quali estensioni possono essere marcate critical in un certificato end-entity (controllo C-01).

Il requisito (EN 319 412-2 GEN-4.1-2) non ha un elenco chiuso: vieta la criticità se non è
«explicitly allowed or required» da EN 319 412-2 o da IETF RFC 5280. Perciò qui ci sono due
tabelle, ciascuna con la fonte che consente o vieta, e tutto ciò che non è in nessuna delle due
è un'estensione di cui nessuna fonte consente la criticità (esito derivato).
"""

from dataclasses import dataclass

from certool.core.conformity import context as c
from certool.core.conformity.model import Basis

# Il requisito, nelle parole del catalogo (docs/controlli-etsi.md, C-01). Il testo originale
# inglese è citato solo nel frammento tra virgolette; il resto è la sua resa in italiano.
GEN_4_1_2 = (
    "EN 319 412-2 GEN-4.1-2: nessuna estensione può essere marcata critical se la criticità "
    "non è «explicitly allowed or required» da EN 319 412-2 o da IETF RFC 5280 (il rinvio a "
    "RFC 5280 fa parte del requisito)"
)


@dataclass(frozen=True)
class Allowed:
    name: str
    source: str  # chi consente la criticità


@dataclass(frozen=True)
class Forbidden:
    name: str
    reason: str  # perché la criticità non è consentita
    basis: Basis = Basis.TEXT


# Possono essere critiche nei certificati end-entity
ALLOWED_CRITICAL: dict[str, Allowed] = {
    c.OID_KEY_USAGE: Allowed(
        "keyUsage", "RFC 5280 §4.2.1.3: SHOULD essere critical; 412-2 non lo richiede né lo vieta"
    ),
    c.OID_BASIC_CONSTRAINTS: Allowed(
        "basicConstraints",
        "RFC 5280 §4.2.1.9: nei certificati end-entity «MAY appear as a critical or non-critical extension»; 412-2 non ne parla",
    ),
}

# La cui criticità è vietata da una norma specifica
FORBIDDEN_CRITICAL: dict[str, Forbidden] = {
    c.OID_SAN: Forbidden(
        "subjectAltName", "EN 319 412-2 GEN-4.3.5-1: non deve essere marcata critical (shall not)"
    ),
    c.OID_IAN: Forbidden(
        "issuerAltName", "EN 319 412-2 GEN-4.3.6-1: non deve essere marcata critical (shall not)"
    ),
    c.OID_EKU: Forbidden(
        "extendedKeyUsage",
        "EN 319 412-2 GEN-4.3.10-1: non deve essere marcata critical (shall not)",
    ),
    "2.5.29.31": Forbidden(
        "cRLDistributionPoints",
        "EN 319 412-2 GEN-4.3.11-5: non deve essere marcata critical (shall not)",
    ),
    c.OID_QC_STATEMENTS: Forbidden(
        "qcStatements", "EN 319 412-5 QCS-4.1-02: non deve essere marcata critical (shall not)"
    ),
    c.OID_AKI: Forbidden(
        "authorityKeyIdentifier", "IETF RFC 5280 §4.2.1.1: MUST essere non critical"
    ),
    "2.5.29.14": Forbidden(
        "subjectKeyIdentifier", "IETF RFC 5280 §4.2.1.2: MUST essere non critical"
    ),
    "1.3.6.1.5.5.7.1.1": Forbidden(
        "authorityInfoAccess", "IETF RFC 5280 §4.2.2.1: deve essere non critical"
    ),
}

# Di competenza di altri controlli: C-01 non le giudica
HANDLED_ELSEWHERE: dict[str, str] = {
    c.OID_POLICIES: "la criticità di certificatePolicies è valutata da C-08 (should not)",
    c.OID_POLICY_MAPPINGS: "la presenza è già non conforme per C-09",
    c.OID_NAME_CONSTRAINTS: "la presenza è già non conforme per C-09",
    c.OID_POLICY_CONSTRAINTS: "la presenza è già non conforme per C-09",
    c.OID_INHIBIT_ANY: "la presenza è già non conforme per C-09",
}

UNLISTED_REASON = (
    "non è elencata né in EN 319 412-2 né in RFC 5280 tra le estensioni che possono essere "
    "critical: nessuna fonte consente la criticità (esito derivato)"
)
