"""Catalogo dei controlli come dati (docs/controlli-etsi.md, §3).

Ogni voce dice cosa si controlla, con che peso («shall», «should»...), su quale norma e
requisito e a quali certificati si applica. Il codice che esegue il controllo sta in `rules.py`
e si lega alla voce tramite l'identificativo. Lo stesso identificativo e gli stessi riferimenti
compaiono nel documento del catalogo, che resta la fonte.
"""

from certool.core.conformity.catalog_extra import GROUP_B, GROUP_D, GROUP_G, GROUP_H, GROUP_I
from certool.core.conformity.model import (
    Applies,
    Basis,
    Group,
    Modal,
    Ref,
    Rule,
)

CATALOG_VERSION = "0.7"  # versione del documento docs/controlli-etsi.md da cui derivano i dati

_T = Basis.TEXT
_D = Basis.DERIVED
_EE = Applies.END_ENTITY
_QC = Applies.QUALIFIED
_C = Group.EXTENSIONS
_E = Group.QCSTATEMENTS
_F = Group.POLICY


def _r(standard: str, ids: str) -> Ref:
    return Ref(standard, ids)


_CORE: tuple[Rule, ...] = (
    # --- A. Profilazione ---
    Rule(
        "P-01", Group.PROFILE, "Tipo di certificato: utente finale, CA o risponditore OCSP",
        Modal.CONDITIONAL, _T, (_r("412-2", "GEN-4.3.11-1A, GEN-4.4.1-1, §4.3.4/4.3.8/4.3.9/4.3.12"),),
        Applies.ALWAYS,
    ),
    Rule(
        "P-02", Group.PROFILE, "Profilo del soggetto: persona fisica o giuridica",
        Modal.CONDITIONAL, _D, (_r("412-3", "LEG-4.1-1, LEG-4.2.1-1"), _r("412-5", "Table 2")), _EE,
    ),
    Rule(
        "P-03", Group.PROFILE, "Certificato qualificato: QcCompliance presente",
        Modal.SHALL, _T, (_r("412-5", "QCS-5-01, Table 2"),), _EE,
    ),
    # --- C. Estensioni standard ---
    Rule("C-01", _C, "Nessuna estensione marcata critical se la criticità non è «explicitly allowed or required» da EN 319 412-2 o da RFC 5280",
         Modal.SHALL_NOT, _T,
         (_r("412-2", "GEN-4.1-2, GEN-4.3.5-1, GEN-4.3.6-1, GEN-4.3.10-1, GEN-4.3.11-5"),
          _r("412-5", "QCS-4.1-02"),
          _r("rfc_5280", "§4.2.1.3, §4.2.1.9 (consentite); §4.2.1.1, §4.2.1.2, §4.2.2.1 (non critiche)")), _EE),
    Rule("C-02", _C, "authorityKeyIdentifier presente con keyIdentifier", Modal.SHALL, _T,
         (_r("412-2", "GEN-4.3.1-1"),), _EE),
    Rule("C-03", _C, "keyUsage presente e di uno solo dei tipi A-F della Table 1", Modal.SHALL, _T,
         (_r("412-2", "NAT-4.3.2-1, Table 1"), _r("412-3", "LEG-4.3.1-1, LEG-4.3.1-2")), _EE,
         reg_note="la NOTE 0 sulla mappatura dei bit (ML-KEM) esiste solo nell'edizione più recente"),
    Rule("C-04", _C, "Tipi A, C o E da preferire per evitare l'uso misto", Modal.SHOULD, _T,
         (_r("412-2", "NAT-4.3.2-1"),), _EE),
    Rule("C-05", _C, "Se valida un impegno su contenuto firmato o sigillato: tipo A, B o F", Modal.SHALL, _D,
         (_r("412-2", "NAT-4.3.2-2"), _r("412-3", "LEG-4.3.1-3")), _EE),
    Rule("C-06", _C, "Tra i tipi ammessi per l'impegno, il tipo A è da preferire", Modal.SHOULD, _T,
         (_r("412-2", "NAT-4.3.2-3"), _r("412-3", "LEG-4.3.1-4")), _EE),
    Rule("C-07", _C, "certificatePolicies presente con almeno una policy", Modal.SHALL, _T,
         (_r("412-2", "GEN-4.3.3-2"),), _EE),
    Rule("C-08", _C, "certificatePolicies non critica", Modal.SHOULD_NOT, _T,
         (_r("412-2", "GEN-4.3.3-1"),), _EE),
    Rule("C-09", _C, "Assenti policyMappings, nameConstraints, policyConstraints, inhibitAnyPolicy",
         Modal.SHALL_NOT, _T,
         (_r("412-2", "GEN-4.3.4-1, GEN-4.3.8-1, GEN-4.3.9-1, GEN-4.3.12-1"),), _EE),
    Rule("C-10", _C, "subjectAltName, issuerAltName ed extendedKeyUsage non critiche", Modal.SHALL_NOT, _T,
         (_r("412-2", "GEN-4.3.5-1, GEN-4.3.6-1, GEN-4.3.10-1"),), _EE),
    Rule("C-11", _C, "subjectDirectoryAttributes senza attributi di identificazione del soggetto",
         Modal.SHALL_NOT, _D, (_r("412-2", "GEN-4.3.7-1"),), _EE),
    Rule("C-12", _C, "Nome aggiuntivo in altra codifica solo come directoryName nel SAN", Modal.MAY, _T,
         (_r("412-2", "NAT-4.2.4-20"),), _EE),
    # --- E. QCStatements ---
    Rule("E-01", _E, "Estensione qcStatements presente nei certificati qualificati", Modal.SHALL, _T,
         (_r("412-2", "QCS-5.1-1"), _r("411-2", "GEN-6.6.1-02")), _QC),
    Rule("E-02", _E, "Sintassi dei QCStatements (RFC 3739, moduli ASN.1 dell'Annex B)", Modal.SHALL, _T,
         (_r("412-5", "QCS-4.1-01, QCS-4.1-03, QCS-4.1-04"),), _QC),
    Rule("E-03", _E, "qcStatements non critica", Modal.SHALL_NOT, _T,
         (_r("412-5", "QCS-4.1-02"),), _QC),
    Rule("E-04", _E, "Nessuno statement definito dalla norma ripetuto", Modal.SHALL_NOT, _T,
         (_r("412-5", "QCS-4.1-02A"),), _QC, in_reg=False,
         reg_note="requisito presente solo nell'ultima edizione (V2.6.1), non in quella richiamata dal Regolamento (V2.5.1)"),
    Rule("E-05", _E, "QcCompliance obbligatorio; QcCClegislation vietato per i QC dell'UE", Modal.SHALL, _T,
         (_r("412-5", "QCS-5-01, Table 2, QCS-4.2.1-01, QCS-4.2.4-01"),), _QC, eidas="Allegato I (a)"),
    Rule("E-06", _E, "QcSSCD presente se la chiave è in QSCD, assente se la policy non è QCP-n-qscd o QCP-l-qscd",
         Modal.CONDITIONAL, _T,
         (_r("412-5", "Table 2"), _r("411-2", "GEN-6.6.1-03, GEN-6.6.1-04")), _QC, eidas="Allegato I (j)"),
    Rule("E-07", _E, "QcType con esattamente un OID tra esign, eseal e web", Modal.SHALL, _T,
         (_r("412-5", "§4.2.3, Table 2"),), _QC, eidas="Allegato I (a) / Allegato III (a)"),
    Rule("E-08", _E, "PDS: almeno un URL in inglese, uno per lingua, lingua a 2 lettere, schema https", Modal.SHALL, _T,
         (_r("412-5", "Table 2, QCS-4.3.4-01, QCS-4.3.4-03"),), _QC),
    Rule("E-09", _E, "PDS: struttura del documento secondo EN 319 411-1 Annex A", Modal.SHOULD, _T,
         (_r("412-5", "QCS-4.3.4-02"),), _QC),
    Rule("E-10", _E, "QcLimitValue: valuta ISO 4217 (preferita la forma alfabetica), importo ed esponente",
         Modal.SHALL, _T, (_r("412-5", "QCS-4.3.2-01, QCS-4.3.2-02"),), _QC),
    Rule("E-11", _E, "QcRetentionPeriod: numero intero di anni", Modal.MAY, _T,
         (_r("412-5", "§4.3.3"),), _QC),
    Rule("E-12", _E, "QcIdentMethod: un solo OID tra i quattro previsti", Modal.SHALL, _T,
         (_r("412-5", "QCS-4.3.5-01, QCS-4.3.5-02, Annex B"),), _QC),
    Rule("E-13", _E, "QcQSCDlegislation: codici paese non UE, non SEE e diversi da «EU»", Modal.SHALL_NOT, _T,
         (_r("412-5", "QCS-4.2.5-01"),), _QC),
    Rule("E-14", _E, "Nota: qcStatement-2 di RFC 3739 non è QcLimitValue (esi4-qcStatement-2)", Modal.NOTE, _T,
         (_r("412-1", "§5.1.1"), _r("412-5", "Annex B")), _QC),
    # --- F. Policy e coerenza ---
    Rule("F-01", _F, "Almeno una policy ETSI di EN 319 411-2 (QCP-n, QCP-l, QCP-n-qscd, QCP-l-qscd)",
         Modal.SHOULD, _T, (_r("412-2", "QCS-5.2-1"), _r("411-2", "GEN-6.6.1-05")), _QC),
    Rule("F-02", _F, "Coerenza tra policy e QCStatements (QcSSCD, QcType)", Modal.SHALL, _T,
         (_r("412-2", "QCS-5.2-2"), _r("411-2", "GEN-6.6.1-03, GEN-6.6.1-04"), _r("412-5", "Table 2")), _QC),
    Rule("F-03", _F, "Coerenza del profilo: i segnali sul tipo di soggetto non sono in conflitto",
         Modal.CONDITIONAL, _D, (_r("412-3", "LEG-4.1-1"), _r("412-2", "§4.2.4"), _r("412-5", "Table 2")), _EE),
)  # fmt: skip

_GROUP_ORDER = [g for g in Group]  # A, B, C... I, nell'ordine del documento


def _ordered() -> tuple[Rule, ...]:
    everything = (*_CORE, *GROUP_B, *GROUP_D, *GROUP_G, *GROUP_H, *GROUP_I)
    return tuple(sorted(everything, key=lambda r: _GROUP_ORDER.index(r.group)))  # stabile


CATALOG: tuple[Rule, ...] = _ordered()
CATALOG_BY_ID = {rule.check_id: rule for rule in CATALOG}
