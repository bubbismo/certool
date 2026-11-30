"""Gruppo I: ciò che non si può verificare dal solo certificato (docs/controlli-etsi.md, sezione I).

Sono voci sempre «non verificabili» (salvo la non applicabilità al profilo): servono perché il
rapporto dica esplicitamente cosa va riscontrato con evidenze esterne e dove.
"""

from certool.core.conformity import common as k
from certool.core.conformity import context as c
from certool.core.conformity.common import check
from certool.core.conformity.context import CertContext
from certool.core.conformity.model import Outcome, SubjectKind, Verdict

_TL = "la trusted list del QTSP (ETSI TS 119 612, non caricata nel progetto)"
_REGISTRY = "il registro ufficiale delle imprese o la trusted list del QTSP"
_LOG = "i log degli eventi di registrazione del TSP"
_CPS = "il CPS del TSP"


def _outcome(found: str, *needs: str) -> Outcome:
    return Outcome(Verdict.NOT_ASSESSABLE, found, needs=needs)


def _natural_only(ctx: CertContext) -> Outcome | None:
    if ctx.profile.subject is SubjectKind.NATURAL:
        return None
    return k.not_applicable("La verifica riguarda il soggetto persona fisica.")


@check("I-01")
def i01(ctx: CertContext) -> Outcome:
    return _outcome(
        "Che il numero di serie sia unico tra i certificati rilasciati dal TSP non si vede da un "
        "solo certificato.",
        "l'elenco dei numeri di serie emessi dal TSP",
        _CPS,
    )


@check("I-02")
def i02(ctx: CertContext) -> Outcome:
    if (gate := _natural_only(ctx)) is not None:
        return gate
    return _outcome(
        "Che il nome del soggetto sia unico nel contesto dell'emittente non si vede da un solo "
        "certificato.",
        "l'elenco dei soggetti dei certificati emessi dallo stesso emittente",
    )


@check("I-03")
def i03(ctx: CertContext) -> Outcome:
    return _outcome(
        "Denominazione registrata completa e paese di stabilimento (di emittente e, per le "
        "persone giuridiche, di soggetto) non si vedono dal certificato.",
        _REGISTRY,
        _TL,
    )


@check("I-04")
def i04(ctx: CertContext) -> Outcome:
    if (gate := _natural_only(ctx)) is not None:
        return gate
    return _outcome(
        "Che nome e cognome siano nella forma ufficiale del documento d'identità non si vede dal "
        "certificato.",
        "i dati di registrazione e il documento d'identità del soggetto",
    )


@check("I-05")
def i05(ctx: CertContext) -> Outcome:
    if (gate := _natural_only(ctx)) is not None:
        return gate
    return _outcome(
        "Se il nome abbia richiesto una traslitterazione (ICAO Doc 9303) e il motivo siano stati "
        "registrati non si vede dal certificato.",
        _LOG,
    )


@check("I-06")
def i06(ctx: CertContext) -> Outcome:
    return _outcome(
        "L'esistenza di un numero di registrazione appropriato per l'emittente non si vede dal "
        "certificato.",
        _REGISTRY,
        _TL,
    )


@check("I-07")
def i07(ctx: CertContext) -> Outcome:
    return _outcome(
        "Che la chiave privata risieda davvero in un dispositivo qualificato (QSCD) non si vede "
        "dal certificato: QcSSCD e la policy sono dichiarazioni del TSP.",
        "l'evidenza della certificazione del dispositivo (elenco dei QSCD della Commissione)",
        _CPS,
    )


@check("I-08")
def i08(ctx: CertContext) -> Outcome:
    if not ctx.qc.has(c.QC_IDENT_METHOD):
        return k.not_applicable("Il certificato non ha QcIdentMethod.")
    return _outcome(
        "Che il metodo di identificazione dichiarato in QcIdentMethod sia quello davvero usato "
        "non si vede dal certificato.",
        "i dati di registrazione del soggetto",
        _LOG,
    )
