"""Controlli dei gruppi D (revoca e AIA) e H (validity assured) di docs/controlli-etsi.md."""

from datetime import timedelta
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.x509.oid import AuthorityInformationAccessOID

from certool.core.conformity import common as k
from certool.core.conformity import context as c
from certool.core.conformity.common import check
from certool.core.conformity.context import CertContext
from certool.core.conformity.model import Basis, Outcome, Verdict

NULL_VALUE = b"\x05\x00"
MAX_SHORT_TERM = timedelta(hours=24)
_PROBE = "una verifica in rete (sonda opzionale, non ancora prevista nell'app)"


# --- lettura di AIA e punti di distribuzione ---


def _aia(ctx: CertContext) -> x509.AuthorityInformationAccess | None:
    ext = ctx.ext(c.OID_AIA)
    if ext is not None and isinstance(ext.value, x509.AuthorityInformationAccess):
        return ext.value
    return None


def _cdp(ctx: CertContext) -> x509.CRLDistributionPoints | None:
    ext = ctx.ext(c.OID_CRL_DP)
    if ext is not None and isinstance(ext.value, x509.CRLDistributionPoints):
        return ext.value
    return None


def _access_uris(ctx: CertContext, method: x509.ObjectIdentifier) -> list[str]:
    aia = _aia(ctx)
    if aia is None:
        return []
    return [
        d.access_location.value
        for d in aia
        if d.access_method == method
        and isinstance(d.access_location, x509.UniformResourceIdentifier)
    ]


def _access_count(ctx: CertContext, method: x509.ObjectIdentifier) -> int:
    aia = _aia(ctx)
    return 0 if aia is None else sum(1 for d in aia if d.access_method == method)


def _cdp_uris(ctx: CertContext) -> list[str]:
    cdp = _cdp(ctx)
    if cdp is None:
        return []
    uris = []
    for point in cdp:
        for name in point.full_name or []:
            if isinstance(name, x509.UniformResourceIdentifier):
                uris.append(name.value)
    return uris


def _http(uris: list[str]) -> list[str]:
    return [u for u in uris if urlsplit(u).scheme.lower() in ("http", "https")]


def _has_ocsp(ctx: CertContext) -> bool:
    return bool(_access_uris(ctx, AuthorityInformationAccessOID.OCSP))


def _has_cdp(ctx: CertContext) -> bool:
    return _cdp(ctx) is not None


def _validity(ctx: CertContext) -> timedelta:
    return ctx.cert.not_valid_after_utc - ctx.cert.not_valid_before_utc


def _hours(delta: timedelta) -> str:
    total = delta.total_seconds() / 3600
    return f"{total:.1f} ore".replace(".0 ore", " ore")


# --- D. Revoca e AIA ---


@check("D-01")
def d01(ctx: CertContext) -> Outcome:
    if _aia(ctx) is None:
        return k.failed("Estensione authorityInfoAccess (AIA) assente.")
    return k.passed("authorityInfoAccess (AIA) presente.")


@check("D-02")
def d02(ctx: CertContext) -> Outcome:
    if _aia(ctx) is None:
        return k.not_applicable("AIA assente (vedi D-01).")
    method = AuthorityInformationAccessOID.CA_ISSUERS
    count = _access_count(ctx, method)
    if count == 0:
        return k.failed("L'AIA non contiene id-ad-caIssuers (1.3.6.1.5.5.7.48.2).")
    uris = _access_uris(ctx, method)
    if not _http(uris):
        return k.failed(
            "id-ad-caIssuers presente ma nessuna location con schema http:// o https://.", *uris
        )
    return k.passed(f"id-ad-caIssuers con {len(_http(uris))} location http/https.", *uris)


@check("D-03")
def d03(ctx: CertContext) -> Outcome:
    if not ctx.config.ca_supports_ocsp:
        return k.not_applicable("La CA non offre l'OCSP (opzione di conformità).")
    if _aia(ctx) is None:
        return k.failed("La CA offre l'OCSP ma il certificato non ha l'AIA.")
    uris = _access_uris(ctx, AuthorityInformationAccessOID.OCSP)
    if not _access_count(ctx, AuthorityInformationAccessOID.OCSP):
        return k.failed("La CA offre l'OCSP ma l'AIA non contiene id-ad-ocsp (1.3.6.1.5.5.7.48.1).")
    if not _http(uris):
        return k.failed(
            "id-ad-ocsp presente ma nessuna location con schema http:// o https://.", *uris
        )
    return k.passed(f"id-ad-ocsp con {len(_http(uris))} location http/https.", *uris)


@check("D-04")
def d04(ctx: CertContext) -> Outcome:
    if not ctx.config.ca_supports_ocsp:
        return k.not_applicable("La CA non offre l'OCSP (opzione di conformità).")
    if not _has_ocsp(ctx):
        return k.not_applicable("Nessun indirizzo OCSP nel certificato (vedi D-03).")
    return k.unassessable(
        "Che il risponditore OCSP sia pubblico e accetti richieste non firmate e non autenticate "
        "si vede solo interrogandolo.",
        _PROBE,
    )


@check("D-05")
def d05(ctx: CertContext) -> Outcome:
    if not ctx.config.ca_supports_crl:
        return k.not_applicable("La CA non offre le CRL (opzione di conformità).")
    if not _has_cdp(ctx):
        return k.failed("La CA offre le CRL ma il certificato non ha cRLDistributionPoints.")
    return k.passed("cRLDistributionPoints presente.")


@check("D-06")
def d06(ctx: CertContext) -> Outcome:
    if not _has_cdp(ctx):
        return k.not_applicable("cRLDistributionPoints assente (vedi D-05).")
    uris = _cdp_uris(ctx)
    problems = []
    usable = [u for u in uris if urlsplit(u).scheme.lower() in ("http", "ldap")]
    if not usable:
        problems.append(
            "nessun riferimento con schema http:// o ldap:// (un CDP solo https:// non è "
            "conforme al testo)"
        )
    ext = ctx.ext(c.OID_CRL_DP)
    if ext is not None and ext.critical:
        problems.append("l'estensione è marcata critica")
    if problems:
        return k.failed("cRLDistributionPoints: " + "; ".join(problems) + ".", *uris)
    return Outcome(
        Verdict.PASS,
        f"cRLDistributionPoints con {len(usable)} riferimento/i http o ldap, non critica. "
        "Che almeno uno punti a una CRL pubblica si vede solo scaricandola.",
        tuple(uris),
        (_PROBE,),
    )


@check("D-07")
def d07(ctx: CertContext) -> Outcome:
    if ctx.validity_assured is not None:
        return k.not_applicable("Certificato con validity assured: valgono D-08 e H-05.")
    ocsp, cdp = _has_ocsp(ctx), _has_cdp(ctx)
    if not ocsp and not cdp:
        return k.failed(
            "Senza validity assured serve almeno un servizio di stato: il certificato non ha né "
            "il riferimento OCSP nell'AIA né cRLDistributionPoints."
        )
    parts = []
    if ocsp:
        parts.append("OCSP nell'AIA")
    if cdp:
        parts.append("cRLDistributionPoints")
    return k.passed("Informazioni sullo stato di revoca presenti: " + " e ".join(parts) + ".")


@check("D-08")
def d08(ctx: CertContext) -> Outcome:
    if ctx.validity_assured is None:
        return k.not_applicable("Il certificato non ha l'estensione validity assured.")
    if _has_ocsp(ctx) or _has_cdp(ctx):
        return k.not_applicable(
            "Il certificato ha riferimenti di revoca: noRevAvail non è richiesta."
        )
    ext = ctx.ext(c.OID_NO_REV_AVAIL)
    if ext is None:
        return k.failed(
            "Certificato validity assured senza CDP né OCSP: manca l'estensione No Revocation "
            "Available (2.5.29.56, RFC 9608)."
        )
    problems = []
    if ext.critical:
        problems.append("è marcata critica (RFC 9608 la vuole non critica)")
    value = ext.value.value if isinstance(ext.value, x509.UnrecognizedExtension) else NULL_VALUE
    if value != NULL_VALUE:
        problems.append("il valore non è NULL")
    if problems:
        return k.failed("No Revocation Available presente ma " + " e ".join(problems) + ".")
    return k.passed("No Revocation Available (2.5.29.56) presente, non critica, valore NULL.")


# --- H. Validity assured ---


@check("H-01")
def h01(ctx: CertContext) -> Outcome:
    if ctx.validity_assured is None:
        return k.not_applicable("Estensione validity assured (0.4.0.194121.2.1) assente.")
    if ctx.validity_assured != NULL_VALUE:
        return k.failed("L'estensione validity assured deve avere valore NULL (05 00).")
    return k.passed("Estensione validity assured presente con valore NULL.")


@check("H-02")
def h02(ctx: CertContext) -> Outcome:
    if ctx.validity_assured is None:
        return k.not_applicable("Estensione validity assured assente.")
    validity = _validity(ctx)
    limit = MAX_SHORT_TERM
    cps = ctx.config.cps_max_revocation_delay_hours
    if cps is not None:
        limit = min(limit, timedelta(hours=cps))
    if validity > limit:
        origin = "tetto di 24 ore" if cps is None else f"ritardo di revoca del CPS ({cps:g} ore)"
        return Outcome(
            Verdict.FAIL,
            f"Validità di {_hours(validity)}: supera il limite per un certificato short-term "
            f"({origin}). Il limite è derivato dalla definizione di short-term (EN 319 412-1 §3.1) "
            "e da REV-6.2.4-03A di EN 319 411-1.",
            basis=Basis.DERIVED,
        )
    found = f"Validità di {_hours(validity)}, entro il limite di {_hours(limit)}."
    if cps is None:
        return Outcome(
            Verdict.PASS,
            found + " Il confronto con il ritardo di revoca dichiarato nel CPS non è possibile.",
            needs=("il ritardo massimo di revoca dichiarato nel CPS",),
            basis=Basis.DERIVED,
        )
    return Outcome(Verdict.PASS, found, basis=Basis.DERIVED)


@check("H-03")
def h03(ctx: CertContext) -> Outcome:
    if ctx.validity_assured is None:
        return k.not_applicable("Estensione validity assured assente.")
    return k.informed(
        "Con validity assured, la presenza di CDP e OCSP e dell'estensione No Revocation "
        "Available è valutata da D-07 e D-08."
    )


@check("H-04")
def h04(ctx: CertContext) -> Outcome:
    if ctx.validity_assured is not None:
        return k.not_applicable("Estensione validity assured presente.")
    if _validity(ctx) > MAX_SHORT_TERM:
        return k.not_applicable(
            f"Validità di {_hours(_validity(ctx))}: non è un certificato short-term."
        )
    return k.informed(
        f"Validità di {_hours(_validity(ctx))} senza l'estensione validity assured: se il TSP lo "
        "qualifica come short-term validity-assured l'estensione deve esserci; verificare la "
        "qualifica nel CPS."
    )


@check("H-05")
def h05(ctx: CertContext) -> Outcome:
    if ctx.validity_assured is None:
        return k.not_applicable("Estensione validity assured assente.")
    validity = _validity(ctx)
    if validity > MAX_SHORT_TERM:
        return Outcome(
            Verdict.FAIL,
            f"L'estensione validity assured è in un certificato con validità di {_hours(validity)}, "
            "non short-term: non va usata (GEN-6.6.1-05; stesso esito di H-02).",
            basis=Basis.DERIVED,
        )
    if _has_ocsp(ctx) or _has_cdp(ctx):
        return Outcome(
            Verdict.WARN,
            "L'estensione validity assured è in un certificato con riferimenti di revoca: non va "
            "usata se il certificato è revocabile (GEN-6.6.1-04).",
            needs=("il CPS, per sapere se il certificato è revocabile",),
        )
    return k.passed(
        "Certificato short-term senza servizi di revoca con l'estensione validity assured: "
        "coerente con GEN-6.6.1-03."
    )
