"""Validazione del percorso di certificazione (RFC 5280 §6), offline.

Controlla, lungo il percorso dal certificato finale a un'ancora di fiducia scelta dall'utente:
firma, nome dell'emittente, validità a una data, basicConstraints e pathLenConstraint, keyUsage,
name constraints, estensioni critiche che non si sanno trattare, algoritmi e chiavi deboli.

Non è la validazione completa della RFC: non elabora l'albero delle policy (certificatePolicies,
policyMappings, policyConstraints, inhibitAnyPolicy) né la revoca. Lo dice nel rapporto.
Nessuna rete, nessuna fiducia implicita: le uniche ancore sono quelle date a `validate_path`.
"""

import ipaddress
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from certool.core.oids import oid_text
from certool.core.safe_extensions import certificate_extensions

MAX_DEPTH = 10  # lunghezza massima di un percorso, ancora compresa
MAX_PATHS = 200  # percorsi alternativi provati al massimo (certificati con cross-firme)
MIN_RSA_BITS = 2048

# Estensioni critiche che questo strumento sa trattare (RFC 5280 §4.2: una critica sconosciuta
# rende il certificato da rifiutare). Quelle del trattamento delle policy sono riconosciute ma
# non elaborate: vedi `PathReport.notes`.
HANDLED_CRITICAL = {
    "2.5.29.15",  # keyUsage
    "2.5.29.19",  # basicConstraints
    "2.5.29.30",  # nameConstraints
    "2.5.29.17",  # subjectAltName
    "2.5.29.37",  # extendedKeyUsage
    "2.5.29.32",  # certificatePolicies
    "2.5.29.33",  # policyMappings
    "2.5.29.36",  # policyConstraints
    "2.5.29.54",  # inhibitAnyPolicy
    "2.5.29.14",  # subjectKeyIdentifier
    "2.5.29.35",  # authorityKeyIdentifier
    "2.5.29.18",  # issuerAltName
    "2.5.29.31",  # cRLDistributionPoints
    "2.5.29.46",  # freshestCRL
    "1.3.6.1.5.5.7.1.1",  # authorityInfoAccess
}
POLICY_EXTENSIONS = {"2.5.29.32", "2.5.29.33", "2.5.29.36", "2.5.29.54"}
WEAK_HASHES = {"md5": "non è più sicuro", "sha1": "è deprecato"}


class PathStatus(Enum):
    VALID = "percorso valido"
    INVALID = "percorso NON valido"
    NO_ANCHOR = "nessuna ancora di fiducia raggiunta"


class State(Enum):
    OK = "ok"
    FAILED = "non riuscito"
    WARNING = "avviso"
    INFO = "informazione"


class Role(Enum):
    LEAF = "certificato finale"
    INTERMEDIATE = "CA intermedia"
    ANCHOR = "ancora di fiducia"


@dataclass(frozen=True)
class PathCheck:
    name: str
    state: State
    detail: str = ""


@dataclass(frozen=True)
class PathLink:
    """Un certificato del percorso con i controlli che lo riguardano."""

    role: Role
    subject: str
    issuer: str
    serial_hex: str
    sha256: str
    not_before: datetime
    not_after: datetime
    checks: tuple[PathCheck, ...] = ()
    der: bytes = b""  # il certificato (dato pubblico), per i controlli che ne hanno bisogno

    @property
    def failed(self) -> bool:
        return any(c.state is State.FAILED for c in self.checks)


@dataclass(frozen=True)
class PathReport:
    status: PathStatus
    validation_time: datetime
    links: tuple[PathLink, ...]
    problems: tuple[str, ...] = ()  # i motivi dell'esito negativo, in una frase ciascuno
    notes: tuple[str, ...] = field(default_factory=tuple)  # ciò che non è stato valutato

    @property
    def anchor(self) -> PathLink | None:
        return self.links[-1] if self.links and self.links[-1].role is Role.ANCHOR else None


# --- nomi ---


def _normalized(name: x509.Name) -> tuple[tuple[str, str], ...]:
    """Il nome in forma confrontabile: OID e valori senza maiuscole né spazi doppi."""
    return tuple((a.oid.dotted_string, " ".join(str(a.value).split()).casefold()) for a in name)


def same_name(a: x509.Name, b: x509.Name) -> bool:
    return bool(a == b or _normalized(a) == _normalized(b))


def self_issued(cert: x509.Certificate) -> bool:
    return same_name(cert.subject, cert.issuer)


# --- firma ---


def signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    """La firma di `cert` si verifica con la chiave di `issuer`."""
    try:
        cert.verify_directly_issued_by(issuer)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        pass
    else:
        return True
    # verify_directly_issued_by confronta i nomi alla lettera: se differiscono solo per
    # maiuscole o spazi si verifica direttamente la firma con la chiave dell'emittente
    try:
        return _verify_with_key(cert, issuer)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False


def _verify_with_key(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding

    key = issuer.public_key()
    signature, tbs = cert.signature, cert.tbs_certificate_bytes
    hash_algorithm = cert.signature_hash_algorithm
    if isinstance(key, rsa.RSAPublicKey) and hash_algorithm is not None:
        params = cert.signature_algorithm_parameters
        if isinstance(params, padding.AsymmetricPadding):
            key.verify(signature, tbs, params, hash_algorithm)
        else:
            key.verify(signature, tbs, padding.PKCS1v15(), hash_algorithm)
    elif isinstance(key, ec.EllipticCurvePublicKey) and hash_algorithm is not None:
        key.verify(signature, tbs, ec.ECDSA(hash_algorithm))
    elif isinstance(key, dsa.DSAPublicKey) and hash_algorithm is not None:
        key.verify(signature, tbs, hash_algorithm)
    elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
        key.verify(signature, tbs)
    else:
        return False
    return True


# --- name constraints (RFC 5280 §4.2.1.10) ---


def _dns_matches(constraint: str, name: str) -> bool:
    c = constraint.lower().lstrip(".")
    n = name.lower().rstrip(".")
    if not c:
        return True  # vincolo vuoto: tutti i nomi
    return n == c or n.endswith("." + c)


def _email_matches(constraint: str, mailbox: str) -> bool:
    c, m = constraint.lower(), mailbox.lower()
    if "@" in c:
        return m == c
    if c.startswith("."):
        host = m.rpartition("@")[2]
        return host.endswith(c)
    return m.rpartition("@")[2] == c


def _uri_host(uri: str) -> str:
    from urllib.parse import urlsplit

    return urlsplit(uri).hostname or ""


def _dn_matches(constraint: x509.Name, name: x509.Name) -> bool:
    """Il nome comincia con le stesse RDN del vincolo (RFC 5280: sottoalbero di directory)."""
    c, n = list(constraint.rdns), list(name.rdns)
    if len(c) > len(n):
        return False
    return all(
        _normalized(x509.Name([a])) == _normalized(x509.Name([b]))
        for a, b in zip(c, n, strict=False)
    )


def _in_subtree(constraint: x509.GeneralName, name: x509.GeneralName) -> bool | None:
    """True/False se `name` sta o no nel sottoalbero; None se i tipi non sono confrontabili."""
    if isinstance(constraint, x509.DNSName) and isinstance(name, x509.DNSName):
        return _dns_matches(constraint.value, name.value)
    if isinstance(constraint, x509.RFC822Name) and isinstance(name, x509.RFC822Name):
        return _email_matches(constraint.value, name.value)
    if isinstance(constraint, x509.UniformResourceIdentifier) and isinstance(
        name, x509.UniformResourceIdentifier
    ):
        return _dns_matches(constraint.value, _uri_host(name.value))
    if isinstance(constraint, x509.DirectoryName) and isinstance(name, x509.DirectoryName):
        return _dn_matches(constraint.value, name.value)
    if isinstance(constraint, x509.IPAddress) and isinstance(name, x509.IPAddress):
        network, address = constraint.value, name.value
        if isinstance(network, ipaddress.IPv4Network | ipaddress.IPv6Network):
            if isinstance(address, ipaddress.IPv4Network | ipaddress.IPv6Network):
                address = address.network_address
            return address.version == network.version and address in network
        return None
    return None


def _names_of(cert: x509.Certificate) -> list[x509.GeneralName]:
    """I nomi da confrontare con i vincoli: soggetto, SAN ed e-mail nel soggetto."""
    names: list[x509.GeneralName] = []
    if len(cert.subject) > 0:
        names.append(x509.DirectoryName(cert.subject))
    for attr in cert.subject.get_attributes_for_oid(x509.oid.NameOID.EMAIL_ADDRESS):
        names.append(x509.RFC822Name(str(attr.value)))
    try:
        san = (
            certificate_extensions(cert).get_extension_for_class(x509.SubjectAlternativeName).value
        )
    except (x509.ExtensionNotFound, ValueError):
        return names
    names.extend(san)
    return names


def _describe(name: x509.GeneralName) -> str:
    value = name.value
    if isinstance(value, x509.Name):
        return value.rfc4514_string()
    return str(value)


def name_constraint_violation(
    constraints: x509.NameConstraints, cert: x509.Certificate
) -> str | None:
    """Il primo nome di `cert` che viola i vincoli, descritto, oppure None."""
    for name in _names_of(cert):
        excluded = constraints.excluded_subtrees or []
        if any(_in_subtree(c, name) is True for c in excluded):
            return f"{_describe(name)} è in un sottoalbero escluso"
        permitted = constraints.permitted_subtrees
        if permitted:
            comparable = [r for c in permitted if (r := _in_subtree(c, name)) is not None]
            if comparable and not any(comparable):
                return f"{_describe(name)} non è in nessun sottoalbero ammesso"
    return None


# --- controlli per certificato ---


def _ext(cert: x509.Certificate, extension_type: type[x509.ExtensionType]):  # type: ignore[no-untyped-def]
    try:
        return certificate_extensions(cert).get_extension_for_class(extension_type)
    except (x509.ExtensionNotFound, ValueError):
        return None


def _day(moment: datetime) -> str:
    return f"{moment:%d/%m/%Y %H:%M} UTC"


def _validity_check(cert: x509.Certificate, at: datetime, *, anchor: bool) -> PathCheck:
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    name = "Validità alla data della verifica"
    if start <= at <= end:
        return PathCheck(name, State.OK, f"valido dal {_day(start)} al {_day(end)}")
    reason = (
        f"non ancora valido (inizia il {_day(start)})" if at < start else f"scaduto il {_day(end)}"
    )
    if anchor:  # un'ancora scelta dall'utente non è esclusa dal percorso solo perché scaduta
        return PathCheck(name, State.WARNING, reason + ": è l'ancora di fiducia che hai scelto")
    return PathCheck(name, State.FAILED, reason)


def _critical_check(cert: x509.Certificate) -> PathCheck:
    name = "Estensioni critiche"
    try:
        unknown = [
            e.oid.dotted_string
            for e in certificate_extensions(cert)
            if e.critical and e.oid.dotted_string not in HANDLED_CRITICAL
        ]
    except ValueError:
        return PathCheck(name, State.FAILED, "le estensioni del certificato non sono leggibili")
    if unknown:
        return PathCheck(
            name,
            State.FAILED,
            "estensione critica che non si sa trattare (RFC 5280 §4.2): "
            + ", ".join(oid_text(o) for o in unknown),
        )
    return PathCheck(name, State.OK, "nessuna estensione critica sconosciuta")


def _algorithm_check(cert: x509.Certificate, *, signature: bool = True) -> PathCheck:
    name = "Algoritmi e chiave"
    problems: list[tuple[State, str]] = []
    try:
        hash_algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        hash_algorithm = None
    if (
        signature
        and isinstance(hash_algorithm, hashes.HashAlgorithm)
        and hash_algorithm.name in WEAK_HASHES
    ):
        state = State.FAILED if hash_algorithm.name == "md5" else State.WARNING
        problems.append(
            (state, f"firma con {hash_algorithm.name}: {WEAK_HASHES[hash_algorithm.name]}")
        )
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return PathCheck(name, State.WARNING, "chiave pubblica di un tipo non riconosciuto")
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < MIN_RSA_BITS:
        state = State.FAILED if key.key_size < 1024 else State.WARNING
        problems.append((state, f"chiave RSA di {key.key_size} bit (sotto {MIN_RSA_BITS})"))
    if not problems:
        return PathCheck(name, State.OK, "firma e chiave non deboli")
    worst = State.FAILED if any(s is State.FAILED for s, _ in problems) else State.WARNING
    return PathCheck(name, worst, "; ".join(t for _, t in problems))


def _ca_checks(
    cert: x509.Certificate, below: list[x509.Certificate], *, anchor: bool
) -> list[PathCheck]:
    """I controlli sul certificato in quanto CA; `below` sono i certificati sotto di esso."""
    checks: list[PathCheck] = []
    basic = _ext(cert, x509.BasicConstraints)
    if basic is None:
        if anchor:
            checks.append(
                PathCheck(
                    "È una CA (basicConstraints)",
                    State.WARNING,
                    "basicConstraints assente: accettato solo perché è l'ancora scelta",
                )
            )
        else:
            checks.append(
                PathCheck(
                    "È una CA (basicConstraints)",
                    State.FAILED,
                    "basicConstraints assente: non può emettere certificati (RFC 5280 §6.1.4)",
                )
            )
    elif not basic.value.ca:
        checks.append(
            PathCheck("È una CA (basicConstraints)", State.FAILED, "cA = FALSE: non è una CA")
        )
    else:
        checks.append(PathCheck("È una CA (basicConstraints)", State.OK, "cA = TRUE"))
        limit = basic.value.path_length
        if limit is not None:
            # certificati non autoemessi tra questa CA e il certificato finale (questo escluso)
            count = sum(1 for c in below[1:] if not self_issued(c))
            state = State.OK if count <= limit else State.FAILED
            checks.append(
                PathCheck(
                    "Lunghezza del percorso (pathLenConstraint)",
                    state,
                    f"limite {limit}, CA intermedie sotto di essa: {count}",
                )
            )
    usage = _ext(cert, x509.KeyUsage)
    if usage is not None:
        ok = usage.value.key_cert_sign
        checks.append(
            PathCheck(
                "Uso della chiave (keyCertSign)",
                State.OK if ok else State.FAILED,
                "keyCertSign presente" if ok else "keyUsage non include keyCertSign",
            )
        )
    constraints = _ext(cert, x509.NameConstraints)
    if constraints is not None:
        violation = None
        for index, lower in enumerate(below):
            if index > 0 and self_issued(lower):
                continue  # RFC 5280 §6.1.3: non si applicano ai certificati autoemessi intermedi
            violation = name_constraint_violation(constraints.value, lower)
            if violation:
                violation = f"{lower.subject.rfc4514_string() or 'soggetto vuoto'}: {violation}"
                break
        checks.append(
            PathCheck(
                "Vincoli sui nomi (nameConstraints)",
                State.FAILED if violation else State.OK,
                violation or "tutti i nomi più in basso rispettano i vincoli",
            )
        )
    return checks


# --- costruzione e valutazione dei percorsi ---


def _same_cert(a: x509.Certificate, b: x509.Certificate) -> bool:
    return a.fingerprint(hashes.SHA256()) == b.fingerprint(hashes.SHA256())


def _issuer_candidates(
    cert: x509.Certificate, pool: list[x509.Certificate]
) -> list[x509.Certificate]:
    """I certificati del `pool` col nome dell'emittente di `cert`, prima quelli con firma valida."""
    named = [c for c in pool if same_name(c.subject, cert.issuer)]
    named.sort(key=lambda c: 0 if signed_by(cert, c) else 1)
    return named


def _paths(
    target: x509.Certificate,
    candidates: list[x509.Certificate],
    anchors: list[x509.Certificate],
) -> Iterator[list[x509.Certificate]]:
    """Percorsi [finale, ..., ancora] fino a un'ancora, con un limite di profondità e numero."""
    produced = 0

    def walk(chain: list[x509.Certificate]) -> Iterator[list[x509.Certificate]]:
        nonlocal produced
        if produced >= MAX_PATHS or len(chain) > MAX_DEPTH:
            return
        current = chain[-1]
        for anchor in _issuer_candidates(current, anchors):
            if any(_same_cert(anchor, c) for c in chain):
                continue
            produced += 1
            yield [*chain, anchor]
        for issuer in _issuer_candidates(current, candidates):
            if any(_same_cert(issuer, c) for c in chain):
                continue  # niente cicli
            yield from walk([*chain, issuer])

    yield from walk([target])


def _links(chain: list[x509.Certificate], at: datetime) -> tuple[PathLink, ...]:
    """Valuta un percorso: l'ultimo certificato è l'ancora di fiducia."""
    links = []
    last = len(chain) - 1
    for index, cert in enumerate(chain):
        is_anchor = index == last
        role = Role.ANCHOR if is_anchor else (Role.LEAF if index == 0 else Role.INTERMEDIATE)
        checks: list[PathCheck] = []
        if not is_anchor:
            issuer = chain[index + 1]
            checks.append(
                PathCheck(
                    "Nome dell'emittente",
                    State.OK,
                    "coincide col soggetto del certificato successivo",
                )
                if same_name(cert.issuer, issuer.subject)
                else PathCheck(
                    "Nome dell'emittente",
                    State.FAILED,
                    "diverso dal soggetto del certificato successivo",
                )
            )
            valid = signed_by(cert, issuer)
            checks.append(
                PathCheck("Firma", State.OK, "verificata con la chiave del certificato successivo")
                if valid
                else PathCheck(
                    "Firma", State.FAILED, "NON corrisponde alla chiave del certificato successivo"
                )
            )
        else:
            checks.append(
                PathCheck(
                    "Ancora di fiducia",
                    State.INFO,
                    "scelta dall'utente" + (" (autofirmata)" if self_issued(cert) else ""),
                )
            )
        checks.append(_validity_check(cert, at, anchor=is_anchor))
        if not is_anchor:
            checks.append(_critical_check(cert))
            checks.append(_algorithm_check(cert))
        elif index > 0:  # di un'ancora conta la chiave, non la firma con cui è autofirmata
            checks.append(_algorithm_check(cert, signature=False))
        if index > 0:  # intermedie e ancora agiscono come CA per quanto sta sotto di loro
            checks.extend(_ca_checks(cert, chain[:index], anchor=is_anchor))
        links.append(
            PathLink(
                role=role,
                subject=cert.subject.rfc4514_string(),
                issuer=cert.issuer.rfc4514_string(),
                serial_hex=f"{cert.serial_number:X}",
                sha256=":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256())),
                not_before=cert.not_valid_before_utc,
                not_after=cert.not_valid_after_utc,
                checks=tuple(checks),
                der=certificate_der(cert),
            )
        )
    return tuple(links)


def _failures(links: tuple[PathLink, ...]) -> int:
    return sum(1 for link in links for c in link.checks if c.state is State.FAILED)


def _problems(links: tuple[PathLink, ...]) -> tuple[str, ...]:
    result = []
    for link in links:
        for c in link.checks:
            if c.state is State.FAILED:
                result.append(f"{link.subject or 'soggetto vuoto'}: {c.name}: {c.detail}")
    return tuple(result)


def _notes(links: tuple[PathLink, ...], chain: list[x509.Certificate]) -> tuple[str, ...]:
    notes = [
        "La revoca non è stata controllata (CRL e OCSP sono una verifica a parte).",
    ]
    if any(
        e.oid.dotted_string in POLICY_EXTENSIONS for cert in chain for e in _safe_extensions(cert)
    ):
        notes.append(
            "Il percorso contiene estensioni sulle policy (certificatePolicies, policyMappings, "
            "policyConstraints, inhibitAnyPolicy): non vengono elaborate, quindi la validazione "
            "delle policy (RFC 5280 §6.1) non è stata eseguita."
        )
    notes.append(
        "I nomi si confrontano ignorando maiuscole e spazi doppi, ma non con l'intera "
        "normalizzazione della RFC 5280 (stringprep)."
    )
    return tuple(notes)


def _safe_extensions(cert: x509.Certificate) -> list[x509.Extension[x509.ExtensionType]]:
    try:
        return list(certificate_extensions(cert))
    except ValueError:
        return []


def _best_partial(
    target: x509.Certificate, candidates: list[x509.Certificate]
) -> list[x509.Certificate]:
    """Il tratto più lungo di percorso senza ancora, per mostrare dove si interrompe."""
    chain = [target]
    while len(chain) <= MAX_DEPTH and not self_issued(chain[-1]):
        options = [
            c
            for c in _issuer_candidates(chain[-1], candidates)
            if not any(_same_cert(c, x) for x in chain)
        ]
        if not options:
            break
        chain.append(options[0])
    return chain


def validate_path(
    target: x509.Certificate,
    candidates: list[x509.Certificate],
    anchors: list[x509.Certificate],
    at: datetime | None = None,
) -> PathReport:
    """Valida il percorso di `target` fino a una delle `anchors`, alla data `at` (ora, se manca).

    `candidates` sono i certificati intermedi disponibili (anche inutili: si scelgono da soli).
    """
    at = at or datetime.now(UTC)
    # il certificato stesso può essere un'ancora scelta dall'utente
    for anchor in anchors:
        if _same_cert(anchor, target):
            links = _links([target], at)
            status = PathStatus.INVALID if _failures(links) else PathStatus.VALID
            return PathReport(status, at, links, _problems(links), _notes(links, [target]))
    best: tuple[int, list[x509.Certificate], tuple[PathLink, ...]] | None = None
    for chain in _paths(target, candidates, anchors):
        links = _links(chain, at)
        failures = _failures(links)
        if failures == 0:
            return PathReport(PathStatus.VALID, at, links, (), _notes(links, chain))
        if best is None or failures < best[0]:
            best = (failures, chain, links)
    if best is not None:
        _, chain, links = best
        return PathReport(PathStatus.INVALID, at, links, _problems(links), _notes(links, chain))
    partial = _best_partial(target, candidates)
    links = _partial_links(partial, at)
    reason = (
        f"Manca il certificato dell'emittente «{partial[-1].issuer.rfc4514_string()}»: "
        "serve la CA intermedia o l'ancora di fiducia."
        if not self_issued(partial[-1])
        else "Il percorso arriva a una radice autofirmata che non è tra le ancore scelte."
    )
    return PathReport(PathStatus.NO_ANCHOR, at, links, (reason,), _notes(links, partial))


def _partial_links(chain: list[x509.Certificate], at: datetime) -> tuple[PathLink, ...]:
    """Il percorso senza ancora: ogni certificato è giudicato per quanto si può."""
    links = []
    for index, cert in enumerate(chain):
        checks: list[PathCheck] = []
        if index < len(chain) - 1:
            valid = signed_by(cert, chain[index + 1])
            checks.append(
                PathCheck("Firma", State.OK, "verificata con la chiave del certificato successivo")
                if valid
                else PathCheck(
                    "Firma", State.FAILED, "NON corrisponde alla chiave del certificato successivo"
                )
            )
        checks.append(_validity_check(cert, at, anchor=False))
        checks.append(_critical_check(cert))
        checks.append(_algorithm_check(cert))
        links.append(
            PathLink(
                role=Role.LEAF if index == 0 else Role.INTERMEDIATE,
                subject=cert.subject.rfc4514_string(),
                issuer=cert.issuer.rfc4514_string(),
                serial_hex=f"{cert.serial_number:X}",
                sha256=":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256())),
                not_before=cert.not_valid_before_utc,
                not_after=cert.not_valid_after_utc,
                checks=tuple(checks),
                der=certificate_der(cert),
            )
        )
    return tuple(links)


def certificate_der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)
