"""Validazione del percorso di certificazione: costruzione, controlli per anello, errori."""

import ipaddress
import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from certool.core import pathval
from certool.core.pathval import PathStatus, Role, State, validate_path

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
PEM = serialization.Encoding.PEM
OPENSSL = shutil.which("openssl")


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@dataclass
class Node:
    key: object
    cert: x509.Certificate

    @property
    def name(self) -> x509.Name:
        return self.cert.subject


def name_of(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def issue(
    cn: str,
    issuer: Node | None = None,
    *,
    ca: bool = True,
    path_len: int | None = None,
    basic: bool = True,
    key_usage: str | None = "ca",
    key: object | None = None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    name_constraints: x509.NameConstraints | None = None,
    sans: list[x509.GeneralName] | None = None,
    subject: x509.Name | None = None,
    issuer_name: x509.Name | None = None,
    extra: list[tuple[x509.ExtensionType, bool]] | None = None,
    sign_hash: hashes.HashAlgorithm | None = None,
    signer_key: object | None = None,
) -> Node:
    """Emette un certificato: radice autofirmata se `issuer` manca."""
    key = key or _key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject or name_of(cn))
        .issuer_name(issuer_name or (issuer.name if issuer else (subject or name_of(cn))))
        .public_key(key.public_key())  # type: ignore[attr-defined]
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or NOW - timedelta(days=100))
        .not_valid_after(not_after or NOW + timedelta(days=300))
    )
    if basic:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=path_len), True)
    if key_usage == "ca":
        builder = builder.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), True
        )
    elif key_usage == "leaf":
        builder = builder.add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False), True
        )
    elif key_usage == "nocertsign":
        builder = builder.add_extension(
            x509.KeyUsage(True, False, False, False, False, False, True, False, False), True
        )
    if name_constraints is not None:
        builder = builder.add_extension(name_constraints, True)
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), False)
    for ext, critical in extra or []:
        builder = builder.add_extension(ext, critical)
    signing = signer_key or (issuer.key if issuer else key)
    cert = builder.sign(signing, sign_hash or hashes.SHA256())  # type: ignore[arg-type]
    return Node(key, cert)


def leaf(issuer: Node, cn: str = "foglia", **kw: object) -> Node:
    kw.setdefault("key_usage", "leaf")
    return issue(cn, issuer, ca=False, **kw)  # type: ignore[arg-type]


def pki() -> tuple[Node, Node, Node]:
    root = issue("Radice")
    inter = issue("Intermedia", root)
    return root, inter, leaf(inter)


def run(
    target: Node,
    candidates: list[Node],
    anchors: list[Node],
    at: datetime = NOW,
) -> pathval.PathReport:
    return validate_path(target.cert, [c.cert for c in candidates], [a.cert for a in anchors], at)


def states(report: pathval.PathReport, link: int) -> dict[str, State]:
    return {c.name: c.state for c in report.links[link].checks}


def failed_names(report: pathval.PathReport) -> list[str]:
    return [c.name for link in report.links for c in link.checks if c.state is State.FAILED]


# --- percorso valido ---


def test_percorso_valido_a_tre_livelli() -> None:
    root, inter, end = pki()
    report = run(end, [inter], [root])
    assert report.status is PathStatus.VALID and report.problems == ()
    assert [link.role for link in report.links] == [Role.LEAF, Role.INTERMEDIATE, Role.ANCHOR]
    assert [link.subject for link in report.links] == ["CN=foglia", "CN=Intermedia", "CN=Radice"]
    assert not any(link.failed for link in report.links)
    leaf_states = states(report, 0)
    assert leaf_states["Firma"] is State.OK and leaf_states["Nome dell'emittente"] is State.OK
    assert leaf_states["Validità alla data della verifica"] is State.OK
    inter_states = states(report, 1)
    assert inter_states["È una CA (basicConstraints)"] is State.OK
    assert inter_states["Uso della chiave (keyCertSign)"] is State.OK
    assert report.anchor is not None and report.anchor.role is Role.ANCHOR
    assert any("revoca" in note for note in report.notes)
    assert report.links[0].sha256.count(":") == 31 and report.links[0].serial_hex


def test_foglia_direttamente_sotto_la_radice() -> None:
    root = issue("Radice")
    report = run(leaf(root), [], [root])
    assert report.status is PathStatus.VALID and len(report.links) == 2


def test_i_candidati_inutili_non_disturbano() -> None:
    root, inter, end = pki()
    other = issue("Altra")
    report = run(end, [other, inter, issue("Ancora altra", other)], [root, other])
    assert report.status is PathStatus.VALID
    assert [link.subject for link in report.links] == ["CN=foglia", "CN=Intermedia", "CN=Radice"]


def test_il_certificato_puo_essere_esso_stesso_un_ancora() -> None:
    root = issue("Radice")
    report = run(root, [], [root])
    assert report.status is PathStatus.VALID and len(report.links) == 1
    assert report.links[0].role is Role.ANCHOR


# --- ancora di fiducia ---


def test_senza_ancore_nessun_percorso_e_mai_valido() -> None:
    root, inter, end = pki()
    report = run(end, [inter, root], [])
    assert report.status is PathStatus.NO_ANCHOR
    assert "autofirmata che non è tra le ancore" in report.problems[0]
    assert [link.role for link in report.links] == [Role.LEAF, Role.INTERMEDIATE, Role.INTERMEDIATE]


def test_manca_la_ca_intermedia() -> None:
    root, _, end = pki()
    report = run(end, [], [root])
    assert report.status is PathStatus.NO_ANCHOR
    assert "Manca il certificato dell'emittente «CN=Intermedia»" in report.problems[0]
    assert len(report.links) == 1


def test_un_ancora_con_lo_stesso_nome_ma_chiave_diversa_non_vale() -> None:
    root, inter, end = pki()
    impostor = issue("Radice")  # stesso nome, altra chiave
    report = run(end, [inter], [impostor])
    assert report.status is not PathStatus.VALID
    assert "Firma" in failed_names(report)


# --- firma ---


def test_firma_non_valida() -> None:
    root, inter, _ = pki()
    forged = leaf(inter, signer_key=_key(), issuer_name=inter.name)  # firmato con un'altra chiave
    report = run(forged, [inter], [root])
    assert report.status is PathStatus.INVALID
    assert states(report, 0)["Firma"] is State.FAILED
    assert "NON corrisponde" in report.problems[0]


def test_nome_dell_emittente_con_maiuscole_diverse_e_accettato() -> None:
    root, inter, _ = pki()
    end = leaf(inter, issuer_name=name_of("INTERMEDIA"))  # stessa CA, nome scritto in maiuscolo
    report = run(end, [inter], [root])
    assert report.status is PathStatus.VALID
    assert states(report, 0)["Firma"] is State.OK


# --- validità ---


def test_foglia_scaduta_e_non_ancora_valida() -> None:
    root, inter, _ = pki()
    expired = leaf(inter, not_after=NOW - timedelta(days=1))
    report = run(expired, [inter], [root])
    assert report.status is PathStatus.INVALID
    assert "scaduto il" in report.problems[0]
    future = leaf(inter, not_before=NOW + timedelta(days=5))
    assert "non ancora valido" in run(future, [inter], [root]).problems[0]


def test_la_data_della_verifica_decide() -> None:
    root, inter, end = pki()
    assert run(end, [inter], [root], NOW).status is PathStatus.VALID
    assert run(end, [inter], [root], NOW + timedelta(days=400)).status is PathStatus.INVALID
    assert run(end, [inter], [root], NOW - timedelta(days=200)).status is PathStatus.INVALID
    # estremi inclusi
    assert run(end, [inter], [root], end.cert.not_valid_after_utc).status is PathStatus.VALID


def test_intermedia_scaduta() -> None:
    root = issue("Radice")
    inter = issue("Intermedia", root, not_after=NOW - timedelta(days=3))
    report = run(leaf(inter), [inter], [root])
    assert report.status is PathStatus.INVALID
    assert states(report, 1)["Validità alla data della verifica"] is State.FAILED


def test_un_ancora_scaduta_e_un_avviso_non_un_errore() -> None:
    root = issue("Radice", not_after=NOW - timedelta(days=30))
    inter = issue("Intermedia", root, not_after=NOW + timedelta(days=100))
    report = run(leaf(inter, not_after=NOW + timedelta(days=50)), [inter], [root])
    assert report.status is PathStatus.VALID
    assert states(report, 2)["Validità alla data della verifica"] is State.WARNING
    assert "ancora di fiducia che hai scelto" in report.links[2].checks[1].detail


# --- basicConstraints, pathLen, keyUsage ---


def test_intermedia_che_non_e_una_ca() -> None:
    root = issue("Radice")
    not_ca = issue("Intermedia", root, ca=False, key_usage="ca")
    report = run(leaf(not_ca), [not_ca], [root])
    assert report.status is PathStatus.INVALID
    assert states(report, 1)["È una CA (basicConstraints)"] is State.FAILED


def test_intermedia_senza_basic_constraints() -> None:
    root = issue("Radice")
    bare = issue("Intermedia", root, basic=False)
    report = run(leaf(bare), [bare], [root])
    assert report.status is PathStatus.INVALID
    assert "basicConstraints assente" in report.problems[0]


def test_ancora_senza_basic_constraints_e_accettata_con_un_avviso() -> None:
    root = issue("Radice", basic=False, key_usage=None)
    report = run(leaf(root), [], [root])
    assert report.status is PathStatus.VALID
    assert states(report, 1)["È una CA (basicConstraints)"] is State.WARNING


def test_path_len_constraint() -> None:
    root = issue("Radice", path_len=0)
    inter = issue("Intermedia", root)
    report = run(leaf(inter), [inter], [root])
    assert report.status is PathStatus.INVALID
    assert states(report, 2)["Lunghezza del percorso (pathLenConstraint)"] is State.FAILED
    ok_root = issue("Radice 1", path_len=1)
    ok_inter = issue("Intermedia", ok_root)
    ok = run(leaf(ok_inter), [ok_inter], [ok_root])
    assert ok.status is PathStatus.VALID
    assert "limite 1, CA intermedie sotto di essa: 1" in ok.links[2].checks[-1].detail or any(
        "limite 1" in c.detail for c in ok.links[2].checks
    )


def test_path_len_non_conta_la_foglia_ne_le_autoemesse() -> None:
    root = issue("Radice", path_len=0)
    report = run(leaf(root), [], [root])  # nessuna intermedia: il limite 0 basta
    assert report.status is PathStatus.VALID
    # una CA autoemessa (stesso nome dell'emittente, chiave nuova) non conta come anello
    root1 = issue("Radice 1", path_len=1)
    inter = issue("Intermedia", root1)
    renewed = issue("Intermedia", inter, key=_key())  # soggetto = emittente: autoemessa
    assert pathval.self_issued(renewed.cert)
    ok = run(leaf(renewed), [renewed, inter], [root1])
    assert ok.status is PathStatus.VALID, ok.problems
    # senza l'esenzione le intermedie sarebbero due e il limite 1 sarebbe violato
    root0 = issue("Radice 0", path_len=0)
    inter0 = issue("Intermedia", root0)
    assert run(leaf(inter0), [inter0], [root0]).status is PathStatus.INVALID


def test_key_usage_senza_key_cert_sign() -> None:
    root = issue("Radice")
    inter = issue("Intermedia", root, key_usage="nocertsign")
    report = run(leaf(inter), [inter], [root])
    assert report.status is PathStatus.INVALID
    assert states(report, 1)["Uso della chiave (keyCertSign)"] is State.FAILED
    no_ku = issue("Intermedia", root, key_usage=None)
    ok = run(leaf(no_ku), [no_ku], [root])
    assert ok.status is PathStatus.VALID
    assert "Uso della chiave (keyCertSign)" not in states(ok, 1)


# --- name constraints ---


def _constraints(
    permitted: list[x509.GeneralName] | None = None, excluded: list[x509.GeneralName] | None = None
) -> x509.NameConstraints:
    return x509.NameConstraints(permitted, excluded)


def _with_constraints(
    constraints: x509.NameConstraints, sans: list[x509.GeneralName], subject: str = "foglia"
) -> pathval.PathReport:
    root = issue("Radice")
    inter = issue("Intermedia", root, name_constraints=constraints)
    return run(leaf(inter, subject, sans=sans), [inter], [root])


def test_name_constraints_dns() -> None:
    permitted = _constraints([x509.DNSName("example.com")])
    ok = _with_constraints(
        permitted, [x509.DNSName("www.example.com"), x509.DNSName("example.com")]
    )
    assert ok.status is PathStatus.VALID
    assert states(ok, 1)["Vincoli sui nomi (nameConstraints)"] is State.OK
    bad = _with_constraints(permitted, [x509.DNSName("evil.org")])
    assert bad.status is PathStatus.INVALID
    assert "evil.org non è in nessun sottoalbero ammesso" in bad.problems[0]
    assert (
        "notexample.com"
        in _with_constraints(permitted, [x509.DNSName("notexample.com")]).problems[0]
    )  # il confine è l'etichetta, non la stringa
    excluded = _constraints(excluded=[x509.DNSName("secret.example.com")])
    assert (
        "sottoalbero escluso"
        in _with_constraints(excluded, [x509.DNSName("a.secret.example.com")]).problems[0]
    )
    assert _with_constraints(excluded, [x509.DNSName("www.example.com")]).status is PathStatus.VALID


def test_name_constraints_dns_con_punto_iniziale_e_vincolo_vuoto() -> None:
    dotted = _constraints([x509.DNSName(".example.com")])
    assert _with_constraints(dotted, [x509.DNSName("a.example.com")]).status is PathStatus.VALID
    assert _with_constraints(dotted, [x509.DNSName("b.org")]).status is PathStatus.INVALID


def test_name_constraints_email() -> None:
    host = _constraints([x509.RFC822Name("example.com")])
    assert (
        _with_constraints(host, [x509.RFC822Name("mario@example.com")]).status is PathStatus.VALID
    )
    assert (
        _with_constraints(host, [x509.RFC822Name("mario@sub.example.com")]).status
        is PathStatus.INVALID
    )
    sub = _constraints([x509.RFC822Name(".example.com")])
    assert (
        _with_constraints(sub, [x509.RFC822Name("mario@sub.example.com")]).status
        is PathStatus.VALID
    )
    exact = _constraints([x509.RFC822Name("mario@example.com")])
    assert (
        _with_constraints(exact, [x509.RFC822Name("luigi@example.com")]).status
        is PathStatus.INVALID
    )


def test_name_constraints_uri_e_ip() -> None:
    uri = _constraints([x509.UniformResourceIdentifier("example.com")])
    ok = _with_constraints(uri, [x509.UniformResourceIdentifier("https://www.example.com/x")])
    assert ok.status is PathStatus.VALID
    bad = _with_constraints(uri, [x509.UniformResourceIdentifier("https://evil.org/")])
    assert bad.status is PathStatus.INVALID
    net = _constraints([x509.IPAddress(ipaddress.ip_network("10.0.0.0/8"))])
    assert (
        _with_constraints(net, [x509.IPAddress(ipaddress.ip_address("10.1.2.3"))]).status
        is PathStatus.VALID
    )
    assert (
        _with_constraints(net, [x509.IPAddress(ipaddress.ip_address("192.168.1.1"))]).status
        is PathStatus.INVALID
    )
    excluded = _constraints(excluded=[x509.IPAddress(ipaddress.ip_network("10.1.0.0/16"))])
    assert (
        _with_constraints(excluded, [x509.IPAddress(ipaddress.ip_address("10.1.2.3"))]).status
        is PathStatus.INVALID
    )


def test_name_constraints_directory_name() -> None:
    constraint = x509.DirectoryName(
        x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Esempio")])
    )
    permitted = _constraints([constraint])
    root = issue("Radice")
    inter = issue("Intermedia", root, name_constraints=permitted)
    inside = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Esempio"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Mario"),
        ]
    )
    outside = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Altro"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Mario"),
        ]
    )
    assert run(leaf(inter, subject=inside), [inter], [root]).status is PathStatus.VALID
    bad = run(leaf(inter, subject=outside), [inter], [root])
    assert (
        bad.status is PathStatus.INVALID
        and "non è in nessun sottoalbero ammesso" in bad.problems[0]
    )


def test_name_constraints_su_tipi_diversi_non_si_applicano() -> None:
    permitted = _constraints([x509.DNSName("example.com")])
    # un SAN e-mail non è confrontabile con un vincolo DNS: nessuna violazione
    ok = _with_constraints(permitted, [x509.RFC822Name("a@evil.org")])
    assert ok.status is PathStatus.VALID


# --- estensioni critiche e algoritmi ---


def test_estensione_critica_sconosciuta() -> None:
    root, inter, _ = pki()
    unknown = x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4.5.6.7"), b"\x05\x00")
    end = leaf(inter, extra=[(unknown, True)])
    report = run(end, [inter], [root])
    assert report.status is PathStatus.INVALID
    assert "1.2.3.4.5.6.7" in report.problems[0] and "RFC 5280 §4.2" in report.problems[0]
    harmless = leaf(inter, extra=[(unknown, False)])
    assert run(harmless, [inter], [root]).status is PathStatus.VALID


def test_estensioni_critiche_note_sono_trattate() -> None:
    root, inter, _ = pki()
    eku = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION])
    end = leaf(inter, extra=[(eku, True)], sans=[x509.DNSName("a.example.com")])
    assert run(end, [inter], [root]).status is PathStatus.VALID


def test_chiave_rsa_debole_nell_intermedia() -> None:
    root = issue("Radice")
    weak = issue("Intermedia", root, key=rsa.generate_private_key(65537, 1024))
    report = run(leaf(weak), [weak], [root])
    assert report.status is PathStatus.VALID  # un avviso, non un errore
    assert states(report, 1)["Algoritmi e chiave"] is State.WARNING
    assert "1024 bit" in report.links[1].checks[-1].detail or any(
        "1024 bit" in c.detail for c in report.links[1].checks
    )


def test_firma_sha1_e_un_avviso_e_la_radice_autofirmata_sha1_non_conta() -> None:
    root = issue("Radice", sign_hash=hashes.SHA1()) if _can_sign_sha1() else issue("Radice")
    inter = issue("Intermedia", root)
    report = run(leaf(inter), [inter], [root])
    assert report.status is PathStatus.VALID
    # per l'ancora si controlla la chiave, non la firma con cui si è autofirmata
    assert "firma con sha1" not in " ".join(c.detail for c in report.links[2].checks)


def _can_sign_sha1() -> bool:
    try:
        issue("prova", sign_hash=hashes.SHA1())
    except Exception:  # noqa: BLE001
        return False
    return True


def test_firma_sha1_di_una_intermedia_e_un_avviso() -> None:
    if not _can_sign_sha1():
        pytest.skip("la libreria non firma con SHA-1")
    root = issue("Radice")
    inter = issue("Intermedia", root, sign_hash=hashes.SHA1())
    report = run(leaf(inter), [inter], [root])
    assert report.status is PathStatus.VALID
    assert states(report, 1)["Algoritmi e chiave"] is State.WARNING


# --- percorsi alternativi, cicli, profondità ---


def test_cross_firma_sceglie_il_percorso_valido() -> None:
    root_a, root_b = issue("Radice A"), issue("Radice B")
    key = _key()
    via_a = issue("Intermedia", root_a, key=key)
    via_b = issue("Intermedia", root_b, key=key)  # stessa chiave e nome, altro emittente
    end = leaf(via_a)
    report = run(end, [via_b, via_a], [root_a])
    assert report.status is PathStatus.VALID and report.links[2].subject == "CN=Radice A"
    both = run(end, [via_a, via_b], [root_b, root_a])
    assert both.status is PathStatus.VALID
    only_b = run(end, [via_b, via_a], [root_b])  # stessa chiave: vale anche passando da B
    assert only_b.status is PathStatus.VALID and only_b.links[2].subject == "CN=Radice B"


def test_il_percorso_con_meno_errori_e_quello_mostrato() -> None:
    root = issue("Radice")
    expired = issue("Intermedia", root, not_after=NOW - timedelta(days=1), key=_key())
    report = run(leaf(expired), [expired], [root])
    assert report.status is PathStatus.INVALID
    assert len(failed_names(report)) == 1


def test_cicli_non_bloccano() -> None:
    k1, k2 = _key(), _key()
    a = issue("A", None, key=k1, subject=name_of("A"), issuer_name=name_of("B"), signer_key=k2)
    b = issue("B", None, key=k2, subject=name_of("B"), issuer_name=name_of("A"), signer_key=k1)
    end = leaf(a, "foglia")
    report = run(end, [a, b], [])
    assert report.status is PathStatus.NO_ANCHOR
    assert len(report.links) <= 3


def test_percorso_troppo_lungo() -> None:
    root = issue("Radice")
    chain = [root]
    for number in range(pathval.MAX_DEPTH + 2):
        chain.append(issue(f"CA {number}", chain[-1]))
    end = leaf(chain[-1])
    report = run(end, chain[1:], [root])
    assert report.status is not PathStatus.VALID


def test_percorso_al_limite_di_profondita_e_accettato() -> None:
    root = issue("Radice")
    chain = [root]
    for number in range(pathval.MAX_DEPTH - 3):
        chain.append(issue(f"CA {number}", chain[-1]))
    report = run(leaf(chain[-1]), chain[1:], [root])
    assert report.status is PathStatus.VALID


# --- note ---


def test_le_policy_non_elaborate_sono_dichiarate() -> None:
    root = issue("Radice")
    policies = x509.CertificatePolicies(
        [x509.PolicyInformation(ObjectIdentifier("2.5.29.32.0"), None)]
    )
    inter = issue("Intermedia", root, extra=[(policies, False)])
    report = run(leaf(inter), [inter], [root])
    assert any("non vengono elaborate" in note for note in report.notes)
    plain = run(*_plain())
    assert not any("non vengono elaborate" in note for note in plain.notes)
    assert any("stringprep" in note for note in plain.notes)


def _plain() -> tuple[Node, list[Node], list[Node]]:
    root, inter, end = pki()
    return end, [inter], [root]


# --- controllo incrociato con openssl ---


def _write(path: Path, node: Node) -> None:
    path.write_bytes(node.cert.public_bytes(PEM))


def _openssl_verify(tmp: Path, end: Node, inter: list[Node], root: Node, at: datetime) -> bool:
    _write(tmp / "end.pem", end)
    _write(tmp / "root.pem", root)
    (tmp / "inter.pem").write_bytes(b"".join(n.cert.public_bytes(PEM) for n in inter) or b"")
    args = ["verify", "-attime", str(int(at.timestamp())), "-CAfile", "root.pem"]
    if inter:
        args += ["-untrusted", "inter.pem"]
    args.append("end.pem")
    env = {**os.environ, "MSYS_NO_PATHCONV": "1"}
    done = subprocess.run(  # noqa: S603
        [OPENSSL or "openssl", *args], cwd=tmp, capture_output=True, text=True, env=env, check=False
    )
    return done.returncode == 0 and "OK" in done.stdout


@pytest.mark.skipif(OPENSSL is None, reason="openssl non disponibile")
def test_stesso_esito_di_openssl_verify(tmp_path: Path) -> None:
    root = issue("Radice", path_len=0)
    inter_ok = issue("Intermedia", root)  # viola il pathLen 0 della radice
    root2 = issue("Radice 2", path_len=1)
    inter2 = issue("Intermedia 2", root2)
    cases = [
        (leaf(inter2), [inter2], root2, NOW, True),
        (leaf(inter2), [inter2], root2, NOW + timedelta(days=500), False),  # scaduto
        (leaf(inter_ok), [inter_ok], root, NOW, False),  # pathLen violato
        (leaf(root2), [], root2, NOW, True),
        (leaf(inter2), [], root2, NOW, False),  # manca l'intermedia
        (
            leaf(issue("I", root2, ca=False, key_usage="ca")),
            [],
            root2,
            NOW,
            False,
        ),
    ]
    for end, inter, anchor, at, expected in cases:
        ours = validate_path(end.cert, [n.cert for n in inter], [anchor.cert], at).status
        assert (ours is PathStatus.VALID) is expected
        assert _openssl_verify(tmp_path, end, inter, anchor, at) is expected
