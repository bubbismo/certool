from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from certool.core.details import certificate_tree, hex_full
from certool.core.models import DetailNode, flatten_nodes


def _cert(key: Any, hash_alg: hashes.HashAlgorithm | None, *extensions: Any) -> x509.Certificate:
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Org Prova"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Mario Rossi"),
        ]
    )
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA Prova")])
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(0x1234ABCD)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
    )
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical)
    return builder.sign(key, hash_alg)


def _find(nodes: tuple[DetailNode, ...], label: str) -> DetailNode:
    return next(n for n in nodes if n.label == label)


def _child(node: DetailNode, label: str) -> DetailNode:
    return next(n for n in node.children if n.label == label)


def test_campi_di_base(rsa_key: rsa.RSAPrivateKey) -> None:
    tree = certificate_tree(_cert(rsa_key, hashes.SHA256()))
    assert [n.label for n in tree] == [
        "Versione",
        "Numero di serie",
        "Algoritmo di firma",
        "Emittente",
        "Validità",
        "Soggetto",
        "Chiave pubblica del soggetto",
        "Valore della firma",
        "Impronte del certificato",
    ]
    assert _find(tree, "Versione").value == "3 (v3)"
    serial = _find(tree, "Numero di serie")
    assert serial.value == "1234ABCD"
    assert serial.children[0].value == str(0x1234ABCD)
    algorithm = _find(tree, "Algoritmo di firma")
    assert algorithm.value == "sha256WithRSAEncryption (1.2.840.113549.1.1.11)"
    assert algorithm.children[0].value == "sha256"


def test_nomi_con_tutti_gli_attributi(rsa_key: rsa.RSAPrivateKey) -> None:
    tree = certificate_tree(_cert(rsa_key, hashes.SHA256()))
    subject = _find(tree, "Soggetto")
    assert subject.value == "CN=Mario Rossi,O=Org Prova,C=IT"
    assert [(c.label, c.value) for c in subject.children] == [
        ("countryName (2.5.4.6)", "IT"),
        ("organizationName (2.5.4.10)", "Org Prova"),
        ("commonName (2.5.4.3)", "Mario Rossi"),
    ]
    assert _find(tree, "Emittente").value == "CN=CA Prova"


def test_validita(rsa_key: rsa.RSAPrivateKey) -> None:
    validity = _find(certificate_tree(_cert(rsa_key, hashes.SHA256())), "Validità")
    assert [(c.label, c.value) for c in validity.children] == [
        ("Non prima del", "02/01/2026 03:04:05 UTC"),
        ("Non dopo il", "02/01/2027 03:04:05 UTC"),
    ]


def test_chiave_rsa_con_modulo_completo(rsa_key: rsa.RSAPrivateKey) -> None:
    key_node = _find(
        certificate_tree(_cert(rsa_key, hashes.SHA256())), "Chiave pubblica del soggetto"
    )
    numbers = rsa_key.public_key().public_numbers()
    assert _child(key_node, "Dimensione").value == "2048 bit"
    assert _child(key_node, "Esponente pubblico").value == "65537 (0x10001)"
    modulus = _child(key_node, "Modulo").value
    assert len(modulus.split(":")) == 256  # nessun troncamento
    assert int(modulus.replace(":", ""), 16) == numbers.n


def test_chiave_ec_con_punto() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    tree = certificate_tree(_cert(key, hashes.SHA256()))
    node = _find(tree, "Chiave pubblica del soggetto")
    assert _child(node, "Curva").value == "secp256r1"
    point = _child(node, "Punto pubblico (non compresso)").value.split(":")
    assert point[0] == "04"
    assert len(point) == 65
    assert _find(
        certificate_tree(_cert(key, hashes.SHA256())), "Algoritmo di firma"
    ).value.startswith("ecdsa-with-SHA256")


def test_chiave_ed25519_senza_hash() -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    tree = certificate_tree(_cert(key, None))
    assert (
        len(_child(_find(tree, "Chiave pubblica del soggetto"), "Chiave pubblica").value.split(":"))
        == 32
    )
    assert _find(tree, "Algoritmo di firma").children == ()


def test_firma_e_impronte(rsa_key: rsa.RSAPrivateKey) -> None:
    cert = _cert(rsa_key, hashes.SHA256())
    tree = certificate_tree(cert)
    signature = _find(tree, "Valore della firma")
    assert signature.value == hex_full(cert.signature)
    assert signature.children[0].value == "2048 bit"
    fingerprints = _find(tree, "Impronte del certificato")
    assert [c.label for c in fingerprints.children] == ["SHA-1", "SHA-256", "SHA-512"]
    assert fingerprints.children[1].value == cert.fingerprint(hashes.SHA256()).hex(":").upper()


def test_estensioni_nell_albero(rsa_key: rsa.RSAPrivateKey) -> None:
    unknown = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5"), b"\x04\x01\xff")
    cert = _cert(
        rsa_key,
        hashes.SHA256(),
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (x509.SubjectAlternativeName([x509.DNSName("a.test")]), False),
        (unknown, False),
    )
    extensions = _find(certificate_tree(cert), "Estensioni (3)")
    labels = [n.label for n in extensions.children]
    assert labels == ["basicConstraints [critica]", "subjectAltName", "1.2.3.4.5 [sconosciuta]"]
    san = extensions.children[1]
    assert san.children[0] == DetailNode("OID", "2.5.29.17")
    assert san.children[1].label == "DNS: a.test"
    assert extensions.children[2].children[-1] == DetailNode("DER (esadecimale)", "04:01:FF")


def test_certificato_senza_estensioni_non_ha_la_sezione(rsa_key: rsa.RSAPrivateKey) -> None:
    tree = certificate_tree(_cert(rsa_key, hashes.SHA256()))
    assert not any(n.label.startswith("Estensioni") for n in tree)


def test_testo_appiattito(rsa_key: rsa.RSAPrivateKey) -> None:
    lines = flatten_nodes(certificate_tree(_cert(rsa_key, hashes.SHA256())))
    assert lines[0] == "Versione: 3 (v3)"
    assert "  Decimale: 305441741" in lines
    assert any(line.startswith("  Modulo: ") for line in lines)  # figlio della chiave pubblica


def test_identificativi_univoci_assenti_non_creano_nodi(rsa_key: rsa.RSAPrivateKey) -> None:
    tree = certificate_tree(_cert(rsa_key, hashes.SHA256()))
    assert not any("univoco" in n.label for n in tree)
