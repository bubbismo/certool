import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from certool.core import der
from certool.core.asn1_dump import dump_der
from certool.core.details import certificate_asn1, csr_asn1
from certool.core.models import DetailNode, flatten_nodes
from certool.services.csr import inspect_csr_bytes
from certool.services.inspection import inspect_bytes


def seq(*parts: bytes) -> bytes:
    return der.encode_tlv(0x30, b"".join(parts))


def _short(label: str) -> str:
    """L'etichetta senza le informazioni di posizione."""
    return label.split("  [@")[0]


# --- posizioni nel lettore DER ---


def test_offset_e_intestazione() -> None:
    data = seq(der.encode_tlv(0x02, b"\x05"), der.encode_tlv(0x04, bytes(200)))
    root = der.parse_single(data)
    assert root is not None
    assert (root.offset, root.header_length) == (0, 3)  # lunghezza 207: due byte di lunghezza
    kids = der.parse_all(root.value, base=root.offset + root.header_length)
    assert kids is not None
    assert [(k.offset, k.header_length, len(k.value)) for k in kids] == [(3, 2, 1), (6, 3, 200)]


# --- modalità completa ---


def test_modalita_completa_mostra_posizioni_e_lunghezze() -> None:
    data = seq(der.encode_tlv(0x02, b"\x05"), der.encode_tlv(0x0C, b"ciao"))
    assert flatten_nodes(dump_der(data, full=True)) == [
        "SEQUENCE  [@0 hl=2 l=9]",
        "  INTEGER  [@2 hl=2 l=1]: 5",
        "  UTF8String  [@5 hl=2 l=4]: 'ciao'",
    ]


def test_modalita_compatta_non_cambia() -> None:
    data = seq(der.encode_tlv(0x02, b"\x05"))
    assert flatten_nodes(dump_der(data)) == ["SEQUENCE", "  INTEGER: 5"]


def test_modalita_completa_non_tronca_gli_esadecimali() -> None:
    blob = bytes([0xFF]) * 300
    compact = flatten_nodes(dump_der(der.encode_tlv(0x80, blob)))[0]
    full = flatten_nodes(dump_der(der.encode_tlv(0x80, blob), full=True))[0]
    assert "(300 byte)" in compact  # compatta: tagliata
    assert full.count("FF") == 300  # completa: tutti i byte
    assert "…" not in full


def test_modalita_completa_non_limita_profondita_ne_elementi() -> None:
    data = b"\x05\x00"
    for _ in range(40):
        data = seq(data)
    lines = flatten_nodes(dump_der(data, full=True))
    assert max(len(line) - len(line.lstrip()) for line in lines) == 2 * 40  # compatta: 12 livelli
    many = seq(*[der.encode_tlv(0x02, b"\x01")] * 2000)
    assert len(flatten_nodes(dump_der(many, full=True))) == 2001  # compatta: 401


def test_posizioni_dentro_octet_e_bit_string() -> None:
    inner = seq(der.encode_tlv(0x02, b"\x07"))  # 30 03 02 01 07
    data = seq(der.encode_tlv(0x04, inner), der.encode_tlv(0x03, b"\x00" + inner))
    lines = flatten_nodes(dump_der(data, full=True))
    assert [line.split(":")[0] for line in lines] == [
        "SEQUENCE  [@0 hl=2 l=15]",
        "  OCTET STRING  [@2 hl=2 l=5]",
        "    SEQUENCE  [@4 hl=2 l=3]",
        "      INTEGER  [@6 hl=2 l=1]",
        "  BIT STRING  [@9 hl=2 l=6]",
        "    SEQUENCE  [@12 hl=2 l=3]",  # dopo il byte dei bit inutilizzati
        "      INTEGER  [@14 hl=2 l=1]",
    ]


# --- certificato e CSR ---


def _cert(key: Any, signed_with_sha256: bool = True) -> x509.Certificate:
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Mario Rossi"),
        ]
    )
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x1234)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.test")]), critical=False)
        .sign(key, hashes.SHA256() if signed_with_sha256 else None)
    )


def _find(nodes: tuple[DetailNode, ...], fragment: str) -> list[DetailNode]:
    found = []
    for node in nodes:
        if fragment in node.label:
            found.append(node)
        found.extend(_find(node.children, fragment))
    return found


def test_certificato_struttura_e_nomi_dei_campi(rsa_key: rsa.RSAPrivateKey) -> None:
    cert = _cert(rsa_key)
    nodes = certificate_asn1(cert)
    assert len(nodes) == 1
    root = nodes[0]
    total = len(cert.public_bytes(serialization.Encoding.DER))
    assert root.label.endswith(f"[@0 hl=4 l={total - 4}]")
    assert [_short(c.label) for c in root.children] == [
        "SEQUENCE — tbsCertificate",
        "SEQUENCE — signatureAlgorithm",
        "BIT STRING — signatureValue",
    ]
    assert [_short(c.label) for c in root.children[0].children] == [
        "[0] — version",
        "INTEGER — serialNumber",
        "SEQUENCE — signature",
        "SEQUENCE — issuer",
        "SEQUENCE — validity",
        "SEQUENCE — subject",
        "SEQUENCE — subjectPublicKeyInfo",
        "[3] — extensions",
    ]


def test_estensioni_e_chiave_pubblica_annidate(rsa_key: rsa.RSAPrivateKey) -> None:
    root = certificate_asn1(_cert(rsa_key))[0]
    assert [_short(n.label) for n in _find((root,), " — extension ")] == [
        "SEQUENCE — extension basicConstraints (2.5.29.19)",
        "SEQUENCE — extension subjectAltName (2.5.29.17)",
    ]
    spki = _find((root,), "subjectPublicKeyInfo")[0]
    key_bits = spki.children[1]
    assert "subjectPublicKey" in key_bits.label
    # la chiave RSA dentro il BIT STRING è decodificata: modulo ed esponente, senza tagli
    modulus, exponent = key_bits.children[0].children
    assert modulus.value.split(" (")[0].count(":") == 256  # 257 byte (con lo zero iniziale)
    assert exponent.value == "65537"
    validity = _find((root,), "— validity")[0]
    assert [_short(c.label) for c in validity.children] == [
        "UTCTime — notBefore",
        "UTCTime — notAfter",
    ]


def test_valore_della_firma_completo(rsa_key: rsa.RSAPrivateKey) -> None:
    cert = _cert(rsa_key)
    signature = _find(certificate_asn1(cert), "signatureValue")[0]
    # il BIT STRING della firma: byte dei bit inutilizzati (00) più la firma, senza tagli
    assert signature.value.replace(":", "") == cert.signature.hex().upper()


def test_certificati_ec_ed25519() -> None:
    ec_cert = _cert(ec.generate_private_key(ec.SECP256R1()))
    ec_text = "\n".join(flatten_nodes(certificate_asn1(ec_cert)))
    assert "prime256v1" in ec_text or "secp256r1" in ec_text
    ed_cert = _cert(ed25519.Ed25519PrivateKey.generate(), signed_with_sha256=False)
    assert "tbsCertificate" in "\n".join(flatten_nodes(certificate_asn1(ed_cert)))


def test_csr_struttura(rsa_key: rsa.RSAPrivateKey) -> None:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "R")]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.test")]), critical=False)
        .sign(rsa_key, hashes.SHA256())
    )
    root = csr_asn1(csr)[0]
    assert [_short(c.label) for c in root.children] == [
        "SEQUENCE — certificationRequestInfo",
        "SEQUENCE — signatureAlgorithm",
        "BIT STRING — signature",
    ]
    assert [_short(c.label) for c in root.children[0].children] == [
        "INTEGER — version",
        "SEQUENCE — subject",
        "SEQUENCE — subjectPKInfo",
        "[0] — attributes",
    ]


# --- servizi ---


def test_i_servizi_forniscono_l_asn1(rsa_key: rsa.RSAPrivateKey) -> None:
    cert = _cert(rsa_key)
    result = inspect_bytes(cert.public_bytes(serialization.Encoding.PEM), "c.pem")
    assert len(result.asn1) == len(result.certificates) == 1
    assert result.asn1[0][0].label.startswith("SEQUENCE  [@0 hl=")
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "R")]))
        .sign(rsa_key, hashes.SHA256())
    )
    inspection = inspect_csr_bytes(csr.public_bytes(serialization.Encoding.PEM), "r.csr")
    assert inspection.asn1[0].label.startswith("SEQUENCE  [@0 hl=")


# --- confronto con OpenSSL ---


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl non disponibile")
def test_posizioni_uguali_a_openssl_asn1parse(rsa_key: rsa.RSAPrivateKey, tmp_path: Path) -> None:
    cert = _cert(rsa_key)
    path = tmp_path / "c.der"
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    out = subprocess.run(
        ["openssl", "asn1parse", "-inform", "DER", "-in", str(path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    expected = []
    for line in out.splitlines():
        match = re.match(r"\s*(\d+):d=\d+\s+hl=(\d+)\s+l=\s*(\d+)", line)
        assert match is not None, line
        expected.append((int(match.group(1)), int(match.group(2)), int(match.group(3))))

    def collect(nodes: tuple[DetailNode, ...]) -> set[tuple[int, int, int]]:
        found: set[tuple[int, int, int]] = set()
        for node in nodes:
            offset, hl, length = node.label.split("[@")[1].rstrip("]").split()
            found.add((int(offset), int(hl.split("=")[1]), int(length.split("=")[1])))
            found |= collect(node.children)
        return found

    ours = collect(dump_der(cert.public_bytes(serialization.Encoding.DER), full=True))
    # tutto ciò che mostra OpenSSL compare anche da noi, con le stesse posizioni
    # (noi in più entriamo negli OCTET STRING e BIT STRING che contengono altro DER)
    assert [e for e in expected if e not in ours] == []
