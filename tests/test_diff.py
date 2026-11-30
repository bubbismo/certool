"""Confronto campo per campo: nucleo, servizio e finestra."""

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from certool.core.details import certificate_tree  # noqa: E402
from certool.core.diff import (  # noqa: E402
    DiffNode,
    DiffStatus,
    compare_trees,
    count_differences,
    filter_differences,
    render_diff_text,
)
from certool.core.models import DetailNode  # noqa: E402
from certool.services.comparison import (  # noqa: E402
    compare,
    comparison_text,
    load_source,
    save_comparison,
    source_from_inspection,
)
from certool.services.errors import Pkcs12PasswordRequiredError  # noqa: E402
from certool.services.inspection import inspect_file  # noqa: E402
from certool.ui.compare_flow import CompareDialog, ComparisonView  # noqa: E402

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _cert(
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    *,
    cn: str = "Mario Rossi",
    serial: int = 1000,
    days: int = 365,
    sans: tuple[str, ...] = ("a.example", "b.example"),
    critical_ku: bool = True,
    extra: bool = False,
    reverse_extensions: bool = False,
) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOW)
        .not_valid_after(NOW + timedelta(days=days))
    )
    exts: list[tuple[x509.ExtensionType, bool]] = [
        (x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False),
        (
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical_ku,
        ),
    ]
    if extra:
        exts.append((x509.BasicConstraints(ca=False, path_length=None), True))
    if reverse_extensions:
        exts.reverse()
    for ext, critical in exts:
        builder = builder.add_extension(ext, critical)
    return builder.sign(key, hashes.SHA256())


def _find[T: (DiffNode, DetailNode)](nodes: tuple[T, ...], label: str) -> T:
    return next(n for n in nodes if n.label.startswith(label))


def test_certificato_identico_a_se_stesso(rsa_key: rsa.RSAPrivateKey) -> None:
    tree = certificate_tree(_cert(rsa_key))
    nodes = compare_trees(tree, tree)
    counts = count_differences(nodes)
    assert counts.differences == 0
    assert counts.same > 20
    assert not any(n.has_differences for n in nodes)


def test_rinnovo_stesso_soggetto_date_seriale_e_chiave_nuovi(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    new_key = rsa.generate_private_key(65537, 2048)
    old = certificate_tree(_cert(rsa_key, serial=1000, days=365))
    new = certificate_tree(_cert(new_key, serial=2000, days=730))
    nodes = compare_trees(old, new)
    assert _find(nodes, "Numero di serie").status is DiffStatus.CHANGED
    assert _find(nodes, "Soggetto").status is DiffStatus.SAME
    assert not _find(nodes, "Soggetto").has_differences
    assert _find(nodes, "Emittente").status is DiffStatus.SAME
    validity = _find(nodes, "Validit")
    assert validity.has_differences
    assert [c.status for c in validity.children] == [DiffStatus.SAME, DiffStatus.CHANGED]
    key = _find(nodes, "Chiave pubblica")
    assert key.has_differences
    assert _find(key.children, "Modulo").status is DiffStatus.CHANGED
    assert _find(key.children, "Dimensione").status is DiffStatus.SAME
    assert _find(nodes, "Valore della firma").status is DiffStatus.CHANGED


def test_estensioni_in_ordine_diverso_sono_uguali(rsa_key: rsa.RSAPrivateKey) -> None:
    a = certificate_tree(_cert(rsa_key))
    b = certificate_tree(_cert(rsa_key, reverse_extensions=True))
    extensions = _find(compare_trees(a, b), "Estensioni")
    assert not extensions.has_differences


def test_estensione_aggiunta_e_san_modificato(rsa_key: rsa.RSAPrivateKey) -> None:
    a = certificate_tree(_cert(rsa_key, sans=("a.example", "b.example")))
    b = certificate_tree(_cert(rsa_key, sans=("a.example", "c.example"), extra=True))
    extensions = _find(compare_trees(a, b), "Estensioni")
    assert extensions.status is DiffStatus.SAME  # il solo numero (2) -> (3) non conta
    bc = _find(extensions.children, "basicConstraints")
    assert bc.status is DiffStatus.ONLY_B
    assert all(c.status is DiffStatus.ONLY_B for c in bc.children)
    assert all(c.value_a is None for c in bc.children)
    san = _find(extensions.children, "subjectAltName")
    dns = {c.label: c.status for c in san.children if c.label.startswith("DNS")}
    assert dns == {
        "DNS: a.example": DiffStatus.SAME,
        "DNS: b.example": DiffStatus.ONLY_A,
        "DNS: c.example": DiffStatus.ONLY_B,
    }


def test_estensione_che_diventa_critica_non_sparisce_e_ricompare(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    a = certificate_tree(_cert(rsa_key, critical_ku=True))
    b = certificate_tree(_cert(rsa_key, critical_ku=False))
    extensions = _find(compare_trees(a, b), "Estensioni")
    ku = _find(extensions.children, "keyUsage")
    assert ku.status is DiffStatus.CHANGED
    assert ku.label == "keyUsage [critica]"
    assert ku.label_b == "keyUsage"
    assert not any(c.status is DiffStatus.ONLY_A for c in extensions.children)


def test_chiavi_di_tipo_diverso(rsa_key: rsa.RSAPrivateKey) -> None:
    ec_key = ec.generate_private_key(ec.SECP256R1())
    nodes = compare_trees(certificate_tree(_cert(rsa_key)), certificate_tree(_cert(ec_key)))
    key = _find(nodes, "Chiave pubblica")
    assert _find(key.children, "Algoritmo").status is DiffStatus.CHANGED
    assert _find(key.children, "Modulo").status is DiffStatus.ONLY_A
    assert any(c.status is DiffStatus.ONLY_B for c in key.children)  # i campi della curva


def test_soggetto_diverso_ha_sottocampi_diversi(rsa_key: rsa.RSAPrivateKey) -> None:
    nodes = compare_trees(
        certificate_tree(_cert(rsa_key, cn="Mario Rossi")),
        certificate_tree(_cert(rsa_key, cn="Luigi Bianchi")),
    )
    subject = _find(nodes, "Soggetto")
    assert subject.status is DiffStatus.CHANGED
    assert subject.children[0].status is DiffStatus.CHANGED
    assert subject.children[0].value_b == "Luigi Bianchi"


def test_filtro_solo_differenze(rsa_key: rsa.RSAPrivateKey) -> None:
    a = certificate_tree(_cert(rsa_key, serial=1))
    b = certificate_tree(_cert(rsa_key, serial=2))
    nodes = compare_trees(a, b)
    shown = filter_differences(nodes)
    labels = [n.label for n in shown]
    assert "Numero di serie" in labels
    assert "Soggetto" not in labels
    assert "Versione" not in labels
    # il filtro non perde nessuna differenza
    assert count_differences(shown).differences == count_differences(nodes).differences


def test_sequenze_ripetute_e_vuote() -> None:
    a = (DetailNode("X", "1"), DetailNode("X", "1"), DetailNode("X", "2"))
    b = (DetailNode("X", "1"),)
    nodes = compare_trees(a, b)
    assert [n.status for n in nodes] == [DiffStatus.SAME, DiffStatus.ONLY_A, DiffStatus.ONLY_A]
    assert compare_trees((), ()) == ()
    only_b = compare_trees((), b)
    assert only_b[0].status is DiffStatus.ONLY_B


def test_testo_esportato(rsa_key: rsa.RSAPrivateKey) -> None:
    a = certificate_tree(_cert(rsa_key, serial=1))
    b = certificate_tree(_cert(rsa_key, serial=2, extra=True))
    nodes = compare_trees(a, b)
    text = render_diff_text(nodes, "A.pem", "B.pem")
    assert text.startswith("A: A.pem\nB: B.pem\n")
    assert "≠ Numero di serie: 1  →  2" in text
    assert "+ basicConstraints" in text
    assert "= Soggetto" in text
    short = render_diff_text(nodes, "A.pem", "B.pem", only_differences=True)
    assert "= Soggetto" not in short
    assert len(short) < len(text)


# --- servizio ---


def _write_pem(path: Path, cert: x509.Certificate) -> Path:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def test_servizio_da_due_file_e_salvataggio(rsa_key: rsa.RSAPrivateKey, tmp_path: Path) -> None:
    a = load_source(_write_pem(tmp_path / "a.pem", _cert(rsa_key, serial=1)))
    b = load_source(_write_pem(tmp_path / "b.pem", _cert(rsa_key, serial=2)))
    assert a.entries[0].name == "Mario Rossi"
    result = compare("a", a.entries[0].details, "b", b.entries[0].details)
    assert not result.identical
    assert result.counts.changed >= 2  # seriale e firma
    out = tmp_path / "diff.txt"
    save_comparison(result, out, only_differences=True)
    assert out.read_text(encoding="utf-8") == comparison_text(result, only_differences=True)
    same = compare("a", a.entries[0].details, "a", a.entries[0].details)
    assert same.identical


def test_servizio_p12_senza_password(rsa_key: rsa.RSAPrivateKey, tmp_path: Path) -> None:
    cert = _cert(rsa_key)
    data = pkcs12.serialize_key_and_certificates(
        b"n", rsa_key, cert, None, serialization.BestAvailableEncryption(b"pw")
    )
    path = tmp_path / "x.p12"
    path.write_bytes(data)
    with pytest.raises(Pkcs12PasswordRequiredError):
        load_source(path)
    source = load_source(path, "pw")
    assert len(source.entries) == 1


# --- interfaccia ---


def _top_items(view: ComparisonView) -> list[tuple[str, str, str, str]]:
    result = []
    for i in range(view.tree.topLevelItemCount()):
        item = view.tree.topLevelItem(i)
        assert item is not None
        result.append(tuple(item.text(c) for c in range(4)))
    return result  # type: ignore[return-value]


def test_finestra_risultato_filtro_e_colori(rsa_key: rsa.RSAPrivateKey) -> None:
    _app = QApplication.instance() or QApplication([])
    a = certificate_tree(_cert(rsa_key, serial=1))
    b = certificate_tree(_cert(rsa_key, serial=2))
    view = ComparisonView(None, compare("A", a, "B", b))  # type: ignore[arg-type]
    full = _top_items(view)
    assert ("Numero di serie", "diverso", "1", "2") in full
    index = [row[0] for row in full].index("Numero di serie")
    item = view.tree.topLevelItem(index)
    assert item is not None
    assert item.background(0).color().alpha() > 0
    view.only_differences.setChecked(True)
    assert len(_top_items(view)) < len(full)
    assert "= Soggetto" not in view.text()


def test_finestra_identici_lo_dice(rsa_key: rsa.RSAPrivateKey) -> None:
    _app = QApplication.instance() or QApplication([])
    tree = certificate_tree(_cert(rsa_key))
    view = ComparisonView(None, compare("A", tree, "A", tree))  # type: ignore[arg-type]
    assert "identici" in view.summary.text()


def test_dialogo_parte_con_il_file_aperto_e_due_certificati_diversi(
    rsa_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    _app = QApplication.instance() or QApplication([])
    path = tmp_path / "catena.pem"
    path.write_bytes(
        _cert(rsa_key, cn="Uno").public_bytes(serialization.Encoding.PEM)
        + _cert(rsa_key, cn="Due").public_bytes(serialization.Encoding.PEM)
    )
    source = source_from_inspection(inspect_file(path))
    dialog = CompareDialog(None, source, 0)  # type: ignore[arg-type]
    assert dialog.compare_button.isEnabled()
    assert dialog.slot_a.combo.currentIndex() == 0
    assert dialog.slot_b.combo.currentIndex() == 1
    empty = CompareDialog(None)  # type: ignore[arg-type]
    assert not empty.compare_button.isEnabled()
