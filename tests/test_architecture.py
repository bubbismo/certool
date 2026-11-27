"""Verifica la direzione delle dipendenze: ui -> services -> core."""

import ast
from pathlib import Path

SRC = Path(__file__).parent.parent / "src" / "certool"


def _imports(layer: str) -> set[str]:
    found: set[str] = set()
    for path in (SRC / layer).rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                found.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.add(node.module)
    return found


def test_core_non_importa_gui_ne_livelli_superiori() -> None:
    for name in _imports("core"):
        assert not name.startswith(("PySide6", "certool.ui", "certool.services"))


def test_services_non_importa_gui() -> None:
    for name in _imports("services"):
        assert not name.startswith(("PySide6", "certool.ui"))


def test_fixture_certificato(self_signed_cert) -> None:  # type: ignore[no-untyped-def]
    assert self_signed_cert.subject == self_signed_cert.issuer


def test_ui_parla_solo_con_i_servizi() -> None:
    for name in _imports("ui"):
        assert not name.startswith(("certool.core", "certool.infrastructure", "cryptography"))
