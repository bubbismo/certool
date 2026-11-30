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


# --- la rete: un solo modulo, e solo per la verifica di revoca ---

NETWORK_MODULES = {
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
    "asyncio",
    "requests",
    "httpx",
    "urllib3",
    "aiohttp",
    "websockets",
    "PySide6.QtNetwork",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
}
NETWORK_FILE = SRC / "infrastructure" / "network.py"


def _file_imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{a.name}" for a in node.names)  # «from x import y»
    return found


# Analisi di testo degli URL (urlsplit e simili): non apre alcuna connessione
HARMLESS_PREFIXES = ("urllib.parse",)


def _uses_network(imports: set[str]) -> set[str]:
    return {
        name
        for name in imports
        if not name.startswith(HARMLESS_PREFIXES)
        and (name in NETWORK_MODULES or name.split(".")[0] in NETWORK_MODULES)
    }


def test_solo_il_modulo_di_rete_importa_librerie_di_rete() -> None:
    offenders = {
        str(path.relative_to(SRC)): sorted(_uses_network(_file_imports(path)))
        for path in SRC.rglob("*.py")
        if path != NETWORK_FILE and _uses_network(_file_imports(path))
    }
    assert offenders == {}, f"moduli che usano la rete senza esserne autorizzati: {offenders}"


def test_il_modulo_di_rete_esiste_ed_e_l_unico_che_la_usa() -> None:
    assert _uses_network(_file_imports(NETWORK_FILE)) >= {"urllib.request", "socket", "ssl"}


def test_solo_i_servizi_importano_il_modulo_di_rete() -> None:
    for layer in ("core", "ui"):
        assert "certool.infrastructure.network" not in _imports(layer)
    importers = [
        path.name
        for path in (SRC / "services").rglob("*.py")
        if "certool.infrastructure.network" in _file_imports(path)
    ]
    # le uniche due funzioni che usano la rete: la verifica di revoca e lo scarico delle liste UE
    assert sorted(importers) == ["revocation.py", "trustlist_download.py"]
