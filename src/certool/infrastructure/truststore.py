"""Archivio locale delle ancore di fiducia importate dall'utente.

Contiene solo certificati pubblici (mai chiavi), uno per file PEM, nella cartella dei dati
dell'app. L'app non legge l'archivio di Windows: si fida solo di questi file e di quelli che
l'utente sceglie per una singola verifica.
"""

import re
from pathlib import Path

from certool.infrastructure.appdata import app_data_directory
from certool.infrastructure.files import FileAccessError, read_file, write_file

_NAME = re.compile(r"^[0-9a-f]{64}\.pem$")


def trust_directory() -> Path:
    return app_data_directory() / "trust"


def list_anchor_files() -> list[Path]:
    """I file delle ancore importate, in ordine di nome."""
    directory = trust_directory()
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.is_file() and _NAME.match(p.name))


def read_anchor_files() -> list[bytes]:
    result = []
    for path in list_anchor_files():
        try:
            result.append(read_file(path))
        except FileAccessError:
            continue  # un file illeggibile non deve impedire le verifiche con gli altri
    return result


def store_anchor(sha256_hex: str, pem: bytes) -> Path:
    """Salva un'ancora col nome dell'impronta SHA-256 (minuscola, senza due punti)."""
    name = sha256_hex.lower().replace(":", "")
    if not re.fullmatch(r"[0-9a-f]{64}", name):
        raise ValueError("impronta non valida")
    directory = trust_directory()
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / f"{name}.pem"
    write_file(destination, pem)
    return destination


def delete_anchor(sha256_hex: str) -> bool:
    """Toglie un'ancora dall'archivio. True se esisteva."""
    name = sha256_hex.lower().replace(":", "")
    if not re.fullmatch(r"[0-9a-f]{64}", name):
        return False
    path = trust_directory() / f"{name}.pem"
    if not path.is_file():
        return False
    path.unlink()
    return True
