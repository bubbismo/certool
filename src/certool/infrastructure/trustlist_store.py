"""Archivio locale delle liste di fiducia UE importate dall'utente (file XML pubblici)."""

import re
from pathlib import Path

from certool.infrastructure.appdata import app_data_directory
from certool.infrastructure.files import FileAccessError, read_file, write_file

MAX_LIST_BYTES = 60 * 1024 * 1024  # alcune liste nazionali pesano decine di MB
_NAME = re.compile(r"^[0-9a-f]{64}\.xml$")


def store_directory() -> Path:
    return app_data_directory() / "trustlists"


def list_files() -> list[Path]:
    directory = store_directory()
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.is_file() and _NAME.match(p.name))


def read_stored(path: Path) -> bytes | None:
    """Il contenuto di un file dell'archivio, o None se non si legge."""
    try:
        return read_file(path, MAX_LIST_BYTES)
    except FileAccessError:
        return None


def read_candidate(path: Path) -> bytes:
    """Legge un file scelto dall'utente da importare (con il limite delle liste)."""
    return read_file(path, MAX_LIST_BYTES)


def store(sha256_hex: str, data: bytes) -> Path:
    name = sha256_hex.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", name):
        raise ValueError("impronta non valida")
    directory = store_directory()
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / f"{name}.xml"
    write_file(destination, data)
    return destination


def delete(sha256_hex: str) -> bool:
    name = sha256_hex.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", name):
        return False
    path = store_directory() / f"{name}.xml"
    if not path.is_file():
        return False
    path.unlink()
    return True
