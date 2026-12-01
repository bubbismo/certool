"""Archivio locale dei certificati di firma fidati per le liste di fiducia UE.

Sono i certificati con cui è firmata la lista principale (pubblicati nella Gazzetta ufficiale
dell'UE) che l'utente sceglie di fidarsi: da qui parte la verifica della firma delle liste.
Solo certificati pubblici, mai chiavi; la stessa logica delle ancore ma separata, perché
servono a uno scopo diverso (autenticare le liste, non validare i percorsi dei certificati).
"""

import re
from pathlib import Path

from certool.infrastructure.appdata import app_data_directory
from certool.infrastructure.files import FileAccessError, read_file, write_file

_NAME = re.compile(r"^[0-9a-f]{64}\.pem$")


def signer_directory() -> Path:
    return app_data_directory() / "tlsigners"


def list_signer_files() -> list[Path]:
    directory = signer_directory()
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.is_file() and _NAME.match(p.name))


def read_signer_files() -> list[bytes]:
    result = []
    for path in list_signer_files():
        try:
            result.append(read_file(path))
        except FileAccessError:
            continue
    return result


def store_signer(sha256_hex: str, pem: bytes) -> Path:
    name = sha256_hex.lower().replace(":", "")
    if not re.fullmatch(r"[0-9a-f]{64}", name):
        raise ValueError("impronta non valida")
    directory = signer_directory()
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / f"{name}.pem"
    write_file(destination, pem)
    return destination


def delete_signer(sha256_hex: str) -> bool:
    name = sha256_hex.lower().replace(":", "")
    if not re.fullmatch(r"[0-9a-f]{64}", name):
        return False
    path = signer_directory() / f"{name}.pem"
    if not path.is_file():
        return False
    path.unlink()
    return True
