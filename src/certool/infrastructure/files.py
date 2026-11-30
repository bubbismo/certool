"""Lettura e scrittura di file su disco, con errori chiari per l'utente."""

from pathlib import Path

from certool.core.errors import CerToolError

MAX_INPUT_BYTES = 10 * 1024 * 1024


class FileAccessError(CerToolError):
    """Il file non può essere letto o scritto."""


def read_file(path: Path, limit: int = MAX_INPUT_BYTES) -> bytes:
    """Legge un file intero; oltre `limit` byte rifiuta (di norma 10 MB)."""
    try:
        if path.stat().st_size > limit:
            raise FileAccessError(
                f"Il file «{path.name}» è troppo grande (oltre {limit // (1024 * 1024)} MB)."
            )
        return path.read_bytes()
    except FileAccessError:
        raise
    except FileNotFoundError as exc:
        raise FileAccessError(f"Il file «{path.name}» non esiste.") from exc
    except PermissionError as exc:
        raise FileAccessError(f"Permesso negato sul file «{path.name}».") from exc
    except OSError as exc:
        raise FileAccessError(f"Impossibile leggere «{path.name}»: {exc.strerror}.") from exc


def write_file(path: Path, data: bytes) -> None:
    """Scrive `path` in un colpo solo (prima su file temporaneo accanto, poi sostituzione)."""
    temp = path.with_name(path.name + ".tmp")
    try:
        temp.write_bytes(data)
        temp.replace(path)
    except PermissionError as exc:
        raise FileAccessError(f"Permesso negato: impossibile scrivere «{path.name}».") from exc
    except OSError as exc:
        raise FileAccessError(f"Impossibile scrivere «{path.name}»: {exc.strerror}.") from exc
    finally:
        temp.unlink(missing_ok=True)


def hash_file(path: Path, algorithm: str) -> bytes:
    """Impronta di un file di qualunque dimensione, letto a blocchi (senza il limite di read_file).

    `algorithm` è un nome di hashlib (sha256, sha384, sha3_256...). Solleva ValueError se il
    nome non è supportato.
    """
    import hashlib

    digest = hashlib.new(algorithm)
    try:
        with path.open("rb") as stream:
            while block := stream.read(1024 * 1024):
                digest.update(block)
    except FileNotFoundError as exc:
        raise FileAccessError(f"Il file «{path.name}» non esiste.") from exc
    except PermissionError as exc:
        raise FileAccessError(f"Permesso negato sul file «{path.name}».") from exc
    except OSError as exc:
        raise FileAccessError(f"Impossibile leggere «{path.name}»: {exc.strerror}.") from exc
    return digest.digest()
