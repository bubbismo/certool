"""Lettura e scrittura di file su disco, con errori chiari per l'utente."""

from pathlib import Path

from certool.core.errors import CerToolError

MAX_INPUT_BYTES = 10 * 1024 * 1024


class FileAccessError(CerToolError):
    """Il file non può essere letto o scritto."""


def read_file(path: Path) -> bytes:
    try:
        if path.stat().st_size > MAX_INPUT_BYTES:
            raise FileAccessError(
                f"Il file «{path.name}» è troppo grande per essere un certificato."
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
