"""Logging su file locale, senza dati sensibili.

Regole (vedi docs/requisiti.md): nei log non finiscono mai password, chiavi, contenuto
di certificati, né nomi o percorsi di file. Si registrano solo eventi generici (tipo di
operazione, formato, conteggi) e, per gli errori imprevisti, il tipo dell'eccezione e le
righe di codice coinvolte, mai il messaggio dell'eccezione, che potrebbe contenere dati.
"""

import logging
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path
from types import TracebackType

from certool.infrastructure.appdata import app_data_directory

LOGGER_NAME = "certool"
LOG_FILE_NAME = "certool.log"
_MAX_BYTES = 256 * 1024
_BACKUPS = 2


def log_file_path() -> Path:
    return app_data_directory() / LOG_FILE_NAME


def configure_logging() -> Path | None:
    """Attiva il log su file. Restituisce il percorso del file, o None se non è scrivibile.

    Non solleva mai eccezioni: un log che non si può scrivere non deve fermare l'app.
    """
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in list(logger.handlers):  # evita doppioni se richiamata
        logger.removeHandler(handler)
        handler.close()
    path = log_file_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            path, maxBytes=_MAX_BYTES, backupCount=_BACKUPS, encoding="utf-8"
        )
    except OSError:
        logger.addHandler(logging.NullHandler())
        return None
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)
    return path


def describe_exception_safely(exc_type: type[BaseException], tb: TracebackType | None) -> str:
    """Tipo dell'eccezione e righe di codice coinvolte, senza il messaggio né i valori."""
    frames = traceback.extract_tb(tb)
    where = " <- ".join(f"{Path(f.filename).name}:{f.lineno} {f.name}" for f in reversed(frames))
    return f"{exc_type.__name__} in {where or 'posizione sconosciuta'}"
