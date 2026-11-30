"""Cartella dei dati locali dell'applicazione (log e impostazioni)."""

import os
from pathlib import Path

ENV_OVERRIDE = "CERTOOL_HOME"


def app_data_directory() -> Path:
    """Cartella per log e impostazioni.

    Predefinita: %LOCALAPPDATA%\\CerTool (non richiede permessi di amministratore).
    Si può cambiare con la variabile d'ambiente CERTOOL_HOME, per esempio per usare
    l'app da una chiavetta senza lasciare tracce sul computer.
    """
    override = os.environ.get(ENV_OVERRIDE)
    if override:
        return Path(override)
    base = os.environ.get("LOCALAPPDATA")
    return (Path(base) if base else Path.home()) / "CerTool"
