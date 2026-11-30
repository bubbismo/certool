"""Impostazioni dell'utente in un piccolo file JSON locale. Nessun dato sensibile."""

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from certool.infrastructure.appdata import app_data_directory
from certool.infrastructure.files import FileAccessError, write_file

SETTINGS_FILE_NAME = "settings.json"
MIN_WARNING_DAYS = 1
MAX_WARNING_DAYS = 365


@dataclass(frozen=True)
class Settings:
    dark_theme: bool = False
    warning_days: int = 30  # soglia per l'avviso di scadenza imminente


def settings_path() -> Path:
    return app_data_directory() / SETTINGS_FILE_NAME


def _sanitize(raw: object) -> Settings:
    """Valori non validi o mancanti tornano ai predefiniti: il file può essere modificato a mano."""
    defaults = Settings()
    if not isinstance(raw, dict):
        return defaults
    dark = raw.get("dark_theme")
    days = raw.get("warning_days")
    valid_days = (
        isinstance(days, int)
        and not isinstance(days, bool)
        and MIN_WARNING_DAYS <= days <= MAX_WARNING_DAYS
    )
    return Settings(
        dark_theme=dark if isinstance(dark, bool) else defaults.dark_theme,
        warning_days=days if valid_days else defaults.warning_days,  # type: ignore[arg-type]
    )


def load_settings(path: Path | None = None) -> Settings:
    """Legge le impostazioni; se il file manca o è rovinato restituisce i valori predefiniti."""
    target = path or settings_path()
    try:
        return _sanitize(json.loads(target.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return Settings()


def save_settings(settings: Settings, path: Path | None = None) -> bool:
    """Salva le impostazioni. Restituisce False (senza sollevare) se non è possibile."""
    target = path or settings_path()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        write_file(target, json.dumps(asdict(settings), indent=2).encode("utf-8"))
    except (OSError, FileAccessError):
        return False
    return True
