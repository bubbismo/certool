"""Impostazioni dell'utente in un piccolo file JSON locale. Nessun dato sensibile."""

import json
from dataclasses import asdict, dataclass, field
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
    # opzioni della verifica di conformità ETSI (docs/controlli-etsi.md, §2)
    etsi_edition: str = "regolamento"  # "regolamento", "ultima" o "entrambe"
    etsi_expected_qualified: bool = True
    etsi_ca_crl: bool = True  # la CA offre CRL
    etsi_ca_ocsp: bool = True  # la CA offre OCSP
    etsi_subject: str = "auto"  # "auto", "natural" o "legal"
    etsi_policy_map: dict[str, str] = field(default_factory=dict)  # OID della policy -> classe QCP
    etsi_cps_delay_hours: float = 0.0  # ritardo massimo di revoca del CPS; 0 = non indicato


def settings_path() -> Path:
    return app_data_directory() / SETTINGS_FILE_NAME


ETSI_EDITIONS = ("regolamento", "ultima", "entrambe")
ETSI_SUBJECTS = ("auto", "natural", "legal")
ETSI_CLASSES = ("QCP-n", "QCP-l", "QCP-n-qscd", "QCP-l-qscd")


def _choice(value: object, allowed: tuple[str, ...], default: str) -> str:
    return value if isinstance(value, str) and value in allowed else default


def _old_edition(value: object) -> object:
    """Le impostazioni salvate con la vecchia etichetta interna «B04» vengono ricondotte."""
    return "regolamento" if value == "B04" else value


def _flag(value: object, default: bool) -> bool:
    return value if isinstance(value, bool) else default


def _delay(value: object) -> float:
    """Ore di ritardo massimo di revoca: un numero tra 0 (non indicato) e 168."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return 0.0
    return float(value) if 0 <= value <= 168 else 0.0


def _policy_map(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {
        k: v
        for k, v in value.items()
        if isinstance(k, str) and isinstance(v, str) and v in ETSI_CLASSES and k.strip()
    }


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
        etsi_edition=_choice(
            _old_edition(raw.get("etsi_edition")), ETSI_EDITIONS, defaults.etsi_edition
        ),
        etsi_expected_qualified=_flag(
            raw.get("etsi_expected_qualified"), defaults.etsi_expected_qualified
        ),
        etsi_ca_crl=_flag(raw.get("etsi_ca_crl"), defaults.etsi_ca_crl),
        etsi_ca_ocsp=_flag(raw.get("etsi_ca_ocsp"), defaults.etsi_ca_ocsp),
        etsi_subject=_choice(raw.get("etsi_subject"), ETSI_SUBJECTS, defaults.etsi_subject),
        etsi_policy_map=_policy_map(raw.get("etsi_policy_map")),
        etsi_cps_delay_hours=_delay(raw.get("etsi_cps_delay_hours")),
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
