"""Impostazioni, percorsi dei dati locali e logging, esposti all'interfaccia."""

from pathlib import Path

from certool.infrastructure.appdata import app_data_directory
from certool.infrastructure.logging_setup import describe_exception_safely, log_file_path
from certool.infrastructure.settings import (
    MAX_WARNING_DAYS,
    MIN_WARNING_DAYS,
    Settings,
    load_settings,
    save_settings,
)

__all__ = [
    "MAX_WARNING_DAYS",
    "MIN_WARNING_DAYS",
    "Settings",
    "data_directory",
    "describe_exception_safely",
    "load_settings",
    "log_location",
    "save_settings",
]


def data_directory() -> Path:
    return app_data_directory()


def log_location() -> Path:
    return log_file_path()
