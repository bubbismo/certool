"""Eccezioni esposte all'interfaccia (ri-esportate dal core)."""

from certool.core.errors import (
    CerToolError,
    FormatNotRecognizedError,
    Pkcs12PasswordError,
    Pkcs12PasswordRequiredError,
)
from certool.core.export import UnsupportedFormatError
from certool.infrastructure.files import FileAccessError

__all__ = [
    "CerToolError",
    "FileAccessError",
    "FormatNotRecognizedError",
    "Pkcs12PasswordError",
    "Pkcs12PasswordRequiredError",
    "UnsupportedFormatError",
]
