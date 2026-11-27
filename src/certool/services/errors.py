"""Eccezioni esposte all'interfaccia (ri-esportate dal core)."""

from certool.core.conversion import ConversionError
from certool.core.errors import (
    CerToolError,
    FormatNotRecognizedError,
    Pkcs12PasswordError,
    Pkcs12PasswordRequiredError,
    PrivateKeyPasswordError,
    PrivateKeyPasswordRequiredError,
)
from certool.core.export import UnsupportedFormatError
from certool.infrastructure.files import FileAccessError
from certool.services.pkcs12_create import KeyCertificateMismatchError
from certool.services.pkcs12_edit import Pkcs12VerificationError

__all__ = [
    "CerToolError",
    "ConversionError",
    "FileAccessError",
    "FormatNotRecognizedError",
    "KeyCertificateMismatchError",
    "Pkcs12PasswordError",
    "Pkcs12PasswordRequiredError",
    "Pkcs12VerificationError",
    "PrivateKeyPasswordError",
    "PrivateKeyPasswordRequiredError",
    "UnsupportedFormatError",
]
