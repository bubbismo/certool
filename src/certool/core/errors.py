"""Eccezioni specifiche del core, con messaggi pensati per l'utente."""


class CerToolError(Exception):
    """Errore base di CerTool."""


class FormatNotRecognizedError(CerToolError):
    """Il contenuto non è in un formato riconoscibile."""


class Pkcs12PasswordRequiredError(CerToolError):
    """Il P12 richiede una password che non è stata fornita."""


class Pkcs12PasswordError(CerToolError):
    """Password errata o P12 danneggiato (non sono distinguibili)."""


class PrivateKeyPasswordRequiredError(CerToolError):
    """La chiave privata è cifrata e serve la password."""


class PrivateKeyPasswordError(CerToolError):
    """Password errata per la chiave privata, oppure chiave danneggiata."""
