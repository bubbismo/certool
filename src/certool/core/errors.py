"""Eccezioni specifiche del core, con messaggi pensati per l'utente."""


class CerToolError(Exception):
    """Errore base di CerTool."""


class FormatNotRecognizedError(CerToolError):
    """Il contenuto non è un certificato PEM o DER riconoscibile."""
