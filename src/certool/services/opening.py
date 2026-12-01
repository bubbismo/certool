"""Caso d'uso: capire che file è stato aperto o trascinato, prima di mostrarlo."""

from pathlib import Path

from certool.core.detect import ContentKind, DetectedFormat, detect_format
from certool.core.errors import FormatNotRecognizedError
from certool.infrastructure.files import read_file

# Tipi che l'app sa mostrare. Le fette successive del piano ne aggiungono altri.
VIEWABLE_KINDS = frozenset(
    {
        ContentKind.CERTIFICATE,
        ContentKind.PKCS12,
        ContentKind.CSR,
        ContentKind.CRL,
        ContentKind.OCSP_RESPONSE,
        ContentKind.TIMESTAMP,
    }
)

_HINTS = {
    ContentKind.PRIVATE_KEY: (
        "Per cambiarne il formato usa Crea e converti → «Converti formato»; "
        "per averla in un P12 usa «Crea P12 da chiave e certificato»."
    ),
    ContentKind.PUBLIC_KEY: "Per cambiarne il formato usa Crea e converti → «Converti formato».",
}


def detect_bytes(data: bytes) -> DetectedFormat:
    """Rilevamento sul contenuto. Un file vuoto è un errore con messaggio chiaro."""
    if not data.strip():
        raise FormatNotRecognizedError("Il file è vuoto.")
    return detect_format(data)


def detect_file(path: Path) -> DetectedFormat:
    return detect_bytes(read_file(path))


def is_viewable(detected: DetectedFormat) -> bool:
    return detected.kind in VIEWABLE_KINDS


def not_viewable_message(detected: DetectedFormat) -> str:
    """Spiegazione per un file riconosciuto ma che l'app non sa ancora mostrare."""
    text = f"Il file è un oggetto di questo tipo: {detected.description}.\n\n"
    hint = _HINTS.get(detected.kind)
    if hint:
        return text + "CerTool non lo mostra nella vista dei certificati. " + hint
    return text + "CerTool non sa ancora mostrare questo tipo di file."
