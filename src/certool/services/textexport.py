"""Caso d'uso: salvare come file di testo la vista testuale di un certificato."""

from pathlib import Path

from certool.core.models import DetailNode, flatten_nodes
from certool.infrastructure.files import write_file


def render_text(nodes: tuple[DetailNode, ...]) -> str:
    """Il testo della vista testuale: una riga per campo, con rientri."""
    return "\n".join(flatten_nodes(nodes)) + "\n"


def save_text(text: str, destination: Path) -> None:
    """Scrive `text` in UTF-8. Contiene solo dati pubblici del certificato, mai chiavi."""
    write_file(destination, text.encode("utf-8"))
