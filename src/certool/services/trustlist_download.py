"""Caso d'uso: scaricare le liste di fiducia UE dalla rete. SECONDA ECCEZIONE DI RETE.

Come per la revoca (services/revocation.py) la rete parte solo su richiesta esplicita, dopo
che l'interfaccia ha mostrato l'elenco degli indirizzi e l'utente ha confermato. Gli indirizzi
ammessi sono soltanto:
- la lista principale europea (LOTL), il cui indirizzo è una costante di questo modulo;
- gli indirizzi dei puntatori contenuti nella LOTL già importata.
Non esiste modo di scaricare da un indirizzo scelto a mano. Non viene inviato nulla dell'utente
(solo una normale richiesta GET: il server vede l'indirizzo IP). I file scaricati non hanno la
firma XML verificata (vedi `services/trustlist.py`).
"""

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from certool.core.errors import CerToolError
from certool.core.trustlist import Pointer
from certool.infrastructure import network
from certool.services.trustlist import (
    TrustListInfo,
    import_trust_list_bytes,
    load_trust_lists,
)
from certool.services.trustlist_signature import adopt_first_signer

log = logging.getLogger("certool.services.trustlist_download")

LOTL_URL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"
ACCEPT = "application/xml, text/xml, application/vnd.etsi.tsl+xml, */*;q=0.1"
MAX_LIST_BYTES = 60 * 1024 * 1024
LIST_TIMEOUT = 20.0
LIST_TOTAL_TIMEOUT = 180.0

Fetcher = Callable[..., network.Response]


@dataclass(frozen=True)
class DownloadItem:
    url: str
    territory: str  # «EU» per la lista principale
    operator: str
    is_lotl: bool = False

    @property
    def encrypted(self) -> bool:
        return urlsplit(self.url).scheme.lower() == "https"


@dataclass(frozen=True)
class DownloadPlan:
    """Cosa verrebbe scaricato: da mostrare all'utente prima di qualsiasi richiesta."""

    items: tuple[DownloadItem, ...]
    lotl_known: bool  # la lista principale è già importata: i Paesi si possono scaricare subito

    @property
    def urls(self) -> tuple[str, ...]:
        return tuple(i.url for i in self.items)

    def restricted_to(self, urls: Sequence[str]) -> "DownloadPlan":
        wanted = set(urls)
        return DownloadPlan(tuple(i for i in self.items if i.url in wanted), self.lotl_known)


@dataclass(frozen=True)
class DownloadResult:
    item: DownloadItem
    ok: bool
    message: str
    info: TrustListInfo | None = None
    replaced: TrustListInfo | None = None


def _is_xml_pointer(pointer: Pointer) -> bool:
    mime = pointer.mime_type.lower()
    if mime:
        return "xml" in mime
    return pointer.url.lower().split("?")[0].endswith(".xml")


def _usable(url: str) -> bool:
    try:
        network.validate_url(url)
    except CerToolError:
        return False
    return True


def _stored_pointers() -> list[Pointer]:
    pointers: list[Pointer] = []
    for trust_list in load_trust_lists():
        if trust_list.is_list_of_lists:
            pointers.extend(trust_list.pointers)
    return pointers


def plan_download() -> DownloadPlan:
    """Raccoglie gli indirizzi SENZA usare la rete."""
    items = [DownloadItem(LOTL_URL, "EU", "Commissione europea (lista principale)", True)]
    pointers = _stored_pointers()
    seen = {LOTL_URL}
    for pointer in pointers:
        if not pointer.url or pointer.url in seen or not _is_xml_pointer(pointer):
            continue
        if not _usable(pointer.url):
            continue
        seen.add(pointer.url)
        items.append(DownloadItem(pointer.url, pointer.territory, pointer.operator))
    items[1:] = sorted(items[1:], key=lambda i: i.territory)
    return DownloadPlan(tuple(items), lotl_known=bool(pointers))


def download_trust_lists(
    plan: DownloadPlan, *, fetch: Fetcher = network.fetch
) -> tuple[DownloadResult, ...]:
    """Scarica e importa gli elementi del piano. USA LA RETE.

    Da chiamare solo dopo la conferma dell'utente. Si contattano esclusivamente gli indirizzi del
    piano: se la lista principale scaricata ne contiene altri non si toccano (si dice
    all'utente di rifare l'operazione, che ripartirà da un nuovo consenso).
    """
    results: list[DownloadResult] = []
    for item in plan.items:
        if item.url != LOTL_URL and not _is_known_pointer(item.url):
            results.append(
                DownloadResult(
                    item,
                    False,
                    "Indirizzo non presente in una lista principale importata: non contattato.",
                )
            )
            continue
        try:
            response = fetch(
                item.url,
                accept=ACCEPT,
                timeout=LIST_TIMEOUT,
                total_timeout=LIST_TOTAL_TIMEOUT,
                max_bytes=MAX_LIST_BYTES,
            )
            info, replaced = import_trust_list_bytes(response.body)
        except CerToolError as exc:
            log.info("Scarico di una lista non riuscito")
            results.append(DownloadResult(item, False, str(exc)))
            continue
        message = "Scaricata e importata."
        if replaced is not None:
            message = "Scaricata: sostituisce la versione precedente."
        if item.url == LOTL_URL and _from_official_server(response.url):
            message += " " + adopt_first_signer(response.body)
        log.info("Lista di fiducia scaricata (%s)", item.territory)
        results.append(DownloadResult(item, True, message, info, replaced))
    return tuple(results)


def _from_official_server(final_url: str) -> bool:
    """Il file è arrivato davvero dal server dell'indirizzo fisso, in https (anche dopo i
    reindirizzamenti): solo allora ci si può fidare del firmatario al primo uso."""
    final, official = urlsplit(final_url), urlsplit(LOTL_URL)
    return final.scheme == "https" and final.hostname == official.hostname


def _is_known_pointer(url: str) -> bool:
    """L'indirizzo è un puntatore di una lista principale che l'utente ha già importato."""
    return any(p.url == url for p in _stored_pointers())


__all__ = [
    "LOTL_URL",
    "DownloadItem",
    "DownloadPlan",
    "DownloadResult",
    "download_trust_lists",
    "plan_download",
]
