"""Accesso alla rete: l'UNICO modulo di CerTool autorizzato a usarla.

La rete serve solo a due funzioni, solo su richiesta esplicita dell'utente e dopo il suo
consenso: la verifica di revoca (CRL e OCSP, solo verso gli URL scritti nel certificato) e lo
scarico delle liste di fiducia UE (solo la lista principale e i suoi puntatori). Vedi
docs/requisiti.md, funzioni 7 e 9.
Un test di architettura impedisce a qualsiasi altro modulo di importare librerie di rete.

Garanzie:
- solo http e https (niente file:, ftp:, ldap:, data:), anche dopo i reindirizzamenti;
- nessuna credenziale negli URL, nessun cookie, nessun dato identificativo: l'unica
  intestazione che identifica il programma è un generico «CerTool»;
- timeout su connessione e lettura, più un limite di tempo complessivo;
- limite alla dimensione della risposta;
- errori con messaggi chiari per l'utente.
"""

import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.client import HTTPException

from certool.core.errors import CerToolError

USER_AGENT = "CerTool"
DEFAULT_TIMEOUT = 10.0  # secondi per ogni operazione di rete (connessione, lettura)
DEFAULT_TOTAL_TIMEOUT = 30.0  # secondi per l'intera richiesta
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
MAX_REDIRECTIONS = 3
MAX_URL_LENGTH = 2048
_CHUNK = 64 * 1024
_ALLOWED_SCHEMES = ("http", "https")


class NetworkError(CerToolError):
    """Errore di rete: il messaggio è pensato per l'utente."""


class UnsupportedUrlError(NetworkError):
    """URL non utilizzabile (schema non ammesso, credenziali, formato non valido)."""


class NetworkTimeoutError(NetworkError):
    """Il server non ha risposto in tempo."""


class NetworkConnectionError(NetworkError):
    """Impossibile contattare il server (nessuna connessione, nome non risolto, TLS non valido)."""


class ResponseTooLargeError(NetworkError):
    """La risposta supera la dimensione massima ammessa."""


class HttpStatusError(NetworkError):
    """Il server ha risposto con un errore HTTP."""

    def __init__(self, status: int) -> None:
        super().__init__(f"Il server ha risposto con un errore HTTP {status}.")
        self.status = status


@dataclass(frozen=True)
class Response:
    body: bytes
    content_type: str | None
    url: str  # indirizzo finale, dopo gli eventuali reindirizzamenti


def validate_url(url: str) -> str:
    """Restituisce l'URL pulito se è ammesso, altrimenti solleva UnsupportedUrlError."""
    cleaned = url.strip()
    if not cleaned or len(cleaned) > MAX_URL_LENGTH:
        raise UnsupportedUrlError("URL vuoto o troppo lungo.")
    try:
        parts = urllib.parse.urlsplit(cleaned)
        host = parts.hostname
    except ValueError as exc:
        raise UnsupportedUrlError("URL non valido.") from exc
    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise UnsupportedUrlError(
            f"Il protocollo «{scheme or '?'}» non è supportato: sono ammessi solo http e https."
        )
    if not host:
        raise UnsupportedUrlError("URL senza nome del server.")
    if parts.username is not None or parts.password is not None:
        raise UnsupportedUrlError("Gli URL con nome utente o password non sono ammessi.")
    return cleaned


class _LimitedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Segue al massimo MAX_REDIRECTIONS reindirizzamenti, solo verso URL ammessi."""

    max_redirections = MAX_REDIRECTIONS

    def redirect_request(  # type: ignore[no-untyped-def]
        self, req, fp, code, msg, headers, newurl
    ):
        validate_url(urllib.parse.urljoin(req.full_url, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener() -> urllib.request.OpenerDirector:
    """Opener con i soli gestori http/https: nessun file:, ftp: o data:."""
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler(),  # usa le impostazioni proxy di Windows/ambiente
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        _LimitedRedirectHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener


def _read_limited(response: object, max_bytes: int, deadline: float) -> bytes:
    declared = getattr(response, "headers", {}).get("Content-Length")
    if declared is not None and declared.isdigit() and int(declared) > max_bytes:
        raise ResponseTooLargeError(
            f"La risposta è troppo grande (oltre {max_bytes // (1024 * 1024)} MB)."
        )
    chunks: list[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise NetworkTimeoutError("Il server è troppo lento: tempo massimo superato.")
        chunk = response.read(_CHUNK)  # type: ignore[attr-defined]
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLargeError(
                f"La risposta è troppo grande (oltre {max_bytes // (1024 * 1024)} MB)."
            )
        chunks.append(chunk)


def fetch(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    content_type: str | None = None,
    accept: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    total_timeout: float = DEFAULT_TOTAL_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> Response:
    """Scarica `url` (GET) o gli invia `body` (POST). Solleva sempre una NetworkError."""
    clean_url = validate_url(url)
    request = urllib.request.Request(clean_url, data=body, method=method)
    request.add_header("User-Agent", USER_AGENT)
    if accept:
        request.add_header("Accept", accept)
    if content_type:
        request.add_header("Content-Type", content_type)
    deadline = time.monotonic() + total_timeout
    try:
        with _build_opener().open(request, timeout=timeout) as response:
            data = _read_limited(response, max_bytes, deadline)
            return Response(data, response.headers.get("Content-Type"), response.geturl())
    except NetworkError:
        raise
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308):
            if "not allowed" in str(exc.msg):  # lo schema di destinazione non è ammesso
                raise UnsupportedUrlError(
                    "Il server rimanda a un indirizzo con un protocollo non ammesso."
                ) from exc
            raise NetworkError("Troppi reindirizzamenti.") from exc
        raise HttpStatusError(exc.code) from exc
    except urllib.error.URLError as exc:
        raise _from_reason(exc.reason) from exc
    except TimeoutError as exc:
        raise NetworkTimeoutError("Il server non ha risposto in tempo.") from exc
    except ssl.SSLError as exc:
        raise NetworkConnectionError(
            "Il certificato TLS del server non è valido o non è fidato."
        ) from exc
    except (HTTPException, OSError) as exc:
        raise NetworkConnectionError(
            "Connessione interrotta o risposta non valida dal server."
        ) from exc


def _from_reason(reason: object) -> NetworkError:
    if isinstance(reason, TimeoutError | socket.timeout):
        return NetworkTimeoutError("Il server non ha risposto in tempo.")
    if isinstance(reason, ssl.SSLError):
        return NetworkConnectionError("Il certificato TLS del server non è valido o non è fidato.")
    if isinstance(reason, socket.gaierror):
        return NetworkConnectionError("Nome del server non trovato: controlla la connessione.")
    if isinstance(reason, ConnectionRefusedError):
        return NetworkConnectionError("Il server ha rifiutato la connessione.")
    return NetworkConnectionError("Impossibile contattare il server: controlla la connessione.")
