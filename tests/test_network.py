"""Test del modulo di rete con un piccolo server HTTP locale (solo 127.0.0.1, mai internet)."""

import socket
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from certool.infrastructure import network
from certool.infrastructure.network import (
    HttpStatusError,
    NetworkConnectionError,
    NetworkError,
    NetworkTimeoutError,
    ResponseTooLargeError,
    UnsupportedUrlError,
    fetch,
    validate_url,
)

Handler = Callable[[BaseHTTPRequestHandler], None]


class _Server:
    def __init__(self) -> None:
        self.routes: dict[str, Handler] = {}
        self.requests: list[dict[str, Any]] = []
        outer = self

        class RequestHandler(BaseHTTPRequestHandler):
            def _dispatch(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                outer.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": dict(self.headers),
                        "body": self.rfile.read(length) if length else b"",
                    }
                )
                handler = outer.routes.get(self.path.split("?")[0])
                if handler is None:
                    self.send_error(404)
                else:
                    handler(self)

            do_GET = _dispatch  # noqa: N815
            do_POST = _dispatch  # noqa: N815

            def log_message(self, *args: object) -> None:  # silenzio
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), RequestHandler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def ok(body: bytes, content_type: str = "application/pkix-crl") -> Handler:
    def handler(h: BaseHTTPRequestHandler) -> None:
        h.send_response(200)
        h.send_header("Content-Type", content_type)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    return handler


def redirect(location: str, code: int = 302) -> Handler:
    def handler(h: BaseHTTPRequestHandler) -> None:
        h.send_response(code)
        h.send_header("Location", location)
        h.send_header("Content-Length", "0")
        h.end_headers()

    return handler


@pytest.fixture
def server() -> Iterator[_Server]:
    srv = _Server()
    yield srv
    srv.close()


# --- URL ---


@pytest.mark.parametrize(
    "url",
    [
        "ldap://ldap.test/cn=CA",
        "file:///c:/windows/win.ini",
        "ftp://ftp.test/ca.crl",
        "data:text/plain;base64,QUJD",
        "javascript:alert(1)",
        "//senza-schema.test/ca.crl",
        "http://",
        "http:///solo-percorso",
        "http://utente:segreta@host.test/ca.crl",
        "http://utente@host.test/ca.crl",
        "",
        "   ",
        "http://" + "a" * 3000 + ".test/",
    ],
)
def test_url_non_ammessi(url: str) -> None:
    with pytest.raises(UnsupportedUrlError):
        validate_url(url)
    with pytest.raises(UnsupportedUrlError):
        fetch(url)


def test_url_ammessi_vengono_ripuliti() -> None:
    assert validate_url("  http://crl.test/ca.crl ") == "http://crl.test/ca.crl"
    assert validate_url("HTTPS://crl.test/a") == "HTTPS://crl.test/a"


# --- richieste riuscite ---


def test_get_restituisce_corpo_e_tipo(server: _Server) -> None:
    server.routes["/ca.crl"] = ok(b"CONTENUTO", "application/pkix-crl")
    response = fetch(server.base + "/ca.crl")
    assert response.body == b"CONTENUTO"
    assert response.content_type == "application/pkix-crl"
    assert response.url == server.base + "/ca.crl"


def test_intestazioni_inviate_sono_solo_quelle_generiche(server: _Server) -> None:
    server.routes["/x"] = ok(b"1")
    fetch(server.base + "/x", accept="application/pkix-crl")
    sent = server.requests[0]["headers"]
    assert sent["User-Agent"] == "CerTool"
    assert sent["Accept"] == "application/pkix-crl"
    assert not {"Cookie", "Authorization", "Referer"} & set(sent)


def test_post_invia_il_corpo_e_il_tipo(server: _Server) -> None:
    server.routes["/ocsp"] = ok(b"RISPOSTA", "application/ocsp-response")
    response = fetch(
        server.base + "/ocsp",
        method="POST",
        body=b"RICHIESTA",
        content_type="application/ocsp-request",
    )
    assert response.body == b"RISPOSTA"
    request = server.requests[0]
    assert (request["method"], request["body"]) == ("POST", b"RICHIESTA")
    assert request["headers"]["Content-Type"] == "application/ocsp-request"


# --- reindirizzamenti ---


def test_reindirizzamento_seguito(server: _Server) -> None:
    server.routes["/vecchio"] = redirect("/nuovo")
    server.routes["/nuovo"] = ok(b"QUI")
    response = fetch(server.base + "/vecchio")
    assert response.body == b"QUI"
    assert response.url.endswith("/nuovo")


def test_troppi_reindirizzamenti(server: _Server) -> None:
    server.routes["/a"] = redirect("/b")
    server.routes["/b"] = redirect("/a")
    with pytest.raises(NetworkError, match="reindirizzamenti"):
        fetch(server.base + "/a")


@pytest.mark.parametrize("target", ["file:///c:/windows/win.ini", "ftp://ftp.test/x", "ldap://x/y"])
def test_reindirizzamento_verso_schema_non_ammesso(server: _Server, target: str) -> None:
    server.routes["/r"] = redirect(target)
    with pytest.raises(UnsupportedUrlError):
        fetch(server.base + "/r")


# --- errori ---


def test_errore_http(server: _Server) -> None:
    with pytest.raises(HttpStatusError) as info:
        fetch(server.base + "/non-esiste")
    assert info.value.status == 404
    assert "404" in str(info.value)


def test_errore_http_500(server: _Server) -> None:
    def broken(h: BaseHTTPRequestHandler) -> None:
        h.send_error(500)

    server.routes["/x"] = broken
    with pytest.raises(HttpStatusError) as info:
        fetch(server.base + "/x")
    assert info.value.status == 500


def test_connessione_rifiutata() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]  # porta libera, nessun server in ascolto
    # su Windows un rifiuto locale viene segnalato dopo ~2 secondi: con un timeout più breve
    # l'esito è un timeout. In entrambi i casi l'utente riceve un errore di rete chiaro.
    with pytest.raises((NetworkConnectionError, NetworkTimeoutError)):
        fetch(f"http://127.0.0.1:{port}/x", timeout=1)


def test_nome_non_risolvibile() -> None:
    with pytest.raises(NetworkConnectionError):
        fetch("http://nome-che-non-esiste.invalid/x", timeout=2)


def test_timeout_del_server_lento(server: _Server) -> None:
    def slow(h: BaseHTTPRequestHandler) -> None:
        time.sleep(1.5)
        ok(b"tardi")(h)

    server.routes["/lento"] = slow
    started = time.monotonic()
    with pytest.raises(NetworkTimeoutError):
        fetch(server.base + "/lento", timeout=0.3)
    assert time.monotonic() - started < 1.4  # non ha aspettato la risposta


def test_limite_di_tempo_complessivo_su_risposta_a_gocce(server: _Server) -> None:
    def drip(h: BaseHTTPRequestHandler) -> None:
        h.send_response(200)
        h.send_header("Content-Length", "100")
        h.end_headers()
        try:
            for _ in range(100):
                h.wfile.write(b"x")
                h.wfile.flush()
                time.sleep(0.05)
        except OSError:
            pass  # il client ha chiuso

    server.routes["/gocce"] = drip
    with pytest.raises(NetworkTimeoutError):
        fetch(server.base + "/gocce", timeout=2, total_timeout=0.4)


def test_risposta_troppo_grande_dichiarata(server: _Server) -> None:
    server.routes["/grande"] = ok(b"x" * 5000)
    with pytest.raises(ResponseTooLargeError):
        fetch(server.base + "/grande", max_bytes=1000)


def test_risposta_troppo_grande_senza_content_length(server: _Server) -> None:
    def stream(h: BaseHTTPRequestHandler) -> None:
        h.send_response(200)
        h.send_header("Connection", "close")
        h.end_headers()
        try:
            for _ in range(50):
                h.wfile.write(b"y" * 100)
        except OSError:
            pass

    server.routes["/flusso"] = stream
    with pytest.raises(ResponseTooLargeError):
        fetch(server.base + "/flusso", max_bytes=1000)


def test_risposta_al_limite_esatto_passa(server: _Server) -> None:
    server.routes["/esatta"] = ok(b"z" * 1000)
    assert len(fetch(server.base + "/esatta", max_bytes=1000).body) == 1000


def test_tutti_gli_errori_sono_errori_dell_app(server: _Server) -> None:
    from certool.core.errors import CerToolError

    for error in (
        UnsupportedUrlError,
        NetworkTimeoutError,
        NetworkConnectionError,
        ResponseTooLargeError,
    ):
        assert issubclass(error, NetworkError)
    assert issubclass(NetworkError, CerToolError)
    assert issubclass(HttpStatusError, NetworkError)


def test_l_opener_non_ha_gestori_di_file_o_ftp() -> None:
    opener = network._build_opener()
    names = {type(h).__name__ for h in opener.handlers}
    assert not names & {"FileHandler", "FTPHandler", "DataHandler", "UnknownHandler"}
    assert {"HTTPHandler", "HTTPSHandler"} <= names
