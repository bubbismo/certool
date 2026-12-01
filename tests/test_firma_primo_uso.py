"""Fiducia al primo uso del firmatario della lista principale scaricata dal server dell'UE."""

from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization

from certool.infrastructure.network import Response
from certool.services import trustlist as tl_service
from certool.services import trustlist_signature as sig_service
from certool.services.trustlist import list_trust_lists
from certool.services.trustlist_download import LOTL_URL, download_trust_lists, plan_download
from certool.services.trustlist_signature import SignatureStatus, import_signers, list_signers
from test_trustlist import tsl
from test_trustlist_download import IT_URL, STANDARD, pointer
from xmlsign import make_signer, sign

PEM = serialization.Encoding.PEM


@pytest.fixture(autouse=True)
def _fresh_caches() -> None:
    tl_service._CACHE.clear()
    sig_service._CHECKS.clear()


def signed_lotl(key: Any, cert: Any) -> bytes:
    body = f"<PointersToOtherTSL>{pointer(IT_URL, 'IT')}</PointersToOtherTSL>"
    return sign(tsl(territory="EU", pointers=body, signature=False), key, cert)


def run(body: bytes, *, final_url: str = LOTL_URL) -> str:
    def fetch(url: str, **kwargs: Any) -> Response:
        return Response(body, "application/xml", final_url)

    results = download_trust_lists(plan_download(), fetch=fetch)
    assert results[0].ok, results[0].message
    return results[0].message


def lotl_status() -> SignatureStatus:
    info = next(i for i in list_trust_lists() if i.territory == "EU")
    assert info.signature is not None
    return info.signature.status


def test_primo_scarico_memorizza_il_firmatario_e_la_lista_risulta_verificata() -> None:
    key, cert = make_signer("Commissione")
    message = run(signed_lotl(key, cert))
    assert "memorizzato al primo uso" in message and "https" in message
    assert [s.subject for s in list_signers()] == ["CN=Commissione"]
    assert lotl_status() is SignatureStatus.VERIFIED


def test_firmatario_gia_fidato_non_si_duplica(tmp_path: Path) -> None:
    key, cert = make_signer("Commissione")
    path = tmp_path / "s.pem"
    path.write_bytes(cert.public_bytes(PEM))
    import_signers(path)
    assert "già fidato" in run(signed_lotl(key, cert))
    assert len(list_signers()) == 1


def test_firmatario_diverso_non_viene_accettato_da_solo() -> None:
    old_key, old_cert = make_signer("Vecchio")
    new_key, new_cert = make_signer("Nuovo")
    run(signed_lotl(old_key, old_cert))
    message = run(signed_lotl(new_key, new_cert))
    assert "diverso" in message and "SHA-256" in message
    assert [s.subject for s in list_signers()] == ["CN=Vecchio"]
    assert lotl_status() is SignatureStatus.UNTRUSTED_SIGNER


def test_firma_non_valida_non_memorizza_nulla() -> None:
    key, cert = make_signer()
    tampered = signed_lotl(key, cert).replace(b"<TSLSequenceNumber>12<", b"<TSLSequenceNumber>13<")
    message = run(tampered)
    assert "non valida" in message and list_signers() == ()


@pytest.mark.parametrize(
    "final_url",
    ["http://ec.europa.eu/tools/lotl/eu-lotl.xml", "https://altro.example.invalid/x.xml"],
)
def test_se_non_arriva_dal_server_ufficiale_in_https_non_si_memorizza(final_url: str) -> None:
    key, cert = make_signer()
    run(signed_lotl(key, cert), final_url=final_url)
    assert list_signers() == ()


def test_le_liste_dei_paesi_non_memorizzano_firmatari() -> None:
    from certool.services.trustlist import import_trust_list_bytes

    import_trust_list_bytes(STANDARD)
    key, cert = make_signer("Agenzia")
    national = sign(tsl(territory="IT", signature=False), key, cert)

    def fetch(url: str, **kwargs: Any) -> Response:
        return Response(national, "application/xml", url)

    plan = plan_download().restricted_to([IT_URL])
    download_trust_lists(plan, fetch=fetch)
    assert list_signers() == ()
