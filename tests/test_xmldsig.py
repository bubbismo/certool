"""Verifica della firma XML (XMLDSig enveloped): casi validi e ogni tipo di manomissione."""

import pytest
from cryptography.hazmat.primitives import serialization

from certool.core.xmldsig import Outcome, verify_enveloped_signature
from xmlsign import C14N, EXC, SHA1, make_signer, sign

DOC = b"<R xmlns='urn:x' Id='root'><A Id='a'>uno</A>\n<B>due</B>\n</R>"
DER = serialization.Encoding.DER


@pytest.mark.parametrize("ec_key", [False, True])
@pytest.mark.parametrize("c14n", [C14N, EXC])
def test_firma_valida(ec_key: bool, c14n: str) -> None:
    key, cert = make_signer(ec_key=ec_key)
    result = verify_enveloped_signature(sign(DOC, key, cert, c14n=c14n))
    assert result.outcome is Outcome.VALID, result.detail
    assert result.signer == cert.public_bytes(DER)


def test_firma_rsa_pss() -> None:
    key, cert = make_signer()
    assert verify_enveloped_signature(sign(DOC, key, cert, pss=True)).outcome is Outcome.VALID


def test_firma_sull_elemento_radice_per_id() -> None:
    key, cert = make_signer()
    signed = sign(DOC, key, cert, reference="#root")
    assert verify_enveloped_signature(signed).outcome is Outcome.VALID


def test_contenuto_modificato() -> None:
    key, cert = make_signer()
    signed = sign(DOC, key, cert).replace(b"uno", b"UNO")
    result = verify_enveloped_signature(signed)
    assert result.outcome is Outcome.INVALID and "digest" in result.detail


def test_valore_della_firma_modificato() -> None:
    key, cert = make_signer()
    signed = sign(DOC, key, cert)
    marker = b"<ds:SignatureValue>"
    start = signed.index(marker) + len(marker)
    flipped = b"B" if signed[start : start + 1] == b"A" else b"A"
    broken = signed[:start] + flipped + signed[start + 1 :]
    assert verify_enveloped_signature(broken).outcome is Outcome.INVALID


def test_certificato_diverso_non_verifica() -> None:
    key, _ = make_signer("Uno")
    _, other = make_signer("Altro")
    result = verify_enveloped_signature(sign(DOC, key, other))
    assert result.outcome is Outcome.INVALID


def test_firma_che_non_copre_il_documento_e_rifiutata() -> None:
    """Un attaccante non deve poter aggiungere contenuto fuori dalla parte firmata."""
    key, cert = make_signer()
    result = verify_enveloped_signature(sign(DOC, key, cert, reference="#a"))
    assert result.outcome is Outcome.INVALID and "intero documento" in result.detail


def test_senza_firma() -> None:
    assert verify_enveloped_signature(DOC).outcome is Outcome.ABSENT


def test_due_firme_rifiutate() -> None:
    key, cert = make_signer()
    twice = sign(sign(DOC, key, cert), key, cert)
    assert verify_enveloped_signature(twice).outcome is Outcome.INVALID


def test_dtd_ed_entita_rifiutate() -> None:
    bomb = b"<?xml version='1.0'?><!DOCTYPE r [<!ENTITY a 'x'>]><r>&a;</r>"
    result = verify_enveloped_signature(bomb)
    assert result.outcome is Outcome.UNSUPPORTED and "DTD" in result.detail


def test_algoritmo_di_digest_debole_non_supportato() -> None:
    key, cert = make_signer()
    result = verify_enveloped_signature(sign(DOC, key, cert, digest=SHA1))
    assert result.outcome is Outcome.UNSUPPORTED and "digest" in result.detail


def test_xml_non_leggibile_e_riferimenti_esterni() -> None:
    assert verify_enveloped_signature(b"<r><non chiuso").outcome is Outcome.UNSUPPORTED
    key, cert = make_signer()
    signed = sign(DOC, key, cert).replace(b'URI=""', b'URI="http://esempio.invalid/x"')
    assert verify_enveloped_signature(signed).outcome is Outcome.UNSUPPORTED


def test_base64_non_valido() -> None:
    key, cert = make_signer()
    signed = sign(DOC, key, cert)
    start = signed.index(b"<ds:DigestValue>") + len(b"<ds:DigestValue>")
    broken = signed[:start] + b"!!!" + signed[start + 3 :]
    assert verify_enveloped_signature(broken).outcome is Outcome.INVALID
