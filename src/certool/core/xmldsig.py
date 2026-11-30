"""Verifica della firma XML (XMLDSig) «enveloped», come quella delle liste di fiducia UE.

Controlla due cose, entrambe necessarie:
1. il digest di ogni riferimento (Reference) coincide con quello calcolato sul contenuto;
2. la firma del blocco SignedInfo è valida con la chiave di uno dei certificati di KeyInfo.

Non decide se il firmatario è fidato: restituisce il certificato che ha firmato e sta al
chiamante confrontarlo con quelli che l'utente ha scelto di fidarsi.

Scelte di sicurezza: documenti con DTD o entità rifiutati; la firma deve coprire l'intero
documento (difesa contro lo spostamento dei contenuti firmati); algoritmi deboli (SHA-1) non
supportati; nessun accesso alla rete.
"""

import base64
import binascii
import copy
import hmac
import re
from dataclasses import dataclass
from enum import Enum

from asn1crypto.x509 import Certificate as Asn1Certificate
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from lxml import etree

NS_DS = "http://www.w3.org/2000/09/xmldsig#"
_ENVELOPED = NS_DS + "enveloped-signature"
_MORE = "http://www.w3.org/2001/04/xmldsig-more#"

# algoritmo di canonicalizzazione -> (esclusiva, con commenti)
_C14N = {
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315": (False, False),
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments": (False, True),
    "http://www.w3.org/2001/10/xml-exc-c14n#": (True, False),
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments": (True, True),
}
_DIGESTS: dict[str, type[hashes.HashAlgorithm]] = {
    "http://www.w3.org/2001/04/xmlenc#sha256": hashes.SHA256,
    _MORE + "sha384": hashes.SHA384,
    "http://www.w3.org/2001/04/xmlenc#sha512": hashes.SHA512,
}
_RSA: dict[str, type[hashes.HashAlgorithm]] = {
    _MORE + "rsa-sha256": hashes.SHA256,
    _MORE + "rsa-sha384": hashes.SHA384,
    _MORE + "rsa-sha512": hashes.SHA512,
}
_RSA_PSS: dict[str, type[hashes.HashAlgorithm]] = {
    "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1": hashes.SHA256,
    "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1": hashes.SHA384,
    "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1": hashes.SHA512,
}
_ECDSA: dict[str, type[hashes.HashAlgorithm]] = {
    _MORE + "ecdsa-sha256": hashes.SHA256,
    _MORE + "ecdsa-sha384": hashes.SHA384,
    _MORE + "ecdsa-sha512": hashes.SHA512,
}
_SPACES = re.compile(rb"\s+")


class Outcome(Enum):
    VALID = "valida"
    INVALID = "non valida"
    UNSUPPORTED = "non verificabile"
    ABSENT = "assente"


@dataclass(frozen=True)
class SignatureCheck:
    outcome: Outcome
    detail: str
    signer: bytes | None = None  # certificato (DER) la cui chiave ha verificato la firma
    certificates: tuple[bytes, ...] = ()  # tutti i certificati presenti in KeyInfo


class _Unsupported(Exception):
    """Qualcosa che la firma usa e che non sappiamo (o non vogliamo) verificare."""


class _Invalid(Exception):
    """La firma è presente ma non è corretta."""


def _q(name: str) -> str:
    return f"{{{NS_DS}}}{name}"


def _b64(text: str | None) -> bytes:
    try:
        return base64.b64decode(_SPACES.sub(b"", (text or "").encode("ascii")), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise _Invalid("valore in base64 non valido") from exc


def _algorithm(element: etree._Element | None) -> str:
    return "" if element is None else element.get("Algorithm", "")


def _canonical(element: etree._Element, algorithm: str) -> bytes:
    if algorithm not in _C14N:
        raise _Unsupported(f"canonicalizzazione non supportata ({algorithm or 'assente'})")
    exclusive, comments = _C14N[algorithm]
    return bytes(
        etree.tostring(element, method="c14n", exclusive=exclusive, with_comments=comments)
    )


def _remove_keeping_tail(element: etree._Element) -> None:
    """Toglie l'elemento lasciando il testo che lo segue (come la trasformazione enveloped)."""
    parent = element.getparent()
    if parent is None:
        return
    tail = element.tail
    previous = element.getprevious()
    parent.remove(element)
    if tail:
        if previous is not None:
            previous.tail = (previous.tail or "") + tail
        else:
            parent.text = (parent.text or "") + tail


def _by_id(root: etree._Element, value: str) -> etree._Element:
    found = root.xpath("//*[@Id=$v or @ID=$v or @id=$v]", v=value)
    if not isinstance(found, list) or len(found) != 1:
        raise _Invalid(f"riferimento «#{value}» assente o ambiguo")
    element = found[0]
    assert isinstance(element, etree._Element)
    return element


def _check_reference(root: etree._Element, ref: etree._Element) -> bool:
    """Controlla un Reference. Restituisce True se copre l'intero documento."""
    uri = ref.get("URI")
    if uri is None or not (uri == "" or uri.startswith("#")):
        raise _Unsupported("la firma rimanda a una risorsa esterna")
    enveloped = False
    canonical = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
    transforms = ref.find(_q("Transforms"))
    for transform in [] if transforms is None else transforms.findall(_q("Transform")):
        algorithm = _algorithm(transform)
        if algorithm == _ENVELOPED:
            enveloped = True
        elif algorithm in _C14N:
            canonical = algorithm
        else:
            raise _Unsupported(f"trasformazione non supportata ({algorithm or 'assente'})")
    digest_alg = _algorithm(ref.find(_q("DigestMethod")))
    if digest_alg not in _DIGESTS:
        raise _Unsupported(f"algoritmo di digest non supportato ({digest_alg or 'assente'})")
    expected = _b64(getattr(ref.find(_q("DigestValue")), "text", None))
    work = copy.deepcopy(root) if enveloped else root
    if enveloped:
        for sig in work.findall(_q("Signature")):
            _remove_keeping_tail(sig)
    target = work if uri == "" else _by_id(work, uri[1:])
    covers_all = target is work  # URI="" o «#Id» dell'elemento radice
    hasher = hashes.Hash(_DIGESTS[digest_alg]())
    hasher.update(_canonical(target, canonical))
    if not hmac.compare_digest(hasher.finalize(), expected):
        raise _Invalid(f"il contenuto firmato non corrisponde al digest ({uri or 'documento'})")
    return covers_all


def _verify_with_key(key: object, signature: bytes, data: bytes, algorithm: str) -> bool:
    if algorithm in _RSA and isinstance(key, rsa.RSAPublicKey):
        try:
            key.verify(signature, data, padding.PKCS1v15(), _RSA[algorithm]())
        except InvalidSignature:
            return False
        return True
    if algorithm in _RSA_PSS and isinstance(key, rsa.RSAPublicKey):
        hash_algorithm = _RSA_PSS[algorithm]()
        pss = padding.PSS(padding.MGF1(hash_algorithm), hash_algorithm.digest_size)
        try:
            key.verify(signature, data, pss, hash_algorithm)
        except InvalidSignature:
            return False
        return True
    if algorithm in _ECDSA and isinstance(key, ec.EllipticCurvePublicKey):
        size = (key.curve.key_size + 7) // 8
        if len(signature) != 2 * size:
            return False
        r = int.from_bytes(signature[:size], "big")
        s = int.from_bytes(signature[size:], "big")
        try:
            key.verify(encode_dss_signature(r, s), data, ec.ECDSA(_ECDSA[algorithm]()))
        except InvalidSignature:
            return False
        return True
    return False


def _certificates(signature: etree._Element) -> list[bytes]:
    found: list[bytes] = []
    for node in signature.iter(_q("X509Certificate")):
        try:
            found.append(_b64(node.text))
        except _Invalid:
            continue
    return found


def _parse(data: bytes) -> etree._Element:
    head = data.upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise _Unsupported("il documento contiene una DTD o delle entità: rifiutato")
    parser = etree.XMLParser(
        resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False,
        huge_tree=True, remove_blank_text=False,
    )  # fmt: skip
    try:
        return etree.fromstring(data, parser)
    except etree.XMLSyntaxError as exc:
        raise _Unsupported("XML non leggibile") from exc


def verify_enveloped_signature(data: bytes) -> SignatureCheck:
    """Verifica l'unica firma XML «enveloped» direttamente sotto la radice del documento."""
    certificates: tuple[bytes, ...] = ()
    try:
        root = _parse(data)
        signatures = root.findall(_q("Signature"))
        if not signatures:
            return SignatureCheck(Outcome.ABSENT, "Il documento non contiene una firma XML.")
        if len(signatures) > 1:
            raise _Invalid("il documento contiene più firme")
        signature = signatures[0]
        certificates = tuple(_certificates(signature))
        signed_info = signature.find(_q("SignedInfo"))
        if signed_info is None:
            raise _Invalid("manca il blocco SignedInfo")
        references = signed_info.findall(_q("Reference"))
        if not references:
            raise _Invalid("la firma non contiene riferimenti")
        covered = [_check_reference(root, ref) for ref in references]
        if not any(covered):
            raise _Invalid("la firma non copre l'intero documento")
        algorithm = _algorithm(signed_info.find(_q("SignatureMethod")))
        if algorithm not in _RSA and algorithm not in _RSA_PSS and algorithm not in _ECDSA:
            raise _Unsupported(f"algoritmo di firma non supportato ({algorithm or 'assente'})")
        canonical = _canonical(
            signed_info, _algorithm(signed_info.find(_q("CanonicalizationMethod")))
        )
        value = _b64(getattr(signature.find(_q("SignatureValue")), "text", None))
        if not certificates:
            raise _Unsupported("la firma non contiene il certificato del firmatario")
        for der in certificates:
            try:
                key = x509.load_der_x509_certificate(der).public_key()
            except (ValueError, UnsupportedAlgorithm):
                continue
            if _verify_with_key(key, value, canonical, algorithm):
                return SignatureCheck(
                    Outcome.VALID,
                    "Digest e firma corretti.",
                    der,
                    certificates,
                )
        raise _Invalid("la firma non corrisponde a nessun certificato indicato")
    except _Unsupported as exc:
        return SignatureCheck(Outcome.UNSUPPORTED, str(exc), None, certificates)
    except _Invalid as exc:
        return SignatureCheck(Outcome.INVALID, str(exc).capitalize() + ".", None, certificates)


def public_key_der(der: bytes) -> bytes | None:
    """SubjectPublicKeyInfo di un certificato (DER), letto dai byte: vale anche per chiavi che
    la libreria crittografica non sa caricare. None se il certificato non si legge."""
    try:
        info = Asn1Certificate.load(der)["tbs_certificate"]["subject_public_key_info"]
        return bytes(info.dump())
    except (ValueError, TypeError, KeyError):
        return None


__all__ = ["NS_DS", "Outcome", "SignatureCheck", "public_key_der", "verify_enveloped_signature"]
