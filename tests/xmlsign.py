"""Firmatore XML di prova (enveloped), solo per i test: chiavi e certificati generati al volo."""

import base64
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
from lxml import etree

DS = "http://www.w3.org/2000/09/xmldsig#"
MORE = "http://www.w3.org/2001/04/xmldsig-more#"
C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1"


def make_signer(name: str = "Firmatario", *, ec_key: bool = False) -> tuple[Any, x509.Certificate]:
    key: Any = (
        ec.generate_private_key(ec.SECP256R1()) if ec_key else rsa.generate_private_key(65537, 2048)
    )
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _c14n(element: Any, algorithm: str = C14N) -> bytes:
    return bytes(etree.tostring(element, method="c14n", exclusive=algorithm == EXC))


def sign(
    data: bytes,
    key: Any,
    cert: x509.Certificate,
    *,
    c14n: str = C14N,
    digest: str = SHA256,
    reference: str = "",
    pss: bool = False,
) -> bytes:
    """Aggiunge una firma enveloped (RSA-SHA256 o ECDSA-SHA256 secondo la chiave).

    `reference` vuoto: firma l'intero documento; «#id»: firma l'elemento con quell'Id.
    """
    root = etree.fromstring(data)
    target = root if reference == "" else root.xpath(f"//*[@Id='{reference[1:]}']")[0]
    hasher = hashes.Hash(hashes.SHA1() if digest == SHA1 else hashes.SHA256())  # noqa: S303
    hasher.update(_c14n(target, c14n))
    digest_value = base64.b64encode(hasher.finalize()).decode()
    sig = etree.SubElement(root, f"{{{DS}}}Signature", nsmap={"ds": DS})
    info = etree.SubElement(sig, f"{{{DS}}}SignedInfo")
    etree.SubElement(info, f"{{{DS}}}CanonicalizationMethod").set("Algorithm", c14n)
    is_ec = isinstance(key, ec.EllipticCurvePrivateKey)
    etree.SubElement(info, f"{{{DS}}}SignatureMethod").set(
        "Algorithm",
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"
        if pss
        else MORE + ("ecdsa-sha256" if is_ec else "rsa-sha256"),
    )
    ref = etree.SubElement(info, f"{{{DS}}}Reference")
    ref.set("URI", reference)
    transforms = etree.SubElement(ref, f"{{{DS}}}Transforms")
    etree.SubElement(transforms, f"{{{DS}}}Transform").set("Algorithm", DS + "enveloped-signature")
    etree.SubElement(transforms, f"{{{DS}}}Transform").set("Algorithm", c14n)
    etree.SubElement(ref, f"{{{DS}}}DigestMethod").set("Algorithm", digest)
    etree.SubElement(ref, f"{{{DS}}}DigestValue").text = digest_value
    to_sign = _c14n(info, c14n)
    if is_ec:
        der = key.sign(to_sign, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif pss:
        raw = key.sign(to_sign, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())
    else:
        raw = key.sign(to_sign, padding.PKCS1v15(), hashes.SHA256())
    etree.SubElement(sig, f"{{{DS}}}SignatureValue").text = base64.b64encode(raw).decode()
    key_info = etree.SubElement(sig, f"{{{DS}}}KeyInfo")
    x509_data = etree.SubElement(key_info, f"{{{DS}}}X509Data")
    etree.SubElement(x509_data, f"{{{DS}}}X509Certificate").text = base64.b64encode(
        cert.public_bytes(serialization.Encoding.DER)
    ).decode()
    return bytes(etree.tostring(root, xml_declaration=True, encoding="UTF-8"))
