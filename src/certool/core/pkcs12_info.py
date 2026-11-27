"""Analisi della protezione di un P12: quali algoritmi cifrano chiave e certificati, e il MAC.

Legge solo la struttura DER, senza password. Se il file usa una codifica che non
sappiamo leggere (es. BER con lunghezze indefinite) restituisce None.
"""

from dataclasses import dataclass

from certool.core import der

_OID_DATA = "1.2.840.113549.1.7.1"
_OID_ENCRYPTED_DATA = "1.2.840.113549.1.7.6"
_OID_SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2"
_OID_PBES2 = "1.2.840.113549.1.5.13"

_PBE_NAMES = {
    "1.2.840.113549.1.12.1.1": "RC4-128 (PBE-SHA1)",
    "1.2.840.113549.1.12.1.2": "RC4-40 (PBE-SHA1)",
    "1.2.840.113549.1.12.1.3": "3DES-168 (PBE-SHA1)",
    "1.2.840.113549.1.12.1.4": "3DES-112 (PBE-SHA1)",
    "1.2.840.113549.1.12.1.5": "RC2-128 (PBE-SHA1)",
    "1.2.840.113549.1.12.1.6": "RC2-40 (PBE-SHA1)",
}
_LEGACY_PBE = set(_PBE_NAMES)
_CIPHER_NAMES = {
    "2.16.840.1.101.3.4.1.2": "AES-128-CBC",
    "2.16.840.1.101.3.4.1.22": "AES-192-CBC",
    "2.16.840.1.101.3.4.1.42": "AES-256-CBC",
    "1.2.840.113549.3.7": "3DES-CBC",
    "1.2.840.113549.3.2": "RC2-CBC",
}
_PRF_NAMES = {
    "1.2.840.113549.2.7": "SHA-1",
    "1.2.840.113549.2.8": "SHA-224",
    "1.2.840.113549.2.9": "SHA-256",
    "1.2.840.113549.2.10": "SHA-384",
    "1.2.840.113549.2.11": "SHA-512",
}
_DIGEST_NAMES = {
    "1.3.14.3.2.26": "SHA-1",
    "2.16.840.1.101.3.4.2.4": "SHA-224",
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
}
_LEGACY_CIPHERS = {"1.2.840.113549.3.7", "1.2.840.113549.3.2"}


@dataclass(frozen=True)
class Pkcs12Protection:
    mac: str | None  # es. "HMAC-SHA-256, 100000 iterazioni"
    key_encryption: str | None  # cifratura della chiave privata
    cert_encryption: str | None  # cifratura dei certificati (None se non cifrati)
    legacy: bool  # True se usa algoritmi deprecati (RC2, RC4, 3DES, MAC SHA-1)


def _kids(tlv: der.Tlv) -> list[der.Tlv]:
    result = der.children(tlv, any_constructed=True)
    if result is None:
        raise ValueError("struttura non leggibile")
    return result


def _int(tlv: der.Tlv) -> int:
    return int.from_bytes(tlv.value, "big")


def _describe_algorithm(alg: der.Tlv) -> tuple[str, bool]:
    """Descrizione leggibile di un AlgorithmIdentifier di cifratura e se è deprecato."""
    kids = _kids(alg)
    oid = der.decode_oid(kids[0].value)
    if oid in _PBE_NAMES:
        return _PBE_NAMES[oid], True
    if oid != _OID_PBES2:
        return oid, False
    kdf, scheme = _kids(kids[1])
    scheme_kids = _kids(scheme)
    cipher_oid = der.decode_oid(scheme_kids[0].value)
    cipher = _CIPHER_NAMES.get(cipher_oid, cipher_oid)
    kdf_kids = _kids(kdf)
    kdf_params = _kids(kdf_kids[1])
    iterations = _int(kdf_params[1])
    prf = "SHA-1"
    for extra in kdf_params[2:]:
        if extra.tag == der.TAG_SEQUENCE:
            prf_oid = der.decode_oid(_kids(extra)[0].value)
            prf = _PRF_NAMES.get(prf_oid, prf_oid)
    text = f"{cipher}, PBKDF2-HMAC-{prf}, {iterations} iterazioni"
    return text, cipher_oid in _LEGACY_CIPHERS


_Algorithms = list[tuple[str, bool]]  # (descrizione, deprecato)


def _find_algorithms(authsafe_bytes: bytes) -> tuple[_Algorithms, _Algorithms]:
    """(algoritmi che cifrano la chiave, algoritmi che cifrano i certificati)."""
    keys: _Algorithms = []
    certs: _Algorithms = []
    root = der.parse_single(authsafe_bytes)
    if root is None:
        raise ValueError("AuthenticatedSafe non valido")
    for content_info in _kids(root):
        oid_tlv, wrapper = _kids(content_info)[:2]
        oid = der.decode_oid(oid_tlv.value)
        inner = _kids(wrapper)[0]
        if oid == _OID_ENCRYPTED_DATA:
            encrypted_content = _kids(inner)[1]  # EncryptedContentInfo
            certs.append(_describe_algorithm(_kids(encrypted_content)[1]))
        elif oid == _OID_DATA:
            safe_contents = der.parse_single(inner.value)
            if safe_contents is None:
                raise ValueError("SafeContents non valido")
            for bag in _kids(safe_contents):
                bag_kids = _kids(bag)
                if der.decode_oid(bag_kids[0].value) == _OID_SHROUDED_KEY_BAG:
                    keys.append(_describe_algorithm(_kids(_kids(bag_kids[1])[0])[0]))
    return keys, certs


def _summary(found: _Algorithms) -> str | None:
    if not found:
        return None
    return " / ".join(dict.fromkeys(text for text, _ in found))


def analyze_protection(data: bytes) -> Pkcs12Protection | None:
    """Algoritmi di protezione del P12, o None se la struttura non è leggibile."""
    try:
        pfx = der.parse_single(data)
        if pfx is None:
            return None
        kids = _kids(pfx)
        auth_safe = _kids(kids[1])
        octets = _kids(auth_safe[1])[0]
        keys, certs = _find_algorithms(octets.value)
        mac_text, mac_legacy = None, False
        if len(kids) > 2:
            mac_data = _kids(kids[2])
            digest_alg = _kids(_kids(mac_data[0])[0])  # DigestInfo.algorithm
            digest_oid = der.decode_oid(digest_alg[0].value)
            digest = _DIGEST_NAMES.get(digest_oid, digest_oid)
            iterations = _int(mac_data[2]) if len(mac_data) > 2 else 1
            mac_text = f"HMAC-{digest}, {iterations} iterazioni"
            mac_legacy = digest_oid == "1.3.14.3.2.26"
    except (ValueError, IndexError):
        return None
    legacy = mac_legacy or any(flag for _, flag in keys + certs)
    return Pkcs12Protection(mac_text, _summary(keys), _summary(certs), legacy)
