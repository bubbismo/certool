"""Albero completo dei campi di un certificato, senza nasconderne nessuno.

Pensato per la vista ad albero e per quella testuale: la seconda è l'appiattimento
della prima (vedi `flatten_nodes`).
"""

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes

from certool.core import der
from certool.core.asn1_dump import dump_der
from certool.core.certificate import describe_key
from certool.core.csr import describe_csr
from certool.core.extensions import describe_extensions
from certool.core.models import DetailNode, ExtensionInfo
from certool.core.oids import oid_text

_UNIQUE_ID_ISSUER = 0x81  # [1] IMPLICIT BIT STRING nel TBSCertificate
_UNIQUE_ID_SUBJECT = 0x82  # [2] IMPLICIT BIT STRING


def hex_full(data: bytes) -> str:
    """Esadecimale con i due punti, senza troncare."""
    return ":".join(f"{b:02X}" for b in data)


def _date(value: object) -> str:
    return value.strftime("%d/%m/%Y %H:%M:%S UTC")  # type: ignore[attr-defined, no-any-return]


def _name_node(label: str, name: x509.Name) -> DetailNode:
    children = tuple(DetailNode(oid_text(attr.oid.dotted_string), str(attr.value)) for attr in name)
    return DetailNode(label, name.rfc4514_string(), children)


def _int_hex(number: int) -> str:
    return hex_full(number.to_bytes(max(1, (number.bit_length() + 7) // 8), "big"))


def _public_key_node(key: PublicKeyTypes) -> DetailNode:

    info = describe_key(key)
    algorithm = {
        "RSA": "rsaEncryption (1.2.840.113549.1.1.1)",
        "EC": "id-ecPublicKey (1.2.840.10045.2.1)",
        "DSA": "id-dsa (1.2.840.10040.4.1)",
        "Ed25519": "Ed25519 (1.3.101.112)",
        "Ed448": "Ed448 (1.3.101.113)",
    }.get(info.algorithm, info.algorithm)
    children = [DetailNode("Algoritmo", algorithm)]
    if info.size_bits:
        children.append(DetailNode("Dimensione", f"{info.size_bits} bit"))
    if isinstance(key, rsa.RSAPublicKey):
        numbers = key.public_numbers()
        children.append(DetailNode("Esponente pubblico", f"{numbers.e} (0x{numbers.e:X})"))
        children.append(DetailNode("Modulo", _int_hex(numbers.n)))
    elif isinstance(key, ec.EllipticCurvePublicKey):
        curve = key.curve
        children.append(DetailNode("Curva", curve.name))
        point = key.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        children.append(DetailNode("Punto pubblico (non compresso)", hex_full(point)))
    elif isinstance(key, dsa.DSAPublicKey):
        params = key.parameters().parameter_numbers()
        values = key.public_numbers()
        children += [
            DetailNode("P", _int_hex(params.p)),
            DetailNode("Q", _int_hex(params.q)),
            DetailNode("G", _int_hex(params.g)),
            DetailNode("Y", _int_hex(values.y)),
        ]
    elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        children.append(DetailNode("Chiave pubblica", hex_full(raw)))
    spki = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(spki)
    children.append(
        DetailNode(
            "Impronta SHA-256 della chiave (SubjectPublicKeyInfo)", hex_full(digest.finalize())
        )
    )
    return DetailNode("Chiave pubblica del soggetto", "", tuple(children))


def _signature_node(cert: x509.Certificate) -> list[DetailNode]:
    oid = cert.signature_algorithm_oid
    algorithm = oid_text(oid.dotted_string)
    hash_algorithm = cert.signature_hash_algorithm
    children = []
    if hash_algorithm is not None:
        children.append(DetailNode("Hash", hash_algorithm.name))
    return [
        DetailNode("Algoritmo di firma", algorithm, tuple(children)),
        DetailNode(
            "Valore della firma",
            hex_full(cert.signature),
            (DetailNode("Lunghezza", f"{len(cert.signature) * 8} bit"),),
        ),
    ]


def _unique_ids(cert: x509.Certificate) -> list[DetailNode]:
    """Identificativi univoci di emittente e soggetto (rari, v2/v3), letti dal DER."""
    root = der.parse_single(cert.tbs_certificate_bytes)
    kids = der.children(root) if root else None
    nodes = []
    for tlv in kids or []:
        if tlv.tag in (_UNIQUE_ID_ISSUER, _UNIQUE_ID_SUBJECT) and tlv.value:
            who = "dell'emittente" if tlv.tag == _UNIQUE_ID_ISSUER else "del soggetto"
            nodes.append(DetailNode(f"Identificativo univoco {who}", hex_full(tlv.value[1:])))
    return nodes


def _extensions_node(
    extensions: tuple[ExtensionInfo, ...], heading: str = "Estensioni"
) -> DetailNode | None:
    if not extensions:
        return None
    nodes = []
    for ext in extensions:
        title = ext.name + (" [critica]" if ext.critical else "")
        if not ext.decoded:
            title += " [sconosciuta]"
        children = (DetailNode("OID", ext.oid), *ext.nodes)
        nodes.append(DetailNode(title, "", children))
    return DetailNode(f"{heading} ({len(nodes)})", "", tuple(nodes))


def _fingerprints(cert: x509.Certificate) -> DetailNode:
    return DetailNode(
        "Impronte del certificato",
        "",
        (
            DetailNode("SHA-1", hex_full(cert.fingerprint(hashes.SHA1()))),  # noqa: S303
            DetailNode("SHA-256", hex_full(cert.fingerprint(hashes.SHA256()))),
            DetailNode("SHA-512", hex_full(cert.fingerprint(hashes.SHA512()))),
        ),
    )


def certificate_tree(cert: x509.Certificate) -> tuple[DetailNode, ...]:
    """Tutti i campi del certificato, nell'ordine della struttura X.509."""
    nodes = [
        DetailNode("Versione", f"{cert.version.value + 1} ({cert.version.name})"),
        DetailNode(
            "Numero di serie",
            f"{cert.serial_number:X}",
            (DetailNode("Decimale", str(cert.serial_number)),),
        ),
        *_signature_node(cert)[:1],
        _name_node("Emittente", cert.issuer),
        DetailNode(
            "Validità",
            "",
            (
                DetailNode("Non prima del", _date(cert.not_valid_before_utc)),
                DetailNode("Non dopo il", _date(cert.not_valid_after_utc)),
            ),
        ),
        _name_node("Soggetto", cert.subject),
        _public_key_node(cert.public_key()),
        *_unique_ids(cert),
    ]
    extensions = _extensions_node(describe_extensions(cert))
    if extensions is not None:
        nodes.append(extensions)
    nodes.append(_signature_node(cert)[1])
    nodes.append(_fingerprints(cert))
    return tuple(nodes)


def csr_tree(csr: x509.CertificateSigningRequest) -> tuple[DetailNode, ...]:
    """Tutti i campi di una CSR, come `certificate_tree` fa per i certificati."""
    info = describe_csr(csr)
    oid = csr.signature_algorithm_oid
    hash_algorithm = csr.signature_hash_algorithm
    algorithm_children = (DetailNode("Hash", hash_algorithm.name),) if hash_algorithm else ()
    signature_state = "valida" if info.signature_valid else "NON valida"
    nodes = [
        DetailNode("Versione", "1 (v1)"),
        _name_node("Soggetto", csr.subject),
        _public_key_node(csr.public_key()),
        DetailNode("Algoritmo di firma", oid_text(oid.dotted_string), algorithm_children),
    ]
    if info.other_attributes:
        attributes = tuple(DetailNode(name, value) for name, value in info.other_attributes)
        nodes.append(DetailNode(f"Attributi ({len(attributes)})", "", attributes))
    extensions = _extensions_node(info.extensions, "Estensioni richieste")
    if extensions is not None:
        nodes.append(extensions)
    nodes.append(
        DetailNode(
            "Valore della firma",
            hex_full(csr.signature),
            (
                DetailNode("Lunghezza", f"{len(csr.signature) * 8} bit"),
                DetailNode("Verifica con la chiave contenuta", signature_state),
            ),
        )
    )
    nodes.append(DetailNode("Impronta SHA-256 della richiesta", info.sha256))
    return tuple(nodes)


# --- ASN.1 completo ---


def _named(
    node: DetailNode, name: str, children: tuple[DetailNode, ...] | None = None
) -> DetailNode:
    """Aggiunge il nome del campo X.509 all'etichetta, prima delle informazioni di posizione."""
    head, sep, meta = node.label.partition("  [@")
    label = f"{head} — {name}{sep}{meta}"
    return DetailNode(label, node.value, node.children if children is None else children)


def _name_children(
    children: tuple[DetailNode, ...], names: list[str], context: dict[str, str]
) -> tuple[DetailNode, ...]:
    """Dà un nome ai figli: per posizione, e per tag contestuale ([n]) tramite `context`."""
    result = []
    positional = iter(names)
    for child in children:
        tag = child.label.split(" ", 1)[0]
        if tag in context:
            result.append(_named(child, context[tag]))
        else:
            name = next(positional, None)
            result.append(_named(child, name) if name else child)
    return tuple(result)


def _name_extensions(wrapper: DetailNode) -> DetailNode:
    """Nell'elemento [3] delle estensioni, indica per ognuna il suo nome."""
    sequence = wrapper.children[0] if wrapper.children else None
    if sequence is None:
        return wrapper
    named = []
    for ext in sequence.children:
        oid_node = ext.children[0] if ext.children else None
        label = (
            f"extension {oid_node.value}" if oid_node and oid_node.label.startswith("OID") else ""
        )
        named.append(_named(ext, label) if label else ext)
    return _named(
        wrapper, "extensions", (DetailNode(sequence.label, sequence.value, tuple(named)),)
    )


def _name_tbs(tbs: DetailNode) -> DetailNode:
    children = _name_children(
        tbs.children,
        ["serialNumber", "signature", "issuer", "validity", "subject", "subjectPublicKeyInfo"],
        {"[0]": "version", "[1]": "issuerUniqueID", "[2]": "subjectUniqueID"},
    )
    result = []
    for child in children:
        if " — subjectPublicKeyInfo" in child.label:
            kids = _name_children(child.children, ["algorithm", "subjectPublicKey"], {})
            child = DetailNode(child.label, child.value, kids)
        elif " — validity" in child.label:
            kids = _name_children(child.children, ["notBefore", "notAfter"], {})
            child = DetailNode(child.label, child.value, kids)
        elif child.label.startswith("[3]"):
            child = _name_extensions(child)
        result.append(child)
    return _named(tbs, "tbsCertificate", tuple(result))


def certificate_asn1(cert: x509.Certificate) -> tuple[DetailNode, ...]:
    """L'intero certificato in ASN.1, con posizioni, lunghezze e i nomi dei campi X.509."""
    nodes = dump_der(cert.public_bytes(serialization.Encoding.DER), full=True)
    root = nodes[0]
    if len(root.children) != 3:
        return nodes
    tbs, algorithm, signature = root.children
    named = (
        _name_tbs(tbs),
        _named(algorithm, "signatureAlgorithm"),
        _named(signature, "signatureValue"),
    )
    return (DetailNode(root.label, root.value, named),)


def csr_asn1(csr: x509.CertificateSigningRequest) -> tuple[DetailNode, ...]:
    """L'intera CSR in ASN.1, con posizioni, lunghezze e i nomi dei campi PKCS#10."""
    nodes = dump_der(csr.public_bytes(serialization.Encoding.DER), full=True)
    root = nodes[0]
    if len(root.children) != 3:
        return nodes
    info, algorithm, signature = root.children
    info_children = _name_children(
        info.children,
        ["version", "subject", "subjectPKInfo"],
        {"[0]": "attributes"},
    )
    named = (
        _named(info, "certificationRequestInfo", info_children),
        _named(algorithm, "signatureAlgorithm"),
        _named(signature, "signature"),
    )
    return (DetailNode(root.label, root.value, named),)
