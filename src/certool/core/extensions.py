"""Decodifica delle estensioni X.509 in forma leggibile."""

from collections.abc import Callable

from cryptography import x509

from certool.core.asn1_dump import dump_der
from certool.core.models import DetailNode, ExtensionInfo, flatten_nodes
from certool.core.oids import oid_name, oid_text
from certool.core.qcstatements import OID_QC_STATEMENTS, decode_qc_statements
from certool.core.safe_extensions import read_extensions

_KEY_USAGE_FLAGS = (
    ("digital_signature", "Digital Signature"),
    ("content_commitment", "Non Repudiation (Content Commitment)"),
    ("key_encipherment", "Key Encipherment"),
    ("data_encipherment", "Data Encipherment"),
    ("key_agreement", "Key Agreement"),
    ("key_cert_sign", "Certificate Sign"),
    ("crl_sign", "CRL Sign"),
)


def hex_bytes(data: bytes) -> str:
    return ":".join(f"{b:02X}" for b in data)


def oid_label(oid: x509.ObjectIdentifier) -> str:
    """Nome noto dell'OID seguito dal valore puntato, oppure solo il valore."""
    return oid_text(oid.dotted_string)


def format_general_name(name: x509.GeneralName) -> str:
    if isinstance(name, x509.DNSName):
        return f"DNS: {name.value}"
    if isinstance(name, x509.RFC822Name):
        return f"Email: {name.value}"
    if isinstance(name, x509.UniformResourceIdentifier):
        return f"URI: {name.value}"
    if isinstance(name, x509.IPAddress):
        return f"IP: {name.value}"
    if isinstance(name, x509.DirectoryName):
        return f"Directory: {name.value.rfc4514_string()}"
    if isinstance(name, x509.RegisteredID):
        return f"Registered ID: {oid_label(name.value)}"
    if isinstance(name, x509.OtherName):
        return f"Other Name: {oid_label(name.type_id)} = {hex_bytes(name.value)}"
    return f"{type(name).__name__}: {name.value}"


def _key_usage(ext: x509.KeyUsage) -> list[str]:
    lines = [label for attr, label in _KEY_USAGE_FLAGS if getattr(ext, attr)]
    if ext.key_agreement:  # encipher_only/decipher_only sono validi solo con key_agreement
        if ext.encipher_only:
            lines.append("Encipher Only")
        if ext.decipher_only:
            lines.append("Decipher Only")
    return lines


def _basic_constraints(ext: x509.BasicConstraints) -> list[str]:
    lines = [f"CA: {'Sì' if ext.ca else 'No'}"]
    if ext.path_length is not None:
        lines.append(f"Lunghezza massima del percorso: {ext.path_length}")
    return lines


def _aki(ext: x509.AuthorityKeyIdentifier) -> list[str]:
    lines = []
    if ext.key_identifier is not None:
        lines.append(f"Key ID: {hex_bytes(ext.key_identifier)}")
    if ext.authority_cert_issuer:
        lines += [f"Issuer: {format_general_name(n)}" for n in ext.authority_cert_issuer]
    if ext.authority_cert_serial_number is not None:
        lines.append(f"Serial: {ext.authority_cert_serial_number:X}")
    return lines


REASON_NAMES = {
    "unspecified": "non specificato",
    "key_compromise": "compromissione della chiave",
    "ca_compromise": "compromissione della CA",
    "affiliation_changed": "cambio di affiliazione",
    "superseded": "sostituito",
    "cessation_of_operation": "cessazione dell'attività",
    "certificate_hold": "sospensione",
    "privilege_withdrawn": "privilegio revocato",
    "aa_compromise": "compromissione della AA",
    "remove_from_crl": "rimosso dalla CRL",
}


# Estensioni "a righe": un elenco semplice di valori
_DECODERS: dict[type, Callable[..., list[str]]] = {
    x509.KeyUsage: _key_usage,
    x509.ExtendedKeyUsage: lambda e: [oid_label(o) for o in e],
    x509.SubjectAlternativeName: lambda e: [format_general_name(n) for n in e],
    x509.IssuerAlternativeName: lambda e: [format_general_name(n) for n in e],
    x509.BasicConstraints: _basic_constraints,
    x509.SubjectKeyIdentifier: lambda e: [hex_bytes(e.digest)],
    x509.AuthorityKeyIdentifier: _aki,
    x509.CRLNumber: lambda e: [str(e.crl_number)],
    x509.DeltaCRLIndicator: lambda e: [f"CRL di base numero {e.crl_number}"],
    x509.CRLReason: lambda e: [REASON_NAMES.get(e.reason.name, e.reason.name)],
    x509.InvalidityDate: lambda e: [e.invalidity_date_utc.strftime("%d/%m/%Y %H:%M:%S UTC")],
    x509.CertificateIssuer: lambda e: [format_general_name(n) for n in e],
}


# --- estensioni ad albero ---


def _general_names(label: str, names: object) -> DetailNode:
    items = tuple(DetailNode(format_general_name(n)) for n in names)  # type: ignore[attr-defined]
    return DetailNode(label, "", items)


def _policy_qualifier(qualifier: object) -> DetailNode:
    if isinstance(qualifier, str):
        return DetailNode("CPS", qualifier)
    assert isinstance(qualifier, x509.UserNotice)
    children = []
    if qualifier.notice_reference is not None:
        ref = qualifier.notice_reference
        numbers = ", ".join(str(n) for n in ref.notice_numbers)
        children.append(DetailNode("Riferimento", f"{ref.organization} [{numbers}]"))
    if qualifier.explicit_text is not None:
        children.append(DetailNode("Testo", qualifier.explicit_text))
    return DetailNode("User Notice", "", tuple(children))


def _policies(ext: x509.CertificatePolicies) -> list[DetailNode]:
    return [
        DetailNode(
            "Policy",
            oid_label(info.policy_identifier),
            tuple(_policy_qualifier(q) for q in info.policy_qualifiers or ()),
        )
        for info in ext
    ]


def _distribution_points(ext: x509.CRLDistributionPoints | x509.FreshestCRL) -> list[DetailNode]:
    nodes = []
    for number, point in enumerate(ext, start=1):
        children = []
        if point.full_name:
            children.append(_general_names("Nome completo", point.full_name))
        if point.relative_name is not None:
            children.append(DetailNode("Nome relativo", point.relative_name.rfc4514_string()))
        if point.reasons:
            reasons = ", ".join(sorted(REASON_NAMES.get(r.name, r.name) for r in point.reasons))
            children.append(DetailNode("Motivi coperti", reasons))
        if point.crl_issuer:
            children.append(_general_names("Emittente della CRL", point.crl_issuer))
        nodes.append(DetailNode(f"Punto di distribuzione {number}", "", tuple(children)))
    return nodes


def _access(
    ext: x509.AuthorityInformationAccess | x509.SubjectInformationAccess,
) -> list[DetailNode]:
    return [
        DetailNode(oid_label(d.access_method), format_general_name(d.access_location)) for d in ext
    ]


def _name_constraints(ext: x509.NameConstraints) -> list[DetailNode]:
    nodes = []
    if ext.permitted_subtrees:
        nodes.append(_general_names("Sottoalberi ammessi", ext.permitted_subtrees))
    if ext.excluded_subtrees:
        nodes.append(_general_names("Sottoalberi esclusi", ext.excluded_subtrees))
    return nodes


def _policy_constraints(ext: x509.PolicyConstraints) -> list[DetailNode]:
    nodes = []
    if ext.require_explicit_policy is not None:
        text = f"{ext.require_explicit_policy} certificati"
        nodes.append(DetailNode("Policy esplicita richiesta dopo", text))
    if ext.inhibit_policy_mapping is not None:
        text = f"{ext.inhibit_policy_mapping} certificati"
        nodes.append(DetailNode("Mappatura delle policy vietata dopo", text))
    return nodes


def _scts(ext: x509.PrecertificateSignedCertificateTimestamps) -> list[DetailNode]:
    return [
        DetailNode(
            "SCT",
            f"{sct.timestamp:%d/%m/%Y %H:%M:%S} UTC, log {hex_bytes(sct.log_id)[:47]}…",
        )
        for sct in ext
    ]


def _issuing_distribution_point(ext: x509.IssuingDistributionPoint) -> list[DetailNode]:
    nodes = []
    if ext.full_name:
        nodes.append(_general_names("Nome completo", ext.full_name))
    if ext.relative_name is not None:
        nodes.append(DetailNode("Nome relativo", ext.relative_name.rfc4514_string()))
    flags = [
        ("Solo certificati utente finale", ext.only_contains_user_certs),
        ("Solo certificati di CA", ext.only_contains_ca_certs),
        ("Solo certificati di attributo", ext.only_contains_attribute_certs),
        ("CRL indiretta", ext.indirect_crl),
    ]
    nodes.extend(DetailNode(label, "sì") for label, active in flags if active)
    if ext.only_some_reasons:
        reasons = ", ".join(sorted(REASON_NAMES.get(r.name, r.name) for r in ext.only_some_reasons))
        nodes.append(DetailNode("Solo alcuni motivi", reasons))
    return nodes


_NODE_DECODERS: dict[type, Callable[..., list[DetailNode]]] = {
    x509.IssuingDistributionPoint: _issuing_distribution_point,
    x509.CertificatePolicies: _policies,
    x509.CRLDistributionPoints: _distribution_points,
    x509.FreshestCRL: _distribution_points,
    x509.AuthorityInformationAccess: _access,
    x509.SubjectInformationAccess: _access,
    x509.NameConstraints: _name_constraints,
    x509.PolicyConstraints: _policy_constraints,
    x509.InhibitAnyPolicy: lambda e: [
        DetailNode("AnyPolicy vietata dopo", f"{e.skip_certs} certificati")
    ],
    x509.TLSFeature: lambda e: [DetailNode(f.name) for f in e],
    x509.OCSPNoCheck: lambda _: [DetailNode("Presente (il controllo OCSP non è richiesto)")],
    x509.PrecertPoison: lambda _: [DetailNode("Presente (precertificato)")],
    x509.PrecertificateSignedCertificateTimestamps: _scts,
}


def _raw_der(value: x509.ExtensionType) -> bytes | None:
    if isinstance(value, x509.UnrecognizedExtension):
        return value.value
    try:
        return value.public_bytes()
    except Exception:  # noqa: BLE001 - qualunque errore della libreria
        return None


def _generic_nodes(raw: bytes | None) -> tuple[DetailNode, ...]:
    """Decodifica generica di un'estensione non riconosciuta, più il DER esadecimale."""
    if raw is None:
        return (DetailNode("(contenuto non visualizzabile)"),)
    return (*dump_der(raw), DetailNode("DER (esadecimale)", hex_bytes(raw)))


def _decode_extension(
    ext: x509.Extension[x509.ExtensionType],
) -> tuple[bool, tuple[DetailNode, ...]]:
    """(riconosciuta, nodi) per un'estensione."""
    value = ext.value
    decoder = _DECODERS.get(type(value))
    if decoder is not None:
        return True, tuple(DetailNode(line) for line in decoder(value))
    node_decoder = _NODE_DECODERS.get(type(value))
    if node_decoder is not None:
        return True, tuple(node_decoder(value))
    is_qc = ext.oid.dotted_string == OID_QC_STATEMENTS
    if is_qc and isinstance(value, x509.UnrecognizedExtension):
        qc = decode_qc_statements(value.value)
        if qc is not None:
            return True, qc
    return False, _generic_nodes(_raw_der(value))


MALFORMED_NOTE = (
    "⚠ Estensione malformata: la sua struttura non rispetta quella prevista dalla norma. "
    "Il contenuto è mostrato in forma generica."
)


def describe_extensions(cert: x509.Certificate) -> tuple[ExtensionInfo, ...]:
    safe = read_extensions(cert)
    return describe_extension_list(safe.extensions, safe.malformed)


def describe_extension_list(
    extensions: x509.Extensions, malformed: frozenset[str] = frozenset()
) -> tuple[ExtensionInfo, ...]:
    result = []
    for ext in extensions:
        recognized, nodes = _decode_extension(ext)
        dotted = ext.oid.dotted_string
        if dotted in malformed:
            recognized, nodes = False, (DetailNode(MALFORMED_NOTE), *nodes)
        result.append(
            ExtensionInfo(
                oid=dotted,
                name=oid_name(dotted) or dotted,
                critical=ext.critical,
                values=tuple(flatten_nodes(nodes)),
                decoded=recognized,
                nodes=nodes,
            )
        )
    return tuple(result)
