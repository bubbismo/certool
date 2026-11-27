"""Decodifica delle estensioni X.509 in forma leggibile."""

from collections.abc import Callable

from cryptography import x509

from certool.core.models import ExtensionInfo

_UNKNOWN = "Unknown OID"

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
    name = oid._name
    return oid.dotted_string if name == _UNKNOWN else f"{name} ({oid.dotted_string})"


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


# Estensioni gestite; le altre restano in forma grezza (vedi _raw_lines).
_DECODERS: dict[type, Callable[..., list[str]]] = {
    x509.KeyUsage: _key_usage,
    x509.ExtendedKeyUsage: lambda e: [oid_label(o) for o in e],
    x509.SubjectAlternativeName: lambda e: [format_general_name(n) for n in e],
    x509.IssuerAlternativeName: lambda e: [format_general_name(n) for n in e],
    x509.BasicConstraints: _basic_constraints,
    x509.SubjectKeyIdentifier: lambda e: [hex_bytes(e.digest)],
    x509.AuthorityKeyIdentifier: _aki,
}


def _raw_lines(value: x509.ExtensionType) -> list[str]:
    if isinstance(value, x509.UnrecognizedExtension):
        return [hex_bytes(value.value)]
    try:
        return [hex_bytes(value.public_bytes())]
    except Exception:  # noqa: BLE001 - qualunque errore della libreria: mostriamo solo l'OID
        return ["(contenuto non visualizzabile)"]


def describe_extensions(cert: x509.Certificate) -> tuple[ExtensionInfo, ...]:
    return describe_extension_list(cert.extensions)


def describe_extension_list(extensions: x509.Extensions) -> tuple[ExtensionInfo, ...]:
    result = []
    for ext in extensions:
        decoder = _DECODERS.get(type(ext.value))
        decoded = decoder is not None
        values = decoder(ext.value) if decoder else _raw_lines(ext.value)
        name = ext.oid._name
        result.append(
            ExtensionInfo(
                oid=ext.oid.dotted_string,
                name=ext.oid.dotted_string if name == _UNKNOWN else name,
                critical=ext.critical,
                values=tuple(values),
                decoded=decoded,
            )
        )
    return tuple(result)
