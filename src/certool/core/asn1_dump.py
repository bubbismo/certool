"""Decodifica di strutture DER in un albero leggibile.

Due modalità:
- compatta (predefinita): per le estensioni di cui non conosciamo la struttura. Limita
  profondità, numero di elementi e lunghezza degli esadecimali.
- completa (`full=True`): per la scheda ASN.1. Mostra tutto, senza tagli, e per ogni
  elemento la posizione (@offset), la lunghezza dell'intestazione (hl) e del contenuto (l),
  come fa `openssl asn1parse`.

Non solleva mai eccezioni: ciò che non si decodifica viene mostrato in esadecimale.
"""

from dataclasses import dataclass

from certool.core import der
from certool.core.models import DetailNode
from certool.core.oids import oid_text

MAX_DEPTH = 12
MAX_NODES = 400
FULL_MAX_DEPTH = 64
FULL_MAX_NODES = 50_000
HEX_LIMIT = 64

_TAG_BOOLEAN = 0x01
_TAG_NULL = 0x05
_TAG_ENUMERATED = 0x0A
_STRING_TAGS = {
    0x0C: ("UTF8String", "utf-8"),
    0x12: ("NumericString", "ascii"),
    0x13: ("PrintableString", "ascii"),
    0x14: ("T61String", "latin-1"),
    0x16: ("IA5String", "ascii"),
    0x1A: ("VisibleString", "ascii"),
    0x1E: ("BMPString", "utf-16-be"),
}
# Tag con cui può iniziare una struttura annidata in un OCTET STRING / BIT STRING
_NESTABLE_TAGS = frozenset(
    {0x30, 0x31, 0x02, 0x06, 0x0C, 0x13, 0x16, 0x17, 0x18, 0xA0, 0xA1, 0xA2, 0xA3}
)
_TIME_TAGS = {0x17: "UTCTime", 0x18: "GeneralizedTime"}


def hex_text(data: bytes, limit: int | None = HEX_LIMIT) -> str:
    """Esadecimale con i due punti; se `limit` è None non tronca."""
    shown = data if limit is None else data[:limit]
    text = ":".join(f"{b:02X}" for b in shown)
    return text + (f"… ({len(data)} byte)" if limit is not None and len(data) > limit else "")


@dataclass
class _Context:
    full: bool
    nodes: int = 0

    @property
    def max_depth(self) -> int:
        return FULL_MAX_DEPTH if self.full else MAX_DEPTH

    @property
    def max_nodes(self) -> int:
        return FULL_MAX_NODES if self.full else MAX_NODES

    @property
    def hex_limit(self) -> int | None:
        return None if self.full else HEX_LIMIT


def _integer_text(value: bytes, ctx: _Context) -> str:
    number = int.from_bytes(value, "big", signed=True)
    if len(value) <= 8:
        return str(number)
    return f"{hex_text(value, ctx.hex_limit)} (intero di {len(value)} byte)"


def _try_nested(value: bytes, base: int) -> list[der.Tlv] | None:
    """I TLV contenuti in `value` se sembra DER ben formato, altrimenti None."""
    if len(value) < 2 or value[0] not in _NESTABLE_TAGS:
        return None
    items = der.parse_all(value, base)
    return items or None


def _node(tlv: der.Tlv, depth: int, ctx: _Context) -> DetailNode:
    ctx.nodes += 1
    if ctx.nodes > ctx.max_nodes:
        return DetailNode("… (altri elementi omessi)")
    node = _decode(tlv, depth, ctx)
    if not ctx.full:
        return node
    meta = f"@{tlv.offset} hl={tlv.header_length} l={len(tlv.value)}"
    return DetailNode(f"{node.label}  [{meta}]", node.value, node.children)


def _decode(tlv: der.Tlv, depth: int, ctx: _Context) -> DetailNode:
    tag = tlv.tag
    if tag == der.TAG_INTEGER:
        return DetailNode("INTEGER", _integer_text(tlv.value, ctx))
    if tag == _TAG_BOOLEAN:
        return DetailNode("BOOLEAN", "TRUE" if tlv.value and tlv.value[0] else "FALSE")
    if tag == _TAG_ENUMERATED:
        return DetailNode("ENUMERATED", str(int.from_bytes(tlv.value, "big", signed=True)))
    if tag == _TAG_NULL:
        return DetailNode("NULL")
    if tag == der.TAG_OID:
        return DetailNode("OID", oid_text(der.decode_oid(tlv.value)))
    if tag in _STRING_TAGS:
        name, codec = _STRING_TAGS[tag]
        return DetailNode(name, repr(tlv.value.decode(codec, errors="replace")))
    if tag in _TIME_TAGS:
        return DetailNode(_TIME_TAGS[tag], tlv.value.decode("ascii", errors="replace"))
    if tag == der.TAG_BIT_STRING:
        return _bit_string(tlv, depth, ctx)
    if tag == der.TAG_OCTET_STRING:
        return _octet_string(tlv, depth, ctx)
    if tag in (der.TAG_SEQUENCE, 0x31) or tag & 0x20:
        return _constructed(tlv, depth, ctx)
    return _primitive(tlv, ctx)


def _tag_label(tag: int) -> str:
    if tag == der.TAG_SEQUENCE:
        return "SEQUENCE"
    if tag == 0x31:
        return "SET"
    if tag & 0xC0 == 0x80:  # classe contestuale
        return f"[{tag & 0x1F}]"
    if tag & 0xC0 == 0x40:
        return f"[APPLICATION {tag & 0x1F}]"
    return f"tag 0x{tag:02X}"


def _constructed(tlv: der.Tlv, depth: int, ctx: _Context) -> DetailNode:
    label = _tag_label(tlv.tag)
    items = der.parse_all(tlv.value, tlv.offset + tlv.header_length)
    if items is None or depth >= ctx.max_depth:
        return DetailNode(label, hex_text(tlv.value, ctx.hex_limit))
    return DetailNode(label, "", tuple(_node(i, depth + 1, ctx) for i in items))


def _primitive(tlv: der.Tlv, ctx: _Context) -> DetailNode:
    label = _tag_label(tlv.tag)
    text = _printable(tlv.value)
    return DetailNode(label, hex_text(tlv.value, ctx.hex_limit) + (f"  «{text}»" if text else ""))


def _printable(value: bytes) -> str:
    if value and all(32 <= b < 127 for b in value):
        return value.decode("ascii")
    return ""


def _bit_string(tlv: der.Tlv, depth: int, ctx: _Context) -> DetailNode:
    if not tlv.value:
        return DetailNode("BIT STRING", "(vuota)")
    unused, content = tlv.value[0], tlv.value[1:]
    bits = "".join(f"{b:08b}" for b in content)
    bits = bits[: len(bits) - unused] if unused else bits
    shown = bits if len(bits) <= 64 else hex_text(content, ctx.hex_limit)
    node = DetailNode("BIT STRING", shown)
    start = tlv.offset + tlv.header_length + 1  # dopo il byte dei bit inutilizzati
    nested = _try_nested(content, start) if unused == 0 and depth < ctx.max_depth else None
    if nested:
        return DetailNode(node.label, node.value, tuple(_node(i, depth + 1, ctx) for i in nested))
    return node


def _octet_string(tlv: der.Tlv, depth: int, ctx: _Context) -> DetailNode:
    start = tlv.offset + tlv.header_length
    nested = _try_nested(tlv.value, start) if depth < ctx.max_depth else None
    if nested:
        return DetailNode("OCTET STRING", "", tuple(_node(i, depth + 1, ctx) for i in nested))
    text = _printable(tlv.value)
    value = hex_text(tlv.value, ctx.hex_limit) + (f"  «{text}»" if text else "")
    return DetailNode("OCTET STRING", value)


def dump_der(data: bytes, *, full: bool = False) -> tuple[DetailNode, ...]:
    """Albero dei contenuti di `data` (uno o più TLV consecutivi).

    Con `full=True` nessun taglio e con posizioni e lunghezze (vedi il docstring del modulo).
    """
    items = der.parse_all(data)
    limit = None if full else HEX_LIMIT
    if not items:
        return (DetailNode("Dati non decodificabili", hex_text(data, limit)),)
    ctx = _Context(full)
    return tuple(_node(item, 0, ctx) for item in items)
