"""Decodifica generica di strutture DER in un albero leggibile.

Serve per le estensioni di cui non conosciamo la struttura: mostra tipi, OID con il nome
(se noto), stringhe e numeri, entrando nelle strutture annidate per quanto possibile.
Non solleva mai eccezioni: ciò che non si decodifica viene mostrato in esadecimale.
"""

from certool.core import der
from certool.core.models import DetailNode
from certool.core.oids import oid_text

MAX_DEPTH = 12
MAX_NODES = 400

_TAG_BOOLEAN = 0x01
_TAG_NULL = 0x05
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


def hex_text(data: bytes, limit: int = 64) -> str:
    text = ":".join(f"{b:02X}" for b in data[:limit])
    return text + (f"… ({len(data)} byte)" if len(data) > limit else "")


def _integer_text(value: bytes) -> str:
    number = int.from_bytes(value, "big", signed=True)
    if len(value) <= 8:
        return str(number)
    return f"{hex_text(value)} (intero di {len(value)} byte)"


def _try_nested(value: bytes) -> list[der.Tlv] | None:
    """I TLV contenuti in `value` se sembra DER ben formato, altrimenti None."""
    if len(value) < 2 or value[0] not in _NESTABLE_TAGS:
        return None
    items = der.parse_all(value)
    return items or None


class _Budget:
    def __init__(self) -> None:
        self.nodes = 0


def _node(tlv: der.Tlv, depth: int, budget: _Budget) -> DetailNode:
    budget.nodes += 1
    tag = tlv.tag
    if budget.nodes > MAX_NODES:
        return DetailNode("… (altri elementi omessi)")
    if tag == der.TAG_INTEGER:
        return DetailNode("INTEGER", _integer_text(tlv.value))
    if tag == _TAG_BOOLEAN:
        return DetailNode("BOOLEAN", "TRUE" if tlv.value and tlv.value[0] else "FALSE")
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
        return _bit_string(tlv, depth, budget)
    if tag == der.TAG_OCTET_STRING:
        return _octet_string(tlv, depth, budget)
    if tag in (der.TAG_SEQUENCE, 0x31) or tag & 0x20:
        return _constructed(tlv, depth, budget)
    return _primitive(tlv)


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


def _constructed(tlv: der.Tlv, depth: int, budget: _Budget) -> DetailNode:
    label = _tag_label(tlv.tag)
    items = der.parse_all(tlv.value)
    if items is None or depth >= MAX_DEPTH:
        return DetailNode(label, hex_text(tlv.value))
    return DetailNode(label, "", tuple(_node(i, depth + 1, budget) for i in items))


def _primitive(tlv: der.Tlv) -> DetailNode:
    label = _tag_label(tlv.tag)
    text = _printable(tlv.value)
    return DetailNode(label, f"{hex_text(tlv.value)}" + (f"  «{text}»" if text else ""))


def _printable(value: bytes) -> str:
    if value and all(32 <= b < 127 for b in value):
        return value.decode("ascii")
    return ""


def _bit_string(tlv: der.Tlv, depth: int, budget: _Budget) -> DetailNode:
    if not tlv.value:
        return DetailNode("BIT STRING", "(vuota)")
    unused, content = tlv.value[0], tlv.value[1:]
    bits = "".join(f"{b:08b}" for b in content)
    bits = bits[: len(bits) - unused] if unused else bits
    node = DetailNode("BIT STRING", bits if len(bits) <= 64 else hex_text(content))
    nested = _try_nested(content) if unused == 0 and depth < MAX_DEPTH else None
    if nested:
        return DetailNode(
            node.label, node.value, tuple(_node(i, depth + 1, budget) for i in nested)
        )
    return node


def _octet_string(tlv: der.Tlv, depth: int, budget: _Budget) -> DetailNode:
    nested = _try_nested(tlv.value) if depth < MAX_DEPTH else None
    if nested:
        return DetailNode("OCTET STRING", "", tuple(_node(i, depth + 1, budget) for i in nested))
    text = _printable(tlv.value)
    value = hex_text(tlv.value) + (f"  «{text}»" if text else "")
    return DetailNode("OCTET STRING", value)


def dump_der(data: bytes) -> tuple[DetailNode, ...]:
    """Albero dei contenuti di `data` (uno o più TLV consecutivi)."""
    items = der.parse_all(data)
    if not items:
        return (DetailNode("Dati non decodificabili", hex_text(data)),)
    budget = _Budget()
    return tuple(_node(item, 0, budget) for item in items)
