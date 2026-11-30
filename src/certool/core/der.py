"""Lettore DER minimale: serve a riconoscere la struttura di un oggetto, non a decodificarlo."""

from dataclasses import dataclass

TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_OID = 0x06
TAG_SEQUENCE = 0x30


@dataclass(frozen=True)
class Tlv:
    tag: int
    value: bytes
    offset: int = 0  # posizione del primo byte (il tag) nei dati complessivi
    header_length: int = 0  # byte occupati da tag e lunghezza


def _read_tlv(data: bytes, offset: int, base: int = 0) -> tuple[Tlv, int] | None:
    """Legge un TLV a `offset`. Restituisce (tlv, offset successivo) o None se malformato.

    `base` è la posizione di `data` nei dati complessivi, per calcolare `Tlv.offset`.
    """
    if offset + 2 > len(data):
        return None
    tag = data[offset]
    if tag & 0x1F == 0x1F:  # tag a più byte: non gestito
        return None
    length = data[offset + 1]
    pos = offset + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            return None
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        return None
    return Tlv(tag, data[pos:end], base + offset, pos - offset), end


def parse_single(data: bytes) -> Tlv | None:
    """Il TLV che occupa esattamente tutti i byte, oppure None."""
    result = _read_tlv(data, 0)
    if result is None or result[1] != len(data):
        return None
    return result[0]


def children(tlv: Tlv, *, any_constructed: bool = False) -> list[Tlv] | None:
    """I TLV contenuti in una SEQUENCE (o in qualsiasi tipo costruito, se richiesto).

    None se il TLV non è del tipo giusto o se il contenuto è malformato.
    """
    if tlv.tag != TAG_SEQUENCE and not (any_constructed and tlv.tag & 0x20):
        return None
    items: list[Tlv] = []
    offset = 0
    while offset < len(tlv.value):
        result = _read_tlv(tlv.value, offset)
        if result is None:
            return None
        items.append(result[0])
        offset = result[1]
    return items


def decode_oid(value: bytes) -> str:
    """Contenuto di un OBJECT IDENTIFIER in forma puntata, es. 1.2.840.113549."""
    subidentifiers: list[int] = []
    number = 0
    for byte in value:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            subidentifiers.append(number)
            number = 0
    if not subidentifiers:
        return ""
    first = subidentifiers[0]  # codifica i primi due archi: 40 * arco1 + arco2 (arco1 <= 2)
    arc1 = min(first // 40, 2)
    return ".".join(str(p) for p in [arc1, first - 40 * arc1, *subidentifiers[1:]])


def encode_tlv(tag: int, value: bytes) -> bytes:
    """Un TLV DER con la lunghezza nella forma più corta."""
    length = len(value)
    if length < 0x80:
        header = bytes([tag, length])
    else:
        size = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([tag, 0x80 | len(size)]) + size
    return header + value


def parse_all(data: bytes, base: int = 0) -> list[Tlv] | None:
    """Tutti i TLV consecutivi in `data`, oppure None se non sono ben formati.

    `base` è la posizione di `data` nei dati complessivi (per `Tlv.offset`).
    """
    items: list[Tlv] = []
    offset = 0
    while offset < len(data):
        result = _read_tlv(data, offset, base)
        if result is None:
            return None
        items.append(result[0])
        offset = result[1]
    return items


def encode_oid(dotted: str) -> bytes:
    """Un OBJECT IDENTIFIER DER completo (tag, lunghezza e contenuto) da forma puntata."""
    arcs = [int(a) for a in dotted.split(".")]
    content = bytearray()
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        content.extend(reversed(chunk))
    return encode_tlv(TAG_OID, bytes(content))
