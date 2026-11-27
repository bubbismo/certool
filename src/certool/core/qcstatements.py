"""Decodifica dell'estensione QCStatements (RFC 3739, ETSI EN 319 412-5, ETSI TS 119 495)."""

from collections.abc import Callable

from certool.core import der
from certool.core.asn1_dump import dump_der
from certool.core.models import DetailNode
from certool.core.oids import oid_text

OID_QC_STATEMENTS = "1.3.6.1.5.5.7.1.3"

_TAG_INTEGER = der.TAG_INTEGER


def _items(tlv: der.Tlv) -> list[der.Tlv]:
    kids = der.children(tlv, any_constructed=True)
    if kids is None:
        raise ValueError("struttura non valida")
    return kids


def _text(tlv: der.Tlv) -> str:
    return tlv.value.decode("utf-8", errors="replace")


def _int(tlv: der.Tlv) -> int:
    if tlv.tag != _TAG_INTEGER:
        raise ValueError("atteso un INTEGER")
    return int.from_bytes(tlv.value, "big", signed=True)


def _oid(tlv: der.Tlv) -> str:
    if tlv.tag != der.TAG_OID:
        raise ValueError("atteso un OID")
    return der.decode_oid(tlv.value)


def _limit_value(info: der.Tlv) -> list[DetailNode]:
    currency, amount, exponent = _items(info)[:3]
    code = _text(currency) if currency.tag != _TAG_INTEGER else f"codice ISO 4217 {_int(currency)}"
    value = _int(amount) * (10 ** _int(exponent) if _int(exponent) >= 0 else 1)
    suffix = "" if _int(exponent) >= 0 else f" × 10^{_int(exponent)}"
    return [DetailNode("Limite di valore", f"{value}{suffix} {code}")]


def _retention(info: der.Tlv) -> list[DetailNode]:
    return [DetailNode("Conservazione della documentazione", f"{_int(info)} anni")]


def _pds(info: der.Tlv) -> list[DetailNode]:
    nodes = []
    for location in _items(info):
        url, language = _items(location)[:2]
        nodes.append(DetailNode("PDS", f"{_text(url)} ({_text(language)})"))
    return nodes


def _qc_type(info: der.Tlv) -> list[DetailNode]:
    return [DetailNode("Tipo", oid_text(_oid(t))) for t in _items(info)]


def _legislation(info: der.Tlv) -> list[DetailNode]:
    return [DetailNode("Paesi della legislazione", ", ".join(_text(t) for t in _items(info)))]


def _psd2(info: der.Tlv) -> list[DetailNode]:
    roles, ca_name, ca_id = _items(info)[:3]
    role_nodes = []
    for role in _items(roles):
        oid, name = _items(role)[:2]
        role_nodes.append(DetailNode("Ruolo", f"{oid_text(_oid(oid))} - {_text(name)}"))
    return [
        DetailNode("Ruoli del PSP", "", tuple(role_nodes)),
        DetailNode("Autorità competente (nome)", _text(ca_name)),
        DetailNode("Autorità competente (identificativo)", _text(ca_id)),
    ]


# statementId -> (descrizione senza info, decodificatore dell'info)
_SIMPLE = {
    "0.4.0.1862.1.1": "il certificato è qualificato ai sensi del Reg. UE 910/2014 (eIDAS)",
    "0.4.0.1862.1.4": "la chiave privata è su un dispositivo qualificato (QSCD)",
}
_DECODERS: dict[str, Callable[[der.Tlv], list[DetailNode]]] = {
    "0.4.0.1862.1.2": _limit_value,
    "0.4.0.1862.1.3": _retention,
    "0.4.0.1862.1.5": _pds,
    "0.4.0.1862.1.6": _qc_type,
    "0.4.0.1862.1.7": _legislation,
    "0.4.0.19495.2": _psd2,
}


def _statement(tlv: der.Tlv) -> DetailNode:
    parts = _items(tlv)
    statement_id = _oid(parts[0])
    info = parts[1] if len(parts) > 1 else None
    label = oid_text(statement_id)
    if info is None:
        return DetailNode(label, _SIMPLE.get(statement_id, ""))
    decoder = _DECODERS.get(statement_id)
    if decoder is not None:
        try:
            return DetailNode(label, "", tuple(decoder(info)))
        except (ValueError, IndexError):
            pass  # struttura diversa dal previsto: mostra il contenuto in modo generico
    return DetailNode(label, "", dump_der(der.encode_tlv(info.tag, info.value)))


def decode_qc_statements(data: bytes) -> tuple[DetailNode, ...] | None:
    """Albero dei QCStatements, oppure None se `data` non ha la struttura attesa."""
    root = der.parse_single(data)
    if root is None or root.tag != der.TAG_SEQUENCE:
        return None
    try:
        return tuple(_statement(s) for s in _items(root))
    except (ValueError, IndexError):
        return None
