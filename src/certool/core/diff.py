"""Confronto campo per campo tra due alberi di dettagli (per esempio due certificati).

I campi si abbinano per nome, non per posizione: due certificati con le estensioni in
ordine diverso risultano uguali. Il nome ignora il numero di elementi «(3)» e il
marcatore «[critica]», così un'estensione che diventa critica si vede come modificata
e non come sparita e ricomparsa.
"""

import re
from dataclasses import dataclass
from enum import Enum

from certool.core.models import DetailNode

_COUNT_SUFFIX = re.compile(r"\s*\(\d+\)$")
_CRITICAL_MARK = " [critica]"


class DiffStatus(Enum):
    SAME = "uguale"
    CHANGED = "diverso"
    ONLY_A = "solo in A"
    ONLY_B = "solo in B"


@dataclass(frozen=True)
class DiffNode:
    """Un campo confrontato. I valori mancanti sono None (campo assente da quel lato)."""

    label: str  # etichetta del lato A (o del B se manca in A)
    status: DiffStatus  # stato del campo stesso, senza contare i sotto-campi
    value_a: str | None
    value_b: str | None
    children: tuple["DiffNode", ...] = ()
    label_b: str | None = None  # solo se l'etichetta differisce (es. «[critica]» aggiunto)

    @property
    def has_differences(self) -> bool:
        """True se differisce il campo o uno dei sotto-campi."""
        return self.status is not DiffStatus.SAME or any(c.has_differences for c in self.children)


@dataclass(frozen=True)
class DiffCounts:
    same: int
    changed: int
    only_a: int
    only_b: int

    @property
    def differences(self) -> int:
        return self.changed + self.only_a + self.only_b


def compare_trees(a: tuple[DetailNode, ...], b: tuple[DetailNode, ...]) -> tuple[DiffNode, ...]:
    """Confronta due liste di nodi dello stesso livello."""
    return _compare_level(a, b)


def count_differences(nodes: tuple[DiffNode, ...]) -> DiffCounts:
    """Conta i campi per stato, a tutti i livelli (ogni campo si conta una volta)."""
    totals = {status: 0 for status in DiffStatus}

    def walk(items: tuple[DiffNode, ...]) -> None:
        for node in items:
            totals[node.status] += 1
            walk(node.children)

    walk(nodes)
    return DiffCounts(
        totals[DiffStatus.SAME],
        totals[DiffStatus.CHANGED],
        totals[DiffStatus.ONLY_A],
        totals[DiffStatus.ONLY_B],
    )


def filter_differences(nodes: tuple[DiffNode, ...]) -> tuple[DiffNode, ...]:
    """Tiene solo i rami con almeno una differenza (i sotto-campi uguali restano nascosti)."""
    result = []
    for node in nodes:
        if not node.has_differences:
            continue
        kept = node.children
        if node.status is DiffStatus.SAME or node.status is DiffStatus.CHANGED:
            kept = filter_differences(node.children)
        result.append(
            DiffNode(node.label, node.status, node.value_a, node.value_b, kept, node.label_b)
        )
    return tuple(result)


def render_diff_text(
    nodes: tuple[DiffNode, ...], name_a: str, name_b: str, *, only_differences: bool = False
) -> str:
    """Il confronto come testo. Segni: «=» uguale, «≠» diverso, «-» solo in A, «+» solo in B."""
    shown = filter_differences(nodes) if only_differences else nodes
    counts = count_differences(nodes)
    lines = [
        f"A: {name_a}",
        f"B: {name_b}",
        f"Campi uguali: {counts.same}; diversi: {counts.changed}; "
        f"solo in A: {counts.only_a}; solo in B: {counts.only_b}",
        "",
    ]
    _render(shown, 0, lines)
    return "\n".join(lines) + "\n"


def _render(nodes: tuple[DiffNode, ...], depth: int, lines: list[str]) -> None:
    pad = "  " * depth
    for node in nodes:
        label = node.label if node.label_b is None else f"{node.label} → {node.label_b}"
        if node.status is DiffStatus.SAME:
            text = f"= {label}" + (f": {node.value_a}" if node.value_a else "")
        elif node.status is DiffStatus.CHANGED:
            text = f"≠ {label}: {node.value_a or '(vuoto)'}  →  {node.value_b or '(vuoto)'}"
        elif node.status is DiffStatus.ONLY_A:
            text = f"- {label}" + (f": {node.value_a}" if node.value_a else "") + "  (solo in A)"
        else:
            text = f"+ {label}" + (f": {node.value_b}" if node.value_b else "") + "  (solo in B)"
        lines.append(pad + text)
        _render(node.children, depth + 1, lines)


# --- implementazione ---


def _key(node: DetailNode) -> str:
    label = node.label.removesuffix(_CRITICAL_MARK)
    return _COUNT_SUFFIX.sub("", label)


def _compare_level(a: tuple[DetailNode, ...], b: tuple[DetailNode, ...]) -> tuple[DiffNode, ...]:
    keys: list[str] = []
    for node in (*a, *b):
        key = _key(node)
        if key not in keys:
            keys.append(key)
    out: list[DiffNode] = []
    for key in keys:
        group_a = [n for n in a if _key(n) == key]
        group_b = [n for n in b if _key(n) == key]
        out.extend(_compare_group(group_a, group_b))
    return tuple(out)


def _compare_group(a: list[DetailNode], b: list[DetailNode]) -> list[DiffNode]:
    """Nodi con lo stesso nome: prima gli identici, poi gli altri in ordine, poi gli orfani."""
    pairs: list[tuple[DetailNode | None, DetailNode | None]] = []
    rest_a = list(a)
    rest_b = list(b)
    for node in list(rest_a):
        if node in rest_b:
            rest_b.remove(node)
            rest_a.remove(node)
            pairs.append((node, node))
    while rest_a and rest_b:
        pairs.append((rest_a.pop(0), rest_b.pop(0)))
    pairs.extend((node, None) for node in rest_a)
    pairs.extend((None, node) for node in rest_b)
    # ordine di apparizione nel lato A, poi i soli-B
    order_a = {id(n): i for i, n in enumerate(a)}
    order_b = {id(n): i for i, n in enumerate(b)}
    pairs.sort(key=lambda p: (0, order_a[id(p[0])]) if p[0] is not None else (1, order_b[id(p[1])]))
    return [_pair_to_diff(left, right) for left, right in pairs]


def _pair_to_diff(left: DetailNode | None, right: DetailNode | None) -> DiffNode:
    if left is None and right is not None:
        return _one_sided(right, DiffStatus.ONLY_B)
    if right is None and left is not None:
        return _one_sided(left, DiffStatus.ONLY_A)
    assert left is not None and right is not None
    # il numero di elementi «(3)» di un contenitore segue i sotto-campi: non è una differenza sua
    label_l, label_r = left.label, right.label
    if left.children or right.children:
        label_l, label_r = _COUNT_SUFFIX.sub("", label_l), _COUNT_SUFFIX.sub("", label_r)
    same_label = label_l == label_r
    own_same = same_label and left.value == right.value
    return DiffNode(
        label=left.label,
        status=DiffStatus.SAME if own_same else DiffStatus.CHANGED,
        value_a=left.value,
        value_b=right.value,
        children=_compare_level(left.children, right.children),
        label_b=None if same_label else right.label,
    )


def _one_sided(node: DetailNode, status: DiffStatus) -> DiffNode:
    only_a = status is DiffStatus.ONLY_A
    return DiffNode(
        label=node.label,
        status=status,
        value_a=node.value if only_a else None,
        value_b=None if only_a else node.value,
        children=tuple(_one_sided(c, status) for c in node.children),
    )
