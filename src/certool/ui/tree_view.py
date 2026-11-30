"""Vista ad albero dei campi di un certificato, con filtro e copia dei valori."""

from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QAction, QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMenu,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from certool.services.models import DetailNode, flatten_nodes

_NODE_ROLE = Qt.ItemDataRole.UserRole


def _build_item(node: DetailNode) -> QTreeWidgetItem:
    item = QTreeWidgetItem([node.label, node.value])
    item.setData(0, _NODE_ROLE, node)
    if node.value:
        item.setToolTip(1, node.value)  # il valore può essere lungo (es. modulo RSA)
    for child in node.children:
        item.addChild(_build_item(child))
    return item


def _node_of(item: QTreeWidgetItem) -> DetailNode:
    node = item.data(0, _NODE_ROLE)
    assert isinstance(node, DetailNode)
    return node


def _matches(item: QTreeWidgetItem, text: str) -> bool:
    return text in item.text(0).lower() or text in item.text(1).lower()


class DetailTreeView(QWidget):
    def __init__(self, expand_depth: int = 0) -> None:
        """`expand_depth`: quanti livelli sono aperti di partenza (0 = solo il primo)."""
        super().__init__()
        self._expand_depth = expand_depth
        self._nodes: tuple[DetailNode, ...] = ()
        layout = QVBoxLayout(self)

        bar = QHBoxLayout()
        self._filter = QLineEdit()
        self._filter.setPlaceholderText("Filtra per nome o valore...")
        self._filter.setClearButtonEnabled(True)
        self._filter.textChanged.connect(self._apply_filter)
        expand = QPushButton("Espandi tutto")
        expand.clicked.connect(self._expand_all)
        collapse = QPushButton("Comprimi")
        collapse.clicked.connect(self._collapse)
        copy_all = QPushButton("Copia tutto")
        copy_all.clicked.connect(self.copy_all)
        bar.addWidget(self._filter)
        bar.addWidget(expand)
        bar.addWidget(collapse)
        bar.addWidget(copy_all)
        layout.addLayout(bar)

        self._tree = QTreeWidget()
        self._tree.setHeaderLabels(["Campo", "Valore"])
        self._tree.setAlternatingRowColors(True)
        self._tree.setUniformRowHeights(True)
        self._tree.setSelectionMode(QTreeWidget.SelectionMode.ExtendedSelection)
        header = self._tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._tree.setColumnWidth(0, 340)
        self._tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tree.customContextMenuRequested.connect(self._show_menu)
        layout.addWidget(self._tree)

        copy_shortcut = QShortcut(QKeySequence.StandardKey.Copy, self._tree)
        copy_shortcut.setContext(Qt.ShortcutContext.WidgetShortcut)
        copy_shortcut.activated.connect(self.copy_values)

    # --- contenuto ---

    def set_nodes(self, nodes: tuple[DetailNode, ...]) -> None:
        self._filter.clear()
        self._tree.clear()
        self._nodes = nodes
        for node in nodes:
            self._tree.addTopLevelItem(_build_item(node))
        self._tree.expandToDepth(self._expand_depth)

    def clear(self) -> None:
        self._filter.clear()
        self._tree.clear()
        self._nodes = ()

    def top_level_labels(self) -> list[str]:
        return [item.text(0) for item in self._top_items()]

    def _top_items(self) -> list[QTreeWidgetItem]:
        items = [self._tree.topLevelItem(i) for i in range(self._tree.topLevelItemCount())]
        return [item for item in items if item is not None]

    def _expand_all(self) -> None:
        self._tree.expandAll()

    def _collapse(self) -> None:
        self._tree.collapseAll()
        self._tree.expandToDepth(self._expand_depth)

    # --- filtro ---

    def _apply_filter(self, text: str) -> None:
        needle = text.strip().lower()
        for item in self._top_items():
            self._filter_item(item, needle, ancestor_match=False)
        if not needle:
            self._tree.expandToDepth(self._expand_depth)

    def _filter_item(self, item: QTreeWidgetItem, needle: str, ancestor_match: bool) -> bool:
        """Mostra `item` se lui, un suo antenato o un discendente corrisponde. True se visibile."""
        children = [item.child(i) for i in range(item.childCount())]
        kids = [c for c in children if c is not None]
        if not needle:
            item.setHidden(False)
            for child in kids:
                self._filter_item(child, needle, False)
            return True
        own = ancestor_match or _matches(item, needle)
        child_visible = False
        for child in kids:
            child_visible |= self._filter_item(child, needle, own)
        visible = own or child_visible
        item.setHidden(not visible)
        item.setExpanded(child_visible)  # apre solo i rami con un discendente che corrisponde
        return visible

    # --- copia ---

    def _selected(self) -> list[QTreeWidgetItem]:
        return [i for i in self._tree.selectedItems() if not i.isHidden()]

    def copy_all(self) -> None:
        """Copia l'intero albero come testo con i rientri."""
        QGuiApplication.clipboard().setText("\n".join(flatten_nodes(self._nodes)))

    def copy_values(self) -> None:
        """Copia i valori degli elementi selezionati (uno per riga)."""
        values = [i.text(1) or i.text(0) for i in self._selected()]
        QGuiApplication.clipboard().setText("\n".join(values))

    def copy_lines(self) -> None:
        """Copia «campo: valore» degli elementi selezionati."""
        QGuiApplication.clipboard().setText("\n".join(_node_of(i).text() for i in self._selected()))

    def copy_branch(self) -> None:
        """Copia gli elementi selezionati con tutti i loro discendenti, con i rientri."""
        lines: list[str] = []
        for item in self._selected():
            lines.extend(flatten_nodes((_node_of(item),)))
        QGuiApplication.clipboard().setText("\n".join(lines))

    def _show_menu(self, position: QPoint) -> None:
        item = self._tree.itemAt(position)
        if item is None:
            return
        if item not in self._tree.selectedItems():
            self._tree.clearSelection()
            item.setSelected(True)
        menu = QMenu(self)
        for label, handler in (
            ("Copia il valore", self.copy_values),
            ("Copia «campo: valore»", self.copy_lines),
            ("Copia il ramo (con i sotto-elementi)", self.copy_branch),
        ):
            action = QAction(label, menu)
            action.triggered.connect(handler)
            menu.addAction(action)
        menu.exec(self._tree.viewport().mapToGlobal(position))
