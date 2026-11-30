"""Scheda «Revocati» di una CRL: elenco completo con ricerca per numero di serie."""

from PySide6.QtWidgets import (
    QHeaderView,
    QLabel,
    QLineEdit,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from certool.services.crl import search_items
from certool.services.models import RevokedItem

_HEADERS = ["Numero di serie (hex)", "Decimale", "Data di revoca", "Motivo", "Data di invalidità"]
MAX_ROWS_SHOWN = (
    5000  # oltre, si invita ad affinare la ricerca: una tabella enorme è inutilizzabile
)


def _date(value: object) -> str:
    return value.strftime("%d/%m/%Y %H:%M:%S UTC") if value is not None else ""  # type: ignore[attr-defined]


class RevokedView(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self._items: tuple[RevokedItem, ...] = ()
        layout = QVBoxLayout(self)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Cerca per numero di serie (esadecimale o decimale)...")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._fill)
        layout.addWidget(self.search)
        self.count = QLabel()
        layout.addWidget(self.count)
        self.table = QTableWidget(0, len(_HEADERS))
        self.table.setHorizontalHeaderLabels(_HEADERS)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setStretchLastSection(True)
        for column, width in enumerate((260, 200, 170, 200)):
            self.table.setColumnWidth(column, width)
        layout.addWidget(self.table)

    def set_items(self, items: tuple[RevokedItem, ...]) -> None:
        self._items = items
        self.search.clear()
        self._fill()

    def clear(self) -> None:
        self.set_items(())

    def _fill(self) -> None:
        found = search_items(self._items, self.search.text())
        shown = found[:MAX_ROWS_SHOWN]
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(len(shown))
        for row, item in enumerate(shown):
            values = [
                item.serial_hex,
                item.serial_decimal,
                _date(item.date),
                item.reason or "",
                _date(item.invalidity_date),
            ]
            for column, text in enumerate(values):
                self.table.setItem(row, column, QTableWidgetItem(text))
        self.table.setUpdatesEnabled(True)
        total = len(self._items)
        if len(found) > len(shown):
            text = (
                f"{len(found)} voci trovate su {total}: ne mostro le prime {len(shown)}. "
                "Restringi la ricerca."
            )
        elif self.search.text().strip():
            text = f"{len(found)} voci trovate su {total}."
        else:
            text = f"{total} certificati revocati."
        self.count.setText(text)

    def row_serials(self) -> list[str]:
        return [self.table.item(r, 0).text() for r in range(self.table.rowCount())]  # type: ignore[union-attr]
