"""Pannello dei dettagli: riepilogo, albero completo e testo."""

from PySide6.QtWidgets import QTabWidget

from certool.services.models import CertInfo, CsrInfo, DetailNode, ExpiryInfo
from certool.ui.cert_detail_view import CertDetailView
from certool.ui.text_view import DetailTextView
from certool.ui.tree_view import DetailTreeView


class DetailPanel(QTabWidget):
    def __init__(self) -> None:
        super().__init__()
        self.summary = CertDetailView()
        self.tree = DetailTreeView()
        self.text = DetailTextView()
        self.asn1 = DetailTreeView(expand_depth=2)
        self.addTab(self.summary, "Riepilogo")
        self.addTab(self.tree, "Tutti i campi")
        self.addTab(self.text, "Testo")
        self.addTab(self.asn1, "ASN.1")

    def clear(self) -> None:
        self.summary.clear()
        self.tree.clear()
        self.text.clear()
        self.asn1.clear()

    def show_certificate(
        self,
        info: CertInfo,
        expiry: ExpiryInfo,
        chain_text: str | None,
        nodes: tuple[DetailNode, ...],
        asn1: tuple[DetailNode, ...],
    ) -> None:
        self.summary.show_certificate(info, expiry, chain_text)
        self.tree.set_nodes(nodes)
        self.asn1.set_nodes(asn1)
        self.text.set_nodes(nodes, _file_stem(info))

    def show_csr(
        self, info: CsrInfo, nodes: tuple[DetailNode, ...], asn1: tuple[DetailNode, ...]
    ) -> None:
        self.summary.show_csr(info)
        self.tree.set_nodes(nodes)
        self.asn1.set_nodes(asn1)
        self.text.set_nodes(nodes, "richiesta")


def _file_stem(info: CertInfo) -> str:
    cn = next((a.value for a in info.subject_attributes if a.label == "commonName"), "")
    cleaned = "".join(c if c.isalnum() or c in "-_." else "_" for c in cn).strip("_")
    return cleaned or "certificato"
