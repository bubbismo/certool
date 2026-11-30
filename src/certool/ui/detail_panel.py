"""Pannello dei dettagli: riepilogo, albero completo e testo."""

from PySide6.QtWidgets import QTabWidget

from certool.services.conformity import ConformityReport
from certool.services.models import (
    CertInfo,
    CrlInfo,
    CsrInfo,
    DetailNode,
    ExpiryInfo,
    OcspInfo,
    RevokedItem,
    TimestampInfo,
)
from certool.ui.cert_detail_view import CertDetailView
from certool.ui.conformity_view import ConformityView
from certool.ui.revoked_view import RevokedView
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
        self.revoked = RevokedView()
        self._revoked_index = self.addTab(self.revoked, "Revocati")
        self.setTabVisible(self._revoked_index, False)  # solo per le CRL
        self.conformity = ConformityView()
        self._conformity_index = self.addTab(self.conformity, "Conformità")
        self.setTabVisible(self._conformity_index, False)  # solo per i certificati

    def clear(self) -> None:
        self.summary.clear()
        self.tree.clear()
        self.text.clear()
        self.asn1.clear()
        self.revoked.clear()
        self.conformity.clear()

    def show_certificate(
        self,
        info: CertInfo,
        expiry: ExpiryInfo,
        chain_text: str | None,
        nodes: tuple[DetailNode, ...],
        asn1: tuple[DetailNode, ...],
        conformity: ConformityReport | None = None,
    ) -> None:
        self._show_revoked_tab(False)
        self._set_conformity_tab(conformity is not None)
        if conformity is not None:
            self.conformity.show_report(conformity)
        self.summary.show_certificate(info, expiry, chain_text)
        self.tree.set_nodes(nodes)
        self.asn1.set_nodes(asn1)
        self.text.set_nodes(nodes, _file_stem(info))

    def show_csr(
        self, info: CsrInfo, nodes: tuple[DetailNode, ...], asn1: tuple[DetailNode, ...]
    ) -> None:
        self._show_revoked_tab(False)
        self._set_conformity_tab(False)
        self.summary.show_csr(info)
        self.tree.set_nodes(nodes)
        self.asn1.set_nodes(asn1)
        self.text.set_nodes(nodes, "richiesta")

    def show_crl(
        self,
        info: CrlInfo,
        signature_text: str,
        signature_color: str | None,
        nodes: tuple[DetailNode, ...],
        asn1: tuple[DetailNode, ...],
        revoked: tuple[RevokedItem, ...],
    ) -> None:
        self._show_revoked_tab(True)
        self.summary.show_crl(info, signature_text, signature_color)
        self.tree.set_nodes(nodes)
        self.asn1.set_nodes(asn1)
        self.text.set_nodes(nodes, "crl")
        self.revoked.set_items(revoked)

    def show_ocsp(
        self,
        info: OcspInfo,
        signature_text: str,
        signature_color: str | None,
        nodes: tuple[DetailNode, ...],
        asn1: tuple[DetailNode, ...],
    ) -> None:
        self._show_revoked_tab(False)
        self._set_conformity_tab(False)
        self.summary.show_ocsp(info, signature_text, signature_color)
        self.tree.set_nodes(nodes)
        self.asn1.set_nodes(asn1)
        self.text.set_nodes(nodes, "risposta-ocsp")

    def show_timestamp(
        self,
        info: TimestampInfo,
        imprint_text: str,
        imprint_color: str | None,
        nodes: tuple[DetailNode, ...],
        asn1: tuple[DetailNode, ...],
    ) -> None:
        self._show_revoked_tab(False)
        self._set_conformity_tab(False)
        self.summary.show_timestamp(info, imprint_text, imprint_color)
        self.tree.set_nodes(nodes)
        self.asn1.set_nodes(asn1)
        self.text.set_nodes(nodes, "marca-temporale")

    def update_ocsp_signature(self, info: OcspInfo, text: str, color: str | None) -> None:
        """Aggiorna solo la riga della firma nel riepilogo (dopo la verifica con la CA)."""
        self.summary.show_ocsp(info, text, color)

    def update_crl_signature(self, info: CrlInfo, text: str, color: str | None) -> None:
        """Aggiorna solo la riga della firma nel riepilogo (dopo la verifica con la CA)."""
        self.summary.show_crl(info, text, color)

    def _show_revoked_tab(self, visible: bool) -> None:
        self.setTabVisible(self._revoked_index, visible)
        if not visible and self.currentIndex() == self._revoked_index:
            self.setCurrentIndex(0)
        if visible:  # le altre viste (CRL...) non hanno la scheda di conformità
            self._set_conformity_tab(False)

    def _set_conformity_tab(self, visible: bool) -> None:
        self.setTabVisible(self._conformity_index, visible)
        if not visible and self.currentIndex() == self._conformity_index:
            self.setCurrentIndex(0)


def _file_stem(info: CertInfo) -> str:
    cn = next((a.value for a in info.subject_attributes if a.label == "commonName"), "")
    cleaned = "".join(c if c.isalnum() or c in "-_." else "_" for c in cn).strip("_")
    return cleaned or "certificato"
