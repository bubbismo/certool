from dataclasses import replace
from pathlib import Path

from PySide6.QtCore import QSignalBlocker
from PySide6.QtGui import QAction, QDragEnterEvent, QDropEvent, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QInputDialog,
    QLabel,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QSplitter,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from certool import __version__
from certool.services.conformity import (
    ConformityReport,
    config_from_settings,
    evaluate_certificate,
)
from certool.services.crl import (
    CrlInspection,
    inspect_crl_bytes,
    inspect_crl_file,
    verify_crl_with_ca_file,
)
from certool.services.csr import CsrInspection, inspect_csr_file
from certool.services.errors import CerToolError, Pkcs12PasswordError, Pkcs12PasswordRequiredError
from certool.services.extraction import ExtractItem, unavailable_reason
from certool.services.inspection import InspectionResult, inspect_file
from certool.services.models import ContentKind, LinkStatus, ResponderRole
from certool.services.ocsp_file import (
    OcspInspection,
    inspect_ocsp_bytes,
    inspect_ocsp_file,
    verify_ocsp_with_ca_file,
)
from certool.services.opening import (
    detect_bytes,
    detect_file,
    is_viewable,
    not_viewable_message,
)
from certool.services.revocation import RevocationMethod
from certool.services.settings import (
    MAX_WARNING_DAYS,
    MIN_WARNING_DAYS,
    Settings,
    data_directory,
    load_settings,
    save_settings,
)
from certool.services.timestamp import (
    TimestampInspection,
    check_timestamp_against_file,
    inspect_timestamp_bytes,
    inspect_timestamp_file,
    recheck_with_certificates,
)
from certool.ui.cert_detail_view import expiry_color
from certool.ui.compare_flow import run_compare
from certool.ui.conformity_options import ConformityOptionsDialog
from certool.ui.convert_flow import run_convert
from certool.ui.csr_flow import run_generate
from certool.ui.detail_panel import DetailPanel
from certool.ui.extract_flow import run_extract
from certool.ui.ocsp_serial_flow import run_ocsp_serial
from certool.ui.p12_create_flow import run_create
from certool.ui.p12_flow import protection_text, run_rewrite
from certool.ui.password_dialog import ask_password
from certool.ui.path_flow import run_path_validation
from certool.ui.qualification_flow import run_qualification
from certool.ui.revocation_flow import run_revocation_check
from certool.ui.theme import apply_theme, status_icon
from certool.ui.trust_dialog import TrustDialog
from certool.ui.trustlist_dialog import TrustListDialog, run_issuer_lookup
from certool.ui.welcome_view import WelcomeView

_EXTRACT_HINTS = {
    ExtractItem.CERTIFICATE: "Salva il certificato selezionato nell'elenco",
    ExtractItem.PUBLIC_KEY: "Salva la chiave pubblica del certificato selezionato",
    ExtractItem.PRIVATE_KEY: "Salva la chiave privata, cifrata con una password o in chiaro",
    ExtractItem.CHAIN: "Salva i certificati CA in un unico file PEM",
}

FILE_FILTER = "Certificati e chiavi (*.p12 *.pfx *.pem *.crt *.cer *.der);;Tutti i file (*.*)"


_NOT_VERIFIED = "Non verificata: usa Verifica → «Verifica la firma con il certificato della CA...»"
_IMPRINT_NOT_CHECKED = (
    "Non confrontata: usa Verifica → «Confronta la marca temporale con un file...»"
)
_OCSP_ROLE_TEXT = {
    ResponderRole.ISSUER: "la CA emittente",
    ResponderRole.DELEGATED: "un risponditore delegato dalla CA",
    ResponderRole.UNVERIFIED: "un firmatario non verificato",
}
_CA_FILE_FILTER = "Certificati (*.cer *.crt *.pem *.der);;Tutti i file (*.*)"


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self._settings = load_settings()
        self.setWindowTitle(f"CerTool {__version__}")
        self.resize(1000, 680)
        self.setAcceptDrops(True)
        self._result: InspectionResult | None = None
        self._source: tuple[Path, str | None] | None = None  # file aperto e sua password
        self._single_view = False  # True con una CSR o una CRL aperta (un solo elemento)
        self._ts: TimestampInspection | None = None  # marca temporale aperta
        self._ts_imprint: tuple[str, str | None] = (_IMPRINT_NOT_CHECKED, None)
        self._ocsp: OcspInspection | None = None  # risposta OCSP aperta (file o scaricata)
        self._crl: CrlInspection | None = None  # CRL aperta (da file o scaricata)
        self._signature_state: tuple[str, str | None] = (_NOT_VERIFIED, None)

        self._placeholder = WelcomeView()

        self._summary = QLabel()
        self._summary.setWordWrap(True)
        self._chain = QListWidget()
        self._chain.currentRowChanged.connect(self._show_selected)
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(10, 10, 6, 10)
        left_layout.setSpacing(8)
        self._list_title = QLabel("Certificati nel file")
        self._list_title.setObjectName("PanelTitle")
        left_layout.addWidget(self._list_title)
        left_layout.addWidget(self._chain)
        left_layout.addWidget(self._summary)
        self._detail = DetailPanel()
        splitter = QSplitter()
        splitter.addWidget(left)
        splitter.addWidget(self._detail)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([280, 720])

        self._stack = QStackedWidget()
        self._stack.addWidget(self._placeholder)
        self._stack.addWidget(splitter)
        self.setCentralWidget(self._stack)

        self._build_menu()
        self._placeholder.open_requested.connect(self._choose_file)
        self._placeholder.csr_requested.connect(self._generate_csr)
        self._placeholder.convert_requested.connect(self._convert)
        self.statusBar().showMessage("Pronto: apri un file (Ctrl+O) o trascinalo qui")

    def _build_menu(self) -> None:
        open_action = QAction("Apri...", self)
        open_action.setShortcut(QKeySequence.StandardKey.Open)
        open_action.triggered.connect(self._choose_file)
        file_menu = self.menuBar().addMenu("File")
        file_menu.addAction(open_action)

        # --- Crea e converti: produce o trasforma file ---
        create_menu = self.menuBar().addMenu("Crea e converti")
        create_menu.addAction("Genera chiave privata e CSR...", self._generate_csr)
        create_menu.addAction("Crea P12 da chiave e certificato...", self._create_p12)
        create_menu.addSeparator()
        create_menu.addAction("Converti formato (PEM / DER / Base64)...", self._convert)
        self._rewrite_action = create_menu.addAction(
            "P12: cambia password o ricifra...", self._rewrite
        )
        self._rewrite_action.setEnabled(False)

        extract_menu = self.menuBar().addMenu("Estrai dal file aperto")
        extract_menu.setToolTipsVisible(True)  # per spiegare perché una voce non è disponibile
        self._extract_actions: dict[ExtractItem, QAction] = {}
        labels = {
            ExtractItem.CERTIFICATE: "Certificato selezionato...",
            ExtractItem.PUBLIC_KEY: "Chiave pubblica del certificato selezionato...",
            ExtractItem.PRIVATE_KEY: "Chiave privata (solo P12)...",
            ExtractItem.CHAIN: "Catena CA...",
        }
        for item, label in labels.items():
            action = extract_menu.addAction(label)
            action.triggered.connect(lambda _=False, i=item: self._extract(i))
            self._extract_actions[item] = action
        self._refresh_extract_actions(None)

        # --- Verifica: controlli sul certificato (o sul file) aperto ---
        check_menu = self.menuBar().addMenu("Verifica")
        check_menu.setToolTipsVisible(True)
        self._path_action = check_menu.addAction(
            "Valida il percorso di certificazione...", self._validate_path
        )
        self._path_action.setToolTip(
            "Controlla firme, validità, vincoli e nomi fino a un'ancora di fiducia scelta da te"
        )
        revocation_menu = check_menu.addMenu("Stato di revoca")
        revocation_menu.setToolTipsVisible(True)
        self._revocation_action = revocation_menu.addAction(
            "Con la CRL...", lambda: self._check_revocation(RevocationMethod.CRL)
        )
        self._revocation_action.setToolTip(
            "Contatta la rete, solo dopo la tua conferma, per scaricare la CRL del certificato"
        )
        self._ocsp_action = revocation_menu.addAction(
            "Con l'OCSP...", lambda: self._check_revocation(RevocationMethod.OCSP)
        )
        self._ocsp_action.setToolTip(
            "Contatta la rete, solo dopo la tua conferma, per interrogare il server OCSP: "
            "il server saprà quale certificato stai controllando"
        )
        self._ocsp_serial_action = revocation_menu.addAction(
            "Con l'OCSP da CA e numero di serie...", lambda: run_ocsp_serial(self)
        )
        self._ocsp_serial_action.setToolTip(
            "Senza il certificato: bastano la CA (da file o dalle liste UE) e il seriale. "
            "Contatta la rete solo dopo la tua conferma"
        )
        check_menu.addSeparator()
        self._verify_signature_action = check_menu.addAction(
            "Verifica la firma con il certificato della CA...", self._verify_signature
        )
        self._verify_signature_action.setToolTip(
            "Disponibile quando è aperta una CRL, una risposta OCSP o una marca temporale"
        )
        self._verify_signature_action.setEnabled(False)
        self._compare_imprint_action = check_menu.addAction(
            "Confronta la marca temporale con un file...", self._compare_timestamp_file
        )
        self._compare_imprint_action.setToolTip("Disponibile quando è aperta una marca temporale")
        self._compare_imprint_action.setEnabled(False)
        check_menu.addSeparator()
        check_menu.addAction("Confronta due certificati...", self._compare)

        # --- Qualificazione UE: eIDAS, liste di fiducia, conformità ETSI ---
        eu_menu = self.menuBar().addMenu("Qualificazione UE")
        eu_menu.setToolTipsVisible(True)
        self._qualification_action = eu_menu.addAction(
            "Rapporto di qualificazione...", self._qualification_report
        )
        self._qualification_action.setToolTip(
            "Riunisce conformità ETSI, percorso, liste di fiducia e (a richiesta) revoca"
        )
        self._issuer_action = eu_menu.addAction(
            "Verifica l'emittente nelle liste di fiducia UE...", self._lookup_issuer
        )
        self._issuer_action.setToolTip(
            "Cerca nelle liste di fiducia importate se l'emittente è un prestatore qualificato"
        )
        eu_menu.addSeparator()
        eu_menu.addAction("Opzioni di conformità ETSI...", self._conformity_options)

        # --- Fiducia: le fonti usate dalle verifiche ---
        trust_menu = self.menuBar().addMenu("Fiducia")
        trust_menu.addAction("Ancore di fiducia...", self._trust_anchors)
        trust_menu.addAction("Liste di fiducia UE...", self._trust_lists)
        self._set_revocation_enabled(False)
        file_menu.addSeparator()
        file_menu.addAction("Esci", self.close)

        view_menu = self.menuBar().addMenu("Visualizza")
        toggle = QAction("Tema scuro", self, checkable=True)
        toggle.setChecked(self._settings.dark_theme)
        toggle.toggled.connect(self._set_dark)
        view_menu.addAction(toggle)
        view_menu.addAction("Soglia di scadenza imminente...", self._set_warning_days)

        help_menu = self.menuBar().addMenu("?")
        help_menu.addAction("Informazioni su CerTool", self._about)

    def _set_dark(self, dark: bool) -> None:
        app = QApplication.instance()
        if isinstance(app, QApplication):
            apply_theme(app, dark)
        self._save_settings(replace(self._settings, dark_theme=dark))

    def _save_settings(self, settings: Settings) -> None:
        self._settings = settings
        save_settings(
            settings
        )  # se non è possibile salvare, l'impostazione vale solo per la sessione

    def _conformity_report(self, row: int) -> ConformityReport | None:
        """Il rapporto di conformità del certificato `row`, o None se non si può calcolare."""
        if self._result is None or row >= len(self._result.cert_der):
            return None
        try:
            return evaluate_certificate(
                self._result.cert_der[row], config_from_settings(self._settings)
            )
        except ValueError:  # certificato non rileggibile: la scheda resta nascosta
            return None

    def _conformity_options(self) -> None:
        dialog = ConformityOptionsDialog(self, self._settings)
        if dialog.exec() != dialog.DialogCode.Accepted:
            return
        self._save_settings(dialog.result_settings())
        if self._result is not None and not self._single_view:
            self._show_selected(max(self._chain.currentRow(), 0))

    def _set_warning_days(self) -> None:
        days, accepted = QInputDialog.getInt(
            self,
            "Soglia di scadenza imminente",
            "Avvisa quando mancano al massimo questi giorni alla scadenza:",
            self._settings.warning_days,
            MIN_WARNING_DAYS,
            MAX_WARNING_DAYS,
        )
        if not accepted or days == self._settings.warning_days:
            return
        self._save_settings(replace(self._settings, warning_days=days))
        if self._result is not None and self._source is not None:  # ricalcola il file aperto
            path, password = self._source
            try:
                self._show_result(inspect_file(path, password, warning_days=days))
            except CerToolError as exc:
                QMessageBox.warning(self, "Impossibile riaprire il file", str(exc))

    def _about(self) -> None:
        QMessageBox.about(
            self,
            "Informazioni su CerTool",
            f"<b>CerTool {__version__}</b><br>"
            "Gestione di certificati e chiavi, tutto in locale.<br><br>"
            "Nessun dato lascia il computer e non c'è telemetria.<br>"
            "Password e chiavi non vengono mai scritte nei log.<br><br>"
            f"Log e impostazioni:<br>{data_directory()}",
        )

    # --- apertura file ---

    def _choose_file(self) -> None:
        name, _ = QFileDialog.getOpenFileName(self, "Apri file", "", FILE_FILTER)
        if name:
            self.open_path(Path(name))

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        urls = event.mimeData().urls()
        if urls and urls[0].isLocalFile():
            self.open_path(Path(urls[0].toLocalFile()))

    def open_path(self, path: Path) -> None:
        if not path.is_file():
            QMessageBox.warning(
                self, "Impossibile aprire il file", "Trascina un file, non una cartella."
            )
            return
        try:
            detected = detect_file(path)
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile aprire il file", str(exc))
            return
        if detected.kind is ContentKind.CSR:
            self._open_csr(path)
            return
        if detected.kind is ContentKind.CRL:
            self._open_crl(path)
            return
        if detected.kind is ContentKind.OCSP_RESPONSE:
            self._open_ocsp(path)
            return
        if detected.kind is ContentKind.TIMESTAMP:
            self._open_timestamp(path)
            return
        if detected.kind is not ContentKind.UNKNOWN and not is_viewable(detected):
            QMessageBox.information(
                self, "Tipo di file riconosciuto", not_viewable_message(detected)
            )
            return
        password: str | None = None
        error: str | None = None
        while True:
            try:
                result = inspect_file(path, password, warning_days=self._settings.warning_days)
            except Pkcs12PasswordRequiredError:
                pass
            except Pkcs12PasswordError as exc:
                error = str(exc)
            except CerToolError as exc:
                QMessageBox.warning(self, "Impossibile aprire il file", str(exc))
                return
            else:
                self._source = (path, password)
                self._show_result(result)
                return
            password = ask_password(self, path.name, error)
            if password is None:
                return

    def _open_csr(self, path: Path) -> None:
        try:
            inspection = inspect_csr_file(path)
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile aprire il file", str(exc))
            return
        self._show_csr(inspection)

    def _open_crl(self, path: Path) -> None:
        try:
            inspection = inspect_crl_file(path)
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile aprire il file", str(exc))
            return
        self._show_crl(inspection)

    def _open_timestamp(self, path: Path) -> None:
        try:
            inspection = inspect_timestamp_file(path)
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile aprire il file", str(exc))
            return
        self._show_timestamp(inspection)

    def _open_ocsp(self, path: Path) -> None:
        try:
            inspection = inspect_ocsp_file(path)
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile aprire il file", str(exc))
            return
        self._show_ocsp(inspection)

    def show_downloaded_timestamp(self, data: bytes, name: str) -> None:
        try:
            inspection = inspect_timestamp_bytes(data, name)
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile leggere la marca temporale", str(exc))
            return
        self._show_timestamp(inspection)

    def show_downloaded(self, data: bytes, name: str) -> None:
        """Mostra una CRL o una risposta OCSP già in memoria (dal controllo di revoca)."""
        try:
            kind = detect_bytes(data).kind
        except CerToolError:
            kind = ContentKind.UNKNOWN
        if kind is ContentKind.OCSP_RESPONSE:
            self.show_downloaded_ocsp(data, name)
        else:
            self.show_downloaded_crl(data, name)

    def show_downloaded_ocsp(self, data: bytes, name: str) -> None:
        try:
            inspection = inspect_ocsp_bytes(data, name)
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile leggere la risposta OCSP", str(exc))
            return
        self._show_ocsp(inspection)

    def show_downloaded_crl(self, data: bytes, name: str) -> None:
        """Mostra una CRL già in memoria (per esempio quella scaricata dal controllo di revoca)."""
        try:
            inspection = inspect_crl_bytes(data, name)
        except CerToolError as exc:
            QMessageBox.warning(self, "Impossibile leggere la CRL", str(exc))
            return
        self._show_crl(inspection)

    # --- visualizzazione ---

    def _show_crl(self, inspection: CrlInspection) -> None:
        self._result = None
        self._source = None
        self._crl = inspection
        self._ocsp = None
        self._ts = None
        self._compare_imprint_action.setEnabled(False)
        self._signature_state = (_NOT_VERIFIED, None)
        self.setWindowTitle(f"CerTool {__version__} - {inspection.file_name}")
        self.statusBar().showMessage(f"{inspection.file_name}  ·  CRL")
        info = inspection.info
        self._chain.clear()
        self._list_title.setText("Lista di revoca nel file")
        cn = next((a.value for a in info.issuer_attributes if a.label == "commonName"), None)
        self._set_single_item(f"CRL: {cn or info.issuer}")
        kind = "differenziale (delta)" if info.is_delta else "completa"
        lines = [
            f"Formato: {inspection.source_format}",
            f"Lista di revoca (CRL), {kind}",
            f"Certificati revocati: {info.revoked_count}",
        ]
        self._summary.setText("\n".join(lines))
        self._refresh_extract_actions(None, csr=True)
        self._rewrite_action.setEnabled(False)
        self._set_revocation_enabled(False)
        self._verify_signature_action.setEnabled(True)
        self._stack.setCurrentIndex(1)
        text, color = self._signature_state
        self._detail.show_crl(
            info, text, color, inspection.details, inspection.asn1, inspection.revoked
        )

    def _show_timestamp(self, inspection: TimestampInspection) -> None:
        self._result = None
        self._source = None
        self._crl = None
        self._ocsp = None
        self._ts = inspection
        self._signature_state = (_NOT_VERIFIED, None)
        self._ts_imprint = (_IMPRINT_NOT_CHECKED, None)
        self.setWindowTitle(f"CerTool {__version__} - {inspection.file_name}")
        self.statusBar().showMessage(f"{inspection.file_name}  ·  Marca temporale")
        info = inspection.info
        self._chain.clear()
        self._list_title.setText("Marca temporale nel file")
        label = info.gen_time.strftime("%d/%m/%Y %H:%M:%S UTC") if info.gen_time else "senza marca"
        self._set_single_item(f"Marca: {label}")
        lines = [
            f"Formato: {inspection.source_format}",
            "Risposta di marca temporale" if info.is_response else "Marca temporale (RFC 3161)",
        ]
        if info.status_text:
            lines.append(f"Esito: {info.status_text}")
        self._summary.setText("\n".join(lines))
        self._refresh_extract_actions(None, csr=True)
        self._rewrite_action.setEnabled(False)
        self._set_revocation_enabled(False)
        self._verify_signature_action.setEnabled(info.has_token)
        self._compare_imprint_action.setEnabled(info.has_token)
        self._stack.setCurrentIndex(1)
        self._render_timestamp()

    def _render_timestamp(self) -> None:
        if self._ts is None:
            return
        text, color = self._ts_imprint
        self._detail.show_timestamp(self._ts.info, text, color, self._ts.details, self._ts.asn1)

    def _compare_timestamp_file(self) -> None:
        inspection = self._ts
        if inspection is None:
            return
        name, _ = QFileDialog.getOpenFileName(
            self, "File a cui si riferisce la marca temporale", "", "Tutti i file (*.*)"
        )
        if not name:
            return
        try:
            result = check_timestamp_against_file(inspection, Path(name))
        except CerToolError as exc:
            QMessageBox.warning(self, "Confronto non possibile", str(exc))
            return
        file_name = Path(name).name
        if result.matches:
            text = (
                f"Corrisponde ✔: l'impronta {result.algorithm} di «{file_name}» è quella marcata."
            )
            color = "#1e8e3e"
        else:
            text = (
                f"NON corrisponde ✘: l'impronta {result.algorithm} di «{file_name}» è diversa "
                "da quella marcata (file diverso, o modificato dopo la marca).\n"
                f"Nella marca: {result.expected}\nDel file: {result.actual}"
            )
            color = "#d93025"
        self._ts_imprint = (text, color)
        self._render_timestamp()
        QMessageBox.information(self, "Confronto con il file", text)

    def _show_ocsp(self, inspection: OcspInspection) -> None:
        self._result = None
        self._source = None
        self._crl = None
        self._ocsp = inspection
        self._ts = None
        self._compare_imprint_action.setEnabled(False)
        self._signature_state = (_NOT_VERIFIED, None)
        self.setWindowTitle(f"CerTool {__version__} - {inspection.file_name}")
        self.statusBar().showMessage(f"{inspection.file_name}  ·  Risposta OCSP")
        info = inspection.info
        self._chain.clear()
        self._list_title.setText("Risposta OCSP nel file")
        responder = next(
            (p.split("=", 1)[1] for p in info.responder.split(",") if p.startswith("CN=")),
            info.responder,
        )
        self._set_single_item(f"OCSP: {responder or info.status_text}")
        lines = [
            f"Formato: {inspection.source_format}",
            "Risposta OCSP",
            f"Esito della richiesta: {info.status_text}",
        ]
        if info.successful:
            lines.append(f"Certificati nella risposta: {len(info.singles)}")
        self._summary.setText("\n".join(lines))
        self._refresh_extract_actions(None, csr=True)
        self._rewrite_action.setEnabled(False)
        self._set_revocation_enabled(False)
        self._verify_signature_action.setEnabled(info.successful)
        self._stack.setCurrentIndex(1)
        text, color = self._signature_state
        self._detail.show_ocsp(info, text, color, inspection.details, inspection.asn1)

    def _verify_signature(self) -> None:
        if self._ts is not None:
            self._verify_timestamp_certificates(self._ts)
        elif self._crl is not None:
            self._verify_crl_signature(self._crl)
        elif self._ocsp is not None:
            self._verify_ocsp_signature(self._ocsp)

    def _ask_ca_file(self, title: str) -> Path | None:
        name, _ = QFileDialog.getOpenFileName(self, title, "", _CA_FILE_FILTER)
        return Path(name) if name else None

    def _apply_signature(self, text: str, color: str | None, title: str) -> None:
        self._signature_state = (text, color)
        if self._crl is not None:
            self._detail.update_crl_signature(self._crl.info, text, color)
        elif self._ocsp is not None:
            self._detail.update_ocsp_signature(self._ocsp.info, text, color)
        QMessageBox.information(self, title, text)

    def _verify_timestamp_certificates(self, inspection: TimestampInspection) -> None:
        path = self._ask_ca_file("Certificati della TSA e/o della CA che l'ha emesso")
        if path is None:
            return
        try:
            updated = recheck_with_certificates(inspection, path)
        except CerToolError as exc:
            QMessageBox.warning(self, "Verifica non possibile", str(exc))
            return
        self._ts = updated
        self._render_timestamp()
        failed = [c for c in updated.info.checks if c.result.value == "non riuscito"]
        QMessageBox.information(
            self,
            "Controlli sulla marca temporale",
            "Controlli rieseguiti con i certificati del file scelto."
            + (
                f" Non riusciti: {len(failed)}. Vedi il riepilogo." if failed else " Nessun errore."
            ),
        )

    def _verify_crl_signature(self, crl: CrlInspection) -> None:
        ca_path = self._ask_ca_file("Certificato della CA che ha emesso la CRL")
        if ca_path is None:
            return
        try:
            result = verify_crl_with_ca_file(crl, ca_path)
        except CerToolError as exc:
            QMessageBox.warning(self, "Verifica non possibile", str(exc))
            return
        if not result.issuer_found:
            text = (
                "Non verificabile: il file scelto non contiene il certificato dell'emittente "
                f"della CRL ({crl.info.issuer})."
            )
            color: str | None = "#e37400"
        elif result.valid:
            text = f"Valida ✔ (verificata con «{result.signer}»)"
            color = "#1e8e3e"
        else:
            text = (
                f"NON valida ✘: il certificato «{result.signer}» ha il nome dell'emittente, "
                "ma la firma non corrisponde. La CRL non è affidabile."
            )
            color = "#d93025"
        self._apply_signature(text, color, "Firma della CRL")

    def _verify_ocsp_signature(self, inspection: OcspInspection) -> None:
        ca_path = self._ask_ca_file("Certificato della CA che ha emesso la risposta OCSP")
        if ca_path is None:
            return
        try:
            result = verify_ocsp_with_ca_file(inspection, ca_path)
        except CerToolError as exc:
            QMessageBox.warning(self, "Verifica non possibile", str(exc))
            return
        role = _OCSP_ROLE_TEXT[result.role]
        if not result.issuer_found:
            text = (
                "Non verificabile: nel file scelto non c'è né la CA che ha firmato la risposta "
                "né un risponditore delegato incluso nella risposta."
            )
            color: str | None = "#e37400"
        elif result.valid and result.covers_issuer:
            text = f"Valida ✔ (firmata da {role}: «{result.signer}»)"
            color = "#1e8e3e"
        elif result.valid:
            text = (
                f"Firma valida (firmata da {role}: «{result.signer}»), ma la risposta riguarda "
                "certificati di un'altra CA."
            )
            color = "#e37400"
        else:
            text = f"NON valida ✘: la firma non corrisponde ({role}: «{result.signer}»)."
            color = "#d93025"
        self._apply_signature(text, color, "Firma della risposta OCSP")

    def _show_csr(self, inspection: CsrInspection) -> None:
        self._crl = None
        self._ocsp = None
        self._ts = None
        self._compare_imprint_action.setEnabled(False)
        self._verify_signature_action.setEnabled(False)
        self._result = None
        self._source = None
        self.setWindowTitle(f"CerTool {__version__} - {inspection.file_name}")
        self.statusBar().showMessage(f"{inspection.file_name}  ·  Richiesta di certificato (CSR)")
        info = inspection.info
        self._chain.clear()
        self._list_title.setText("Richiesta nel file")
        cn = next((a.value for a in info.subject_attributes if a.label == "commonName"), None)
        self._set_single_item(f"CSR: {cn or info.subject}")
        valid = "valida ✔" if info.signature_valid else "NON valida ✘"
        lines = [
            f"Formato: {inspection.source_format}",
            "Richiesta di certificato (CSR)",
            f"Firma: {valid}",
        ]
        self._summary.setText("\n".join(lines))
        self._refresh_extract_actions(None, csr=True)
        self._rewrite_action.setEnabled(False)
        self._set_revocation_enabled(False)
        self._stack.setCurrentIndex(1)
        self._detail.show_csr(info, inspection.details, inspection.asn1)

    def _show_result(self, result: InspectionResult) -> None:
        self._crl = None
        self._ocsp = None
        self._ts = None
        self._compare_imprint_action.setEnabled(False)
        self._verify_signature_action.setEnabled(False)
        self._single_view = False
        self._result = result
        self.setWindowTitle(f"CerTool {__version__} - {result.file_name}")
        count = len(result.certificates)
        self.statusBar().showMessage(
            f"{result.file_name}  ·  {result.source_format}  ·  "
            + (f"{count} certificati" if count != 1 else "1 certificato")
        )
        self._chain.clear()
        self._list_title.setText("Certificati nel file")
        for i in range(len(result.certificates)):
            self._chain.addItem(self._display_name(i))
            self._chain.item(i).setIcon(status_icon(expiry_color(result.expiry[i])))
        parts = [f"Formato: {result.source_format}"]
        if result.source_format == "P12":
            key = result.private_key_info
            if key:
                parts.append(
                    f"Chiave privata: {key.algorithm}"
                    + (f" {key.size_bits} bit" if key.size_bits else "")
                )
            else:
                parts.append("Chiave privata: assente")
            if result.key_matches_certificate is True:
                parts.append("Chiave e certificato: accoppiati ✔")
            elif result.key_matches_certificate is False:
                parts.append("Chiave e certificato: NON corrispondono ✘")
            parts.append(protection_text(result.protection))
        if len(result.certificates) > 1:
            parts.append(
                "Catena: completa, firme valide ✔"
                if result.chain.complete
                else "Catena: incompleta o con firme non valide (vedi dettagli)"
            )
        if result.friendly_name:
            parts.append(f"Nome: {result.friendly_name}")
        self._summary.setText("\n".join(parts))
        self._refresh_extract_actions(result)
        self._rewrite_action.setEnabled(result.source_format == "P12")
        self._set_revocation_enabled(True)
        self._stack.setCurrentIndex(1)
        self._chain.setCurrentRow(0)

    def _refresh_extract_actions(self, result: InspectionResult | None, csr: bool = False) -> None:
        """Abilita le voci di estrazione disponibili e spiega in un suggerimento le altre."""
        for item, action in self._extract_actions.items():
            reason = (
                "Non disponibile per una richiesta di certificato (CSR)"
                if csr
                else unavailable_reason(item, result)
            )
            action.setEnabled(reason is None)
            action.setToolTip(reason or _EXTRACT_HINTS[item])

    def _set_revocation_enabled(self, enabled: bool) -> None:
        """Abilita le voci che lavorano su un certificato del file aperto."""
        self._revocation_action.setEnabled(enabled)
        self._ocsp_action.setEnabled(enabled)
        self._path_action.setEnabled(enabled)
        self._issuer_action.setEnabled(enabled)
        self._qualification_action.setEnabled(enabled)

    def _validate_path(self) -> None:
        if self._result is None:
            return
        row = max(self._chain.currentRow(), 0)
        run_path_validation(self, self._result, row, self._display_name(row))

    def _trust_anchors(self) -> None:
        TrustDialog(self).exec()

    def _trust_lists(self) -> None:
        TrustListDialog(self).exec()

    def _qualification_report(self) -> None:
        if self._result is None:
            return
        row = max(self._chain.currentRow(), 0)
        run_qualification(self, self._result, row, self._display_name(row))

    def _lookup_issuer(self) -> None:
        if self._result is None:
            return
        row = max(self._chain.currentRow(), 0)
        run_issuer_lookup(self, self._result, row, self._display_name(row))

    def _check_revocation(self, method: RevocationMethod) -> None:
        if self._result is None or self._source is None:
            return
        path, password = self._source
        run_revocation_check(
            self,
            path,
            password,
            max(self._chain.currentRow(), 0),
            method,
            on_analyze=self.show_downloaded,
        )

    def _convert(self) -> None:
        run_convert(self)

    def _compare(self) -> None:
        run_compare(self, self._result, self._chain.currentRow())

    def _generate_csr(self) -> None:
        csr_path = run_generate(self)
        if csr_path is None:
            return
        answer = QMessageBox.question(
            self, "Aprire la CSR?", "Vuoi aprire la CSR per controllarla?"
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.open_path(csr_path)

    def _create_p12(self) -> None:
        created = run_create(self)
        if created is None:
            return
        path, password = created
        answer = QMessageBox.question(self, "Aprire il P12?", "Vuoi aprire subito il P12 creato?")
        if answer == QMessageBox.StandardButton.Yes:
            self._source = (path, password)
            self._show_result(
                inspect_file(path, password, warning_days=self._settings.warning_days)
            )

    def _rewrite(self) -> None:
        if self._result is None or self._source is None:
            return
        path, password = self._source
        written = run_rewrite(self, path, password, self._result)
        if written is not None and written[0].resolve() == path.resolve():
            # Il file aperto è stato sostituito: ricarica con la nuova password
            self._source = (path, written[1])
            self._show_result(
                inspect_file(path, written[1], warning_days=self._settings.warning_days)
            )

    def _extract(self, item: ExtractItem) -> None:
        if self._result is None or self._source is None:
            return
        path, password = self._source
        run_extract(self, path, password, self._result, item, max(self._chain.currentRow(), 0))

    def _display_name(self, index: int) -> str:
        assert self._result is not None
        info = self._result.certificates[index]
        cn = next((a.value for a in info.subject_attributes if a.label == "commonName"), None)
        return cn or info.subject

    def _chain_text(self, index: int) -> str | None:
        """Esito della verifica della firma (solo se il file ha più certificati)."""
        assert self._result is not None
        if len(self._result.certificates) < 2:
            return None
        link = self._result.chain.links[index]
        if link.status is LinkStatus.SELF_SIGNED_OK:
            return "Radice autofirmata, firma valida ✔"
        if link.status is LinkStatus.SIGNATURE_OK and link.issuer_index is not None:
            return f"Firmato da «{self._display_name(link.issuer_index)}», firma valida ✔"
        if link.status is LinkStatus.ISSUER_MISSING:
            return "Emittente non presente nel file ⚠"
        return "Firma NON valida ✘"

    def _set_single_item(self, text: str) -> None:
        """Elenco con un solo elemento (CSR o CRL), già selezionato.

        Il dettaglio è già mostrato: la selezione non deve ricaricarlo, altrimenti il
        primo clic o il focus sulla lista lo svuoterebbe (non c'è un certificato da mostrare).
        """
        self._single_view = True
        blocker = QSignalBlocker(self._chain)
        self._chain.addItem(text)
        self._chain.setCurrentRow(0)
        blocker.unblock()

    def _show_selected(self, row: int) -> None:
        if self._single_view:
            return
        if self._result is None or not 0 <= row < len(self._result.certificates):
            self._detail.clear()
            return
        self._detail.show_certificate(
            self._result.certificates[row],
            self._result.expiry[row],
            self._chain_text(row),
            self._result.details[row],
            self._result.asn1[row],
            self._conformity_report(row),
        )
