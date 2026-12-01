import logging
import sys
from types import TracebackType

from PySide6.QtCore import QLibraryInfo, QTranslator
from PySide6.QtWidgets import QApplication, QMessageBox

from certool.services.settings import describe_exception_safely, load_settings, log_location
from certool.ui.icon import app_icon
from certool.ui.main_window import MainWindow
from certool.ui.theme import apply_theme

log = logging.getLogger("certool.ui")


def handle_unexpected_error(
    exc_type: type[BaseException], exc: BaseException, tb: TracebackType | None
) -> None:
    """Errore non previsto: lo registra (senza dati sensibili) e avvisa, senza chiudere l'app."""
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc, tb)
        return
    try:
        log.error("Errore imprevisto: %s", describe_exception_safely(exc_type, tb))
        QMessageBox.critical(
            None,
            "Errore imprevisto",
            f"Si è verificato un errore imprevisto ({exc_type.__name__}).\n"
            "L'operazione non è stata completata; il programma resta aperto.\n\n"
            "I dettagli tecnici, senza dati sensibili, sono nel file di log:\n"
            f"{log_location()}",
        )
    except Exception:  # noqa: BLE001 - mai un errore dentro il gestore degli errori
        sys.__excepthook__(exc_type, exc, tb)


def _install_italian_qt_texts(app: QApplication) -> QTranslator | None:
    """I pulsanti standard di Qt (Chiudi, Annulla...) in italiano, se i file ci sono."""
    translator = QTranslator(app)
    folder = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
    if translator.load("qtbase_it", folder):
        app.installTranslator(translator)
        return translator
    return None


def run() -> int:
    app = QApplication(sys.argv)
    _install_italian_qt_texts(app)
    app.setApplicationName("CerTool")
    app.setWindowIcon(app_icon())
    apply_theme(app, dark=load_settings().dark_theme)
    sys.excepthook = handle_unexpected_error
    log.info("Avvio dell'applicazione")
    window = MainWindow()
    window.show()
    return app.exec()
