import sys

from PySide6.QtWidgets import QApplication

from certool.ui.main_window import MainWindow
from certool.ui.theme import apply_theme


def run() -> int:
    app = QApplication(sys.argv)
    apply_theme(app, dark=False)
    window = MainWindow()
    window.show()
    return app.exec()
