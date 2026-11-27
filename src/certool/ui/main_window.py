from PySide6.QtCore import Qt
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QLabel, QMainWindow

from certool.ui.theme import apply_theme


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("CerTool")
        self.resize(960, 640)
        label = QLabel("Apri un certificato per iniziare")
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setCentralWidget(label)

        self._dark = False
        toggle = QAction("Tema scuro", self, checkable=True)
        toggle.toggled.connect(self._set_dark)
        self.menuBar().addMenu("Visualizza").addAction(toggle)

    def _set_dark(self, dark: bool) -> None:
        app = QApplication.instance()
        if isinstance(app, QApplication):
            apply_theme(app, dark)
        self._dark = dark
