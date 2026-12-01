"""Schermata iniziale: invita ad aprire un file e propone le azioni più comuni."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from certool.ui.icon import draw_icon


class WelcomeView(QWidget):
    open_requested = Signal()
    csr_requested = Signal()
    convert_requested = Signal()

    def __init__(self) -> None:
        super().__init__()
        outer = QVBoxLayout(self)
        outer.addStretch(1)
        column = QVBoxLayout()
        column.setSpacing(10)
        column.setAlignment(Qt.AlignmentFlag.AlignHCenter)

        logo = QLabel()
        logo.setPixmap(draw_icon(88))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title = QLabel("CerTool")
        title.setObjectName("WelcomeTitle")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle = QLabel("Ispeziona, verifica e converti certificati, chiavi e P12.")
        subtitle.setObjectName("WelcomeSubtitle")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        column.addWidget(logo)
        column.addWidget(title)
        column.addWidget(subtitle)
        column.addSpacing(14)

        zone = QFrame()
        zone.setObjectName("DropZone")
        zone.setFixedWidth(560)
        zone_layout = QVBoxLayout(zone)
        zone_layout.setContentsMargins(28, 26, 28, 26)
        zone_layout.setSpacing(8)
        headline = QLabel("<b>Trascina qui un file</b> oppure aprilo dal disco")
        headline.setAlignment(Qt.AlignmentFlag.AlignCenter)
        kinds = QLabel(
            "Certificati (PEM, DER, CER), P12/PFX, chiavi, richieste CSR, CRL,<br>"
            "risposte OCSP e marche temporali"
        )
        kinds.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.open_button = QPushButton("Apri file...")
        self.open_button.setDefault(True)
        self.open_button.setMinimumWidth(180)
        self.open_button.clicked.connect(self.open_requested)
        zone_layout.addWidget(headline)
        zone_layout.addWidget(kinds)
        zone_layout.addSpacing(8)
        zone_layout.addWidget(self.open_button, alignment=Qt.AlignmentFlag.AlignCenter)
        column.addWidget(zone, alignment=Qt.AlignmentFlag.AlignCenter)
        column.addSpacing(10)

        actions = QHBoxLayout()
        actions.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.csr_button = QPushButton("Genera chiave e CSR...")
        self.csr_button.clicked.connect(self.csr_requested)
        self.convert_button = QPushButton("Converti formato...")
        self.convert_button.clicked.connect(self.convert_requested)
        actions.addWidget(self.csr_button)
        actions.addWidget(self.convert_button)
        column.addLayout(actions)
        column.addSpacing(14)
        privacy = QLabel("Tutto resta sul tuo computer: nessun dato in rete, nessuna telemetria.")
        privacy.setObjectName("WelcomeSubtitle")
        privacy.setAlignment(Qt.AlignmentFlag.AlignCenter)
        column.addWidget(privacy)

        outer.addLayout(column)
        outer.addStretch(2)
