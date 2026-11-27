from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)


def ask_password(parent: QWidget, file_name: str, error: str | None = None) -> str | None:
    """Chiede la password di un P12. Restituisce None se l'utente annulla."""
    dialog = QDialog(parent)
    dialog.setWindowTitle("Password del P12")
    layout = QVBoxLayout(dialog)
    layout.addWidget(QLabel(f"Inserisci la password per «{file_name}»"))
    if error:
        warn = QLabel(error)
        warn.setStyleSheet("color: #d93025;")
        layout.addWidget(warn)
    field = QLineEdit()
    field.setEchoMode(QLineEdit.EchoMode.Password)
    layout.addWidget(field)
    buttons = QDialogButtonBox(
        QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
    )
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    field.setFocus()
    if dialog.exec() != QDialog.DialogCode.Accepted:
        return None
    return field.text()
