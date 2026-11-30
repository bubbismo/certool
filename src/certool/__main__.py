from certool.infrastructure.logging_setup import configure_logging
from certool.ui.app import run

if __name__ == "__main__":
    configure_logging()
    raise SystemExit(run())
