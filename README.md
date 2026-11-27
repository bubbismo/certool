# CerTool

App desktop (Windows) per gestire certificati e chiavi in locale. Vedi [docs/requisiti.md](docs/requisiti.md) e [docs/piano.md](docs/piano.md).

## Avvio per sviluppo

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements-dev.lock
.\.venv\Scripts\pip install -e .
.\.venv\Scripts\python -m certool
```

## Controlli

```powershell
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\ruff check .
.\.venv\Scripts\ruff format --check .
.\.venv\Scripts\mypy
```

## Build

Vedi la sezione build (in arrivo con la fetta 1).
