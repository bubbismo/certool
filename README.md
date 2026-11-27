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

.scriptsbuild.ps1
.\scriptsuild.ps1
```

Produce `dist\CerTool.exe` (circa 35 MB): eseguibile unico, da lanciare con doppio clic, senza installazione né permessi di amministratore. Non è versionato.

Note: al primo avvio l'exe si decomprime in una cartella temporanea dell'utente, quindi parte con qualche secondo di ritardo. Alcuni antivirus aziendali possono segnalare gli exe PyInstaller; in tal caso si valuta la modalità `--onedir`.
