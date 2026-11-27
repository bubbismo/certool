# Piano di sviluppo

Decisioni: Python 3.12, venv + pip, PySide6-Essentials, PyInstaller `--onefile`. Documento vivo.

| # | Fetta | Stato |
|---|---|---|
| 0 | Scheletro (livelli, finestra, tema, test, lint) | fatta |
| 1 | Build exe PyInstaller | fatta (da provare su altro PC) |
| 2 | Core: lettura PEM/DER/CRT/CER | fatta |
| 3 | Core: lettura P12 (anche vecchi) e catena | fatta |
| 4 | UI: apri e ispeziona | fatta |
| 5 | Estensioni standard | fatta |
| 6 | Verifiche (scadenza, accoppiamento, catena) | fatta |
| 7 | Estrazione | fatta |
| 8 | Conversione PEM/DER/Base64 | fatta |
| 9a | P12: cambio password, ricifratura con algoritmi moderni, analisi della cifratura | fatta |
| 9b | P12: creazione da chiave privata, certificato e catena | fatta |
| 10 | CSR (generazione e lettura) | |
| 11 | Lettore completo: core (QCStatements, ETSI, CRL, AIA) | |
| 12 | Lettore completo: UI (albero e testo) | |
| 13 | Rifinitura | |
