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
| 10a | CSR: lettura e visualizzazione di una CSR esistente | fatta |
| 10b | CSR: generazione di chiave (RSA, EC) e CSR con soggetto, SAN, key usage ed EKU | fatta |
| 10c | CSR: estensioni personalizzate (OID + valore), attributi della CSR, certificate policies | fatta |
| 11 | Lettore completo: core (QCStatements, ETSI, policy, CRL, AIA, ASN.1 generico, albero dei campi) | fatta |
| 12 | Lettore completo: UI (albero e testo, filtro, copia dei valori) | fatta |
| 13 | Rifinitura: logging sicuro, impostazioni, gestione errori, icona, informazioni, README | fatta |
| 13b | Miglioria richiesta: scheda ASN.1 completa nella visualizzazione dei file | fatta |
| 13c | Miglioria richiesta: menu «Estrai dal file aperto» con voci spiegate | fatta |
| 14a | Revoca: modulo di rete, verifica via CRL, conferma dell'utente, test di architettura sulla rete | fatta |
| 14a-bis | Miglioria richiesta: se manca l'emittente, chiedere il file della CA con il browser dei file | fatta |
| 14b | Revoca: verifica via OCSP (richiesta, risposta, firma, validità) | fatta |

## Fetta 14: stato di revoca (OCSP e CRL)

**Obiettivo.** Su richiesta esplicita dell'utente, controllare se un certificato è revocato, via CRL e via OCSP, contattando solo gli URL scritti nel certificato.

**Regole (dai requisiti, funzione 7).**
- Mai in automatico: parte solo con un comando dell'utente. Prima di contattare la rete l'app elenca gli URL che userà e chiede conferma.
- URL ammessi: solo quelli del certificato (AIA per l'OCSP, punti di distribuzione per la CRL). Nessun URL inserito a mano.
- Dati inviati: per l'OCSP la richiesta contiene l'identificativo del certificato (hash di emittente e numero di serie), mai chiavi o password. La CRL è un semplice download. Serve il certificato dell'emittente (dal file aperto).
- CRL: data di emissione, prossimo aggiornamento, numero della CRL, stato del certificato con motivo e data di revoca, firma della CRL verificata con l'emittente. Avviso se la CRL è scaduta (nessun avviso per quelle in scadenza: è normale che i tempi di rinnovo siano stretti).
- OCSP: stato (valido / revocato / sconosciuto), orario della risposta e sua validità, firma verificata (con l'emittente o con il certificato del risponditore delegato incluso nella risposta).

**Architettura.**
- `infrastructure/network.py`: unico modulo che usa la rete (libreria standard, nessuna dipendenza nuova). Timeout, limite alla dimensione scaricata, errori chiari (nessuna connessione, timeout, risposta non valida, URL non supportato). Usa le impostazioni proxy di Windows.
- `core/revocation.py`: interpretazione delle risposte (costruzione della richiesta OCSP, lettura di CRL e risposte OCSP, verifica delle firme). Funziona su byte, senza rete.
- `services/revocation.py`: orchestra rete e core, restituisce un risultato leggibile dall'interfaccia.
- UI: comando esplicito per il certificato selezionato, finestra di conferma con gli URL, esito e avvisi.
- Il test di architettura viene esteso: solo `infrastructure/network.py` può importare moduli di rete.

**Test.** Con risposte simulate, senza rete reale: CRL e risposte OCSP generate dai test (valido, revocato con motivo, sconosciuto, scaduta, firma non valida, risponditore delegato), errori di rete e timeout simulati, certificato senza AIA o senza punti di distribuzione.

**Criterio di fine.** Dall'app si avvia il controllo su un certificato, si vede l'elenco degli URL e si conferma; esito e avvisi sono corretti sui casi simulati, e nessuna richiesta di rete parte senza conferma.

**Note.** La fetta è probabilmente da dividere in due (14a CRL, 14b OCSP) quando ci arriviamo. Dopo di essa va ripassata la fetta 13 (README e documentazione devono dichiarare l'eccezione di rete).
