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
| 15 | Rilevamento automatico del formato e instradamento alla vista giusta (`core/detect.py`, `services/opening.py`) | da fare |
| 16 | Confronto tra due certificati, differenze campo per campo (`core/diff.py`) | da fare |
| 17 | CRL: lettura e analisi (schede come i certificati, ASN.1, ricerca per seriale, firma) | da fare |
| 18 | Risposte OCSP da file (stesse schede) e salvataggio delle risposte dai controlli di revoca | da fare |
| 19 | Marche temporali RFC 3161: lettura e verifica (introduce `asn1crypto`) | da fare |
| 20 | Creazione di CRL nuove (da certificato e chiave della CA, con voci revocate indicate dall'utente) | da fare |
| 21 | ~~Richieste di marca temporale~~ | eliminata (richiesta utente) |
| 22 | Conformità ETSI: motore dei controlli + primo set (QCStatements, policy, key usage, SAN) | da fare, dopo il catalogo `docs/controlli-etsi.md` |
| 23 | Conformità ETSI: profili completi (412-2/-3/-4, PSD2, QSCD, suite crittografiche) | da fare |
| 24 | Validazione del percorso di certificazione (RFC 5280), offline, ancore di fiducia scelte dall'utente | da fare |
| 24b | Revoca lungo il percorso (da chiarire con l'utente) | da definire |
| 25a | Trusted List UE: importazione da file XML e ricerca dell'emittente | da fare |
| 25b | Trusted List UE: scarico dalla rete (seconda eccezione di rete) | da fare |
| 25c | Trusted List UE: verifica della firma della lista | da valutare |
| 26 | Rapporto di qualificazione (unisce 22–25), esportabile | da fare |
| 27 | Verifica CAdES (.p7m/.p7s) | da valutare per ultima |
| 28 | Verifica PAdES | da valutare per ultima |
| 29 | Verifica XAdES | da valutare per ultima |

Ordine concordato: 15, 16 → 17, 18, 19 → 22, 23 → 24, 25, 26 → 20 → 27, 28, 29. Dopo la 27 si fa una pausa di verifica prima di proseguire. Resta aperta la riga «altre funzioni che emergono con l'uso».

## Fasi 15–29: nuove funzioni

**Decisioni prese.**
1. Nuova dipendenza `asn1crypto` (fetta 19). Per `lxml`/`defusedxml` (25, 29) e per una libreria PDF (28) si decide quando ci si arriva.
2. La Trusted List UE può essere scaricata dalla rete (fetta 25b) come seconda eccezione, alle stesse condizioni della revoca: solo su richiesta, solo verso gli indirizzi ufficiali UE (LOTL e puntatori in essa contenuti), con elenco e conferma. L'importazione da file locale resta sempre possibile.
3. Nessuna creazione di marche temporali (né richieste .tsq né emissione come TSA): solo lettura e verifica.
4. Le regole ETSI (EN 319 412) le scrive Dave in un documento (`docs/controlli-etsi.md`), da rivedere prima della fetta 22. Senza quel documento la 22 non parte.
5. CRL: le CRL esistenti sono solo in lettura. Non esiste l'aggiunta di revoche a una CRL esistente; la fetta 20 crea solo CRL nuove.

**Regole comuni.** Un ramo per fetta, test con solo materiale generato, ruff e mypy puliti, un test di architettura per ogni nuova regola. La scheda ASN.1 si estende a CRL, OCSP e marche temporali riusando `core/asn1_dump.py`. Per le liste dei controlli e le tabelle di confronto si riusano `DetailNode` e le viste ad albero esistenti.

**Fetta 15 – Rilevamento del formato.** `core/detect.py` riconosce P12, PEM, DER, Base64 e il tipo di contenuto (certificato, CSR, CRL, risposta OCSP, marca temporale, CMS, PDF, XML) a prescindere dall'estensione. `services/opening.py` instrada; i tipi non ancora gestiti danno un messaggio chiaro. Test: matrice formati × estensioni sbagliate, file troncati o vuoti, Base64 senza intestazioni, simulazione del trascinamento. Fine: trascinando un file noto si apre la vista corretta.

**Fetta 16 – Confronto.** `core/diff.py`, `services/comparison.py`, `ui/compare_flow.py`. Campi uguali / diversi / solo in A / solo in B, evidenziati, filtro «solo differenze», esportazione in testo. Test: rinnovo, estensioni in ordine diverso, chiavi di tipo diverso, certificati identici.

**Fetta 17 – CRL.** Schede Riepilogo / Tutti i campi / Testo / ASN.1, elenco dei revocati con ricerca per seriale, verifica della firma con il file della CA. Test: CRL grandi, delta CRL, estensioni IDP/AKI/Freshest.

**Fetta 18 – OCSP da file.** Stesse schede; «Salva la risposta» dai controlli di revoca. Test: tutti gli stati, firma dell'emittente o di un delegato.

**Fetta 19 – Marche temporali.** `core/timestamp.py`, `services/timestamp.py`: contenuto (TSTInfo), certificato della TSA, firma, confronto con l'impronta di un file scelto, scheda ASN.1. Test: marche generate dai test con una TSA di prova, controllo incrociato con `openssl ts -verify` se presente.

**Fetta 20 – Creazione di CRL.** Da certificato e chiave della CA: validità, numero progressivo, voci revocate indicate dall'utente (seriale, data, motivo), AKI e CRL number, hash. Round-trip con la fetta 17 e `openssl crl -verify`.

**Fetta 22 – Motore dei controlli ETSI.** Ogni controllo ha identificativo, riferimento alla norma, gravità, applicabilità ed esito (conforme / non conforme / avviso / non applicabile / non verificabile). Scheda «Conformità» con filtro e motivazione. I controlli sono un catalogo versionato, non codice sparso.

**Fetta 23 – Profili completi.** Persona fisica, persona giuridica, sito web, PSD2, QSCD, suite crittografiche; scelta automatica del profilo dalle QcType e dalle policy, con segnalazione delle incoerenze.

**Fetta 24 – Percorso di certificazione.** Validazione RFC 5280 offline: firme, validità a una data scelta, basicConstraints/pathLen, key usage, name constraints, estensioni critiche sconosciute, algoritmi. Ancore di fiducia scelte dall'utente (nessuna fiducia implicita nell'archivio di Windows). Esito per ogni anello. Confronto con `openssl verify`.

**Fetta 24b – Revoca lungo il percorso.** Riuso della fetta 14 per ogni anello della catena, con una sola conferma. Da chiarire con l'utente prima di partire.

**Fetta 25 – Trusted List UE.** 25a: importazione dei file XML, indice dei servizi (tipo, stato nel tempo, identità digitale), risposta «l'emittente è un QTSP qualificato a quella data». 25b: scarico (seconda eccezione di rete, vedi decisione 2). 25c: verifica della firma XML della lista; finché non c'è, una lista non verificata è etichettata come tale.

**Fetta 26 – Rapporto di qualificazione.** Un solo rapporto (testo/HTML) con controlli ETSI, percorso e Trusted List.

**Fette 27–29 – File firmati.** CAdES (controllo incrociato con `openssl cms -verify`), poi PAdES, poi XAdES (la più rischiosa, decisione dopo aver visto le prime due).

**Rischi.** Cataloghi ETSI e Trusted List cambiano nel tempo (dati versionati); `lxml`/librerie PDF aumentano la dimensione dell'exe (ora circa 40 MB, da riprovare la build); fiducia solo nelle ancore scelte dall'utente.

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
