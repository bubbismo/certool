# Requisiti app gestione certificati

Documento vivo: si parte dalle funzioni iniziali e si aggiunge man mano.

## Obiettivo

Una piccola applicazione desktop con interfaccia grafica moderna per gestire certificati e chiavi, al posto delle operazioni fatte a riga di comando con OpenSSL. Pensata per il lavoro quotidiano in ambito QTSP.

## Scelte tecniche

- Linguaggio: Python.
- Interfaccia grafica: PySide6 (Qt), aspetto moderno e curato, tema chiaro e scuro.
- Libreria crittografica: cryptography, usata direttamente nel codice, senza chiamare OpenSSL da riga di comando.
- Piattaforma di destinazione: Windows.
- Distribuzione: eseguibile unico da lanciare con doppio clic, senza installazione e senza permessi di amministratore, adatto al computer aziendale.
- Sviluppo: vibe coding con Claude Code, a piccoli passi, una funzione alla volta.

## Qualità e architettura

L'app deve essere agile da usare e semplice da far crescere, ma va sviluppata in modo professionale, con i giusti livelli di separazione, non come uno script unico.

- Livelli separati:
  - Core: logica crittografica e di parsing (P12, PEM, DER, CSR, estensioni), senza alcuna dipendenza dall'interfaccia grafica, testabile da sola.
  - Servizi: i casi d'uso (estrai chiave, cambia password, converti formato, crea CSR) che orchestrano il core.
  - Interfaccia (PySide6): solo presentazione, nessuna logica crittografica dentro le finestre; parla solo con i servizi.
  - Infrastruttura: lettura e scrittura dei file, configurazione, logging sicuro.
- Le dipendenze vanno in una sola direzione: interfaccia verso servizi verso core. Il core non importa mai PySide6.
- Ogni nuova funzione è un caso d'uso nei servizi più una vista nell'interfaccia, senza toccare il resto.
- Test automatici con pytest su core e servizi, usando certificati, chiavi e P12 di prova generati dai test stessi, mai certificati reali. Test dedicati ai P12 vecchi con algoritmi deprecati.
- Qualità del codice: type hints ovunque, linter e formattatore (ruff), controllo dei tipi (mypy), eccezioni specifiche con messaggi chiari per l'utente, logging senza dati sensibili.
- Progetto configurato con `pyproject.toml` e dipendenze con versioni fissate.
- Struttura delle cartelle: `src` (core, services, ui, infrastructure), `tests`, `docs`.
- Documentazione: un `README` con istruzioni di avvio e build, e questo documento tenuto in `docs`.

## Repository Git

- Repository: https://github.com/bubbismo/certool
- Mai in Git: certificati, chiavi private, P12 e password. Il `.gitignore` esclude `*.p12`, `*.pfx`, `*.pem`, `*.key` e `*.csr`, e anche i file generati dalla build.
- Commit piccoli e frequenti, con messaggi chiari, un ramo per ogni nuova funzione.
- L'eseguibile finale non si versiona: si produce dalla build.

## Metodo di lavoro: prima il piano

Claude Code legge questo documento e prepara un piano di sviluppo, approvato da Dave prima di partire. Il piano è diviso in fette piccole, ognuna con obiettivo, file, test e criterio di fine; ogni fetta lascia l'app funzionante e finisce con un commit. Si lavora una fetta alla volta: si implementa, si prova, Dave controlla, poi si passa alla successiva. Il piano resta un documento vivo (vedi `docs/piano.md`).

## Vincoli di sicurezza

- Tutto funziona in locale: nessuna chiave, certificato o password passa da servizi online né da connessioni di rete.
- Unica eccezione, esplicita e controllata dall'utente: la verifica dello stato di revoca (funzione 7). Parte solo su richiesta esplicita, contatta unicamente gli URL scritti nel certificato (AIA per l'OCSP, punti di distribuzione per la CRL) e invia al massimo il certificato e quello dell'emittente, mai chiavi o password. Nessun'altra funzione usa la rete, a parte la seconda eccezione qui sotto.
- Seconda eccezione (dalla fetta 25b): lo scarico della Trusted List UE (funzione 9). Parte solo su richiesta esplicita, contatta unicamente gli indirizzi ufficiali UE (LOTL e puntatori in essa contenuti), con elenco degli indirizzi e conferma; non invia nulla dell'utente. L'importazione da file locale resta sempre possibile.
- Le password non vengono mai scritte nei log, né in file temporanei, né passate come argomenti di comandi.
- Le chiavi private restano in memoria il minimo indispensabile e non vengono salvate se non su richiesta esplicita dell'utente.
- Nessuna telemetria.

## Funzioni iniziali

### 1. Lettura e ispezione
- Aprire file P12/PFX, PEM, DER, CRT e CER.
- Mostrare soggetto, emittente, numero di serie, validità, algoritmo di firma, lunghezza e tipo di chiave.
- Mostrare le estensioni, tra cui key usage, extended key usage e SAN.
- Mostrare le impronte SHA-1 e SHA-256.
- Mostrare la catena di certificati contenuta nel file.

### 2. Estrazione
- Estrarre il certificato, la chiave privata, la chiave pubblica e la catena CA.
- Ogni elemento è salvabile separatamente, nel formato scelto.

### 3. Conversione e modifica
- Conversione tra PEM, DER, Base64 e P12, in entrambe le direzioni.
- Cambio della password di un P12.
- Possibilità di ricifrare il P12 con algoritmi moderni al posto di quelli deprecati.
- Creazione di un P12 a partire da chiave privata, certificato e catena.

### 4. Verifiche
- Controllo che chiave privata e certificato siano accoppiati.
- Verifica della catena di certificati.
- Indicazione dei giorni mancanti alla scadenza, con evidenza visiva per quelli in scadenza.

### 5. Creazione della CSR
- Generazione di una nuova chiave privata e della relativa CSR.
- Campi del soggetto configurabili, con SAN e key usage.
- Possibilità di aggiungere estensioni personalizzate e campi aggiuntivi richiesti da specifici profili, da valutare man mano per difficoltà.
- Lettura e visualizzazione di una CSR esistente.

### 6. Lettore di certificati pubblici completo
- Visualizzare tutti i campi del certificato, senza nasconderne nessuno, anche quelli che Windows mostra male o non mostra.
- Estensioni tipiche dei QTSP: QCStatements, policy di certificazione, identificatori ETSI, punti di distribuzione CRL, accesso alle informazioni dell'emittente (AIA).
- Estensioni sconosciute mostrate in formato grezzo, con OID e contenuto decodificato per quanto possibile.
- Vista ad albero e vista testuale, con possibilità di copiare i valori.

### 7. Verifica dello stato di revoca (OCSP e CRL)
- Parte solo su richiesta esplicita dell'utente, mai in automatico all'apertura di un file.
- Contatta unicamente gli URL presenti nel certificato: AIA per l'OCSP, punti di distribuzione per la CRL. Servono il certificato e quello dell'emittente; non viene mai inviata alcuna chiave o password.
- CRL: mostra data di emissione, prossimo aggiornamento, numero della CRL e se il certificato è revocato, con motivo e data. Verifica la firma della CRL.
- OCSP: mostra stato (valido, revocato, sconosciuto), orario della risposta e sua validità, con verifica della firma.
- Un avviso segnala le CRL scadute. Non c'è avviso per quelle prossime alla scadenza: i tempi di rinnovo delle CRL sono stretti per natura.
- Lungo un percorso di certificazione la verifica si può chiedere per tutti gli anelli in una volta, con un solo consenso che elenca ogni indirizzo; si contattano comunque solo gli indirizzi scritti nel certificato di ciascun anello, e l'ancora di fiducia non si controlla.
- Il codice di rete sta in un modulo separato del livello infrastruttura, con timeout, gestione degli errori e test con risposte simulate.

### 8. CRL, risposte OCSP e marche temporali (RFC 3161)
- Lettura e analisi di CRL, risposte OCSP e marche temporali, con viste uniformi a quelle dei certificati (Riepilogo, Tutti i campi, Testo, ASN.1). Le CRL (scaricate dai certificati o fornite come file) si analizzano e si verificano; l'app non crea né modifica CRL.
- Verifica delle marche temporali (firma, certificato della TSA, impronta di un file). Nessuna creazione di marche.

### 9. Conformità e fiducia
- Controlli di conformità ETSI (serie EN 319 412): QCStatements, policy OID, key usage, SAN, con elenco dei controlli ed esito. Le regole derivano da un catalogo scritto e rivisto dall'utente (`docs/controlli-etsi.md`).
- Validazione del percorso di certificazione fino alla radice (RFC 5280), con ancore di fiducia scelte dall'utente.
- Verifica, tramite la Trusted List UE, che l'emittente sia un QTSP qualificato alla data indicata; lista importata da file o scaricata su richiesta.
- Rapporto di qualificazione esportabile.

### 10. Apertura e confronto
- Rilevamento automatico del formato di un file trascinato nella finestra (PEM, DER, Base64, P12 e altri tipi).
- Confronto tra due certificati con le differenze evidenziate campo per campo.

### 11. File firmati (da valutare per ultima)
- Verifica di CAdES, PAdES e XAdES.

## Idee per dopo
- Altre funzioni che emergono con l'uso.

## Questioni aperte
- Quali campi extra della CSR servono davvero nei profili usati al lavoro.
- Se serve la gestione di formati aggiuntivi, per esempio JKS.
