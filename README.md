# CerTool

App desktop per Windows che gestisce certificati e chiavi **in locale**, al posto delle operazioni a riga di comando con OpenSSL. Pensata per il lavoro quotidiano in ambito QTSP.

- Un solo eseguibile da lanciare con doppio clic: nessuna installazione, nessun permesso di amministratore.
- Python, PySide6 (interfaccia, tema chiaro e scuro) e `cryptography` usata direttamente, senza chiamare OpenSSL; `asn1crypto` solo per leggere le strutture CMS delle marche temporali.
- Nessuna telemetria. Chiavi, certificati e password non lasciano mai il computer. L'app non usa la rete, con due sole eccezioni, entrambe solo su richiesta e con conferma: la verifica dello stato di revoca e lo scarico delle liste di fiducia UE (vedi "Sicurezza e privacy").

Documenti: [requisiti](docs/requisiti.md) · [piano di sviluppo](docs/piano.md).

## Cosa sa fare

| Area | Funzioni |
|---|---|
| **Aprire** | P12/PFX (anche vecchi, con RC2 e 3DES), PEM, DER, CRT, CER, Base64, CSR. Si può trascinare il file sulla finestra. Il formato si riconosce dal contenuto, non dall'estensione (PEM, DER, Base64, P12); i file riconosciuti ma non ancora visualizzabili (CRL, OCSP, marche temporali, file firmati, PDF, XML, chiavi) vengono indicati con un messaggio. |
| **Ispezionare** | Soggetto, emittente, seriale, validità, algoritmo di firma, chiave, impronte SHA-1 e SHA-256, catena. Schede "Tutti i campi" (albero con filtro e copia dei valori), "Testo" e "ASN.1" (struttura completa con posizioni e lunghezze, come `openssl asn1parse`, con i nomi dei campi X.509). Un certificato con una estensione malformata (capita anche con prestatori qualificati) si apre comunque: l'estensione difettosa è mostrata in forma generica con un avviso e le altre restano normali; la conformità non la dichiara «assente» ma segnala il difetto. |
| **Estensioni** | Key usage, EKU, SAN, basic constraints, SKI/AKI, policy, CRL, AIA, QCStatements (ETSI/eIDAS, PSD2), name constraints e altre. Le sconosciute si mostrano decodificate in modo generico, con il DER in esadecimale. |
| **Verificare** | Giorni alla scadenza con colori (soglia configurabile), accoppiamento chiave/certificato, firme lungo la catena. |
| **Revoca (CRL)** | Su richiesta e con conferma, scarica la CRL dagli URL scritti nel certificato e mostra se è revocato (motivo e data), emissione, prossimo aggiornamento, numero della CRL, firma verificata e un avviso se la CRL è scaduta (una CRL ancora valida non genera avvisi, anche se scade a breve). Menu Verifica → Stato di revoca → «Con la CRL...». Se il certificato dell'emittente non è nel file, l'app guarda prima nelle liste di fiducia UE importate (in locale, senza rete): se trova la CA ti chiede se usarla (e dice da quale lista viene, avvisando se la firma XML della lista non è verificata); altrimenti chiede di scegliere il file della CA sul computer (solo lettura locale). |
| **Revoca (OCSP)** | Menu Verifica → Stato di revoca → «Con l'OCSP...». Interroga il server OCSP indicato nell'AIA del certificato e mostra lo stato (valido, revocato con motivo e data, sconosciuto), chi ha firmato la risposta (la CA o un risponditore delegato con uso «firma OCSP»), l'ora di produzione e la validità (dal/fino al), con la firma verificata. Una risposta con firma non valida, per un altro certificato o scaduta non viene creduta (stato "non determinabile"). Stesse regole della CRL: solo su richiesta, con conferma, solo verso gli URL del certificato. |
| **CRL** | Si aprono come i certificati (anche trascinate, con qualunque estensione): Riepilogo, Tutti i campi, Testo, ASN.1 con i nomi dei campi, e una scheda «Revocati» con l'elenco completo e la ricerca per numero di serie (esadecimale o decimale). Verifica → «Verifica la firma con il certificato della CA...» controlla la firma con un file della CA. Dal controllo di revoca (CRL) la CRL scaricata si può analizzare subito o salvare. L'app non crea né modifica CRL. |
| **OCSP da CA e numero di serie** | Verifica → Stato di revoca → «Con l'OCSP da CA e numero di serie...»: controlla lo stato di un certificato di cui hai solo il seriale, senza aprire nessun file. La CA emittente si sceglie **da file** (PEM o DER, un solo certificato di CA) oppure **dalle liste di fiducia UE importate** (elenco con filtro per Paese, prestatore, servizio o nome). Il seriale si scrive in esadecimale (anche «0A:BC» o «0x0ABC») o in decimale; in modo automatico le sole cifre sono decimali, e un'anteprima mostra come è stato letto (se è un esadecimale di sole cifre, scegli il formato). Poiché non c'è il certificato, l'indirizzo del server OCSP lo scrivi tu (solo http o https). L'esito è lo stesso della verifica OCSP: stato, motivo e data di revoca, risponditore, firma verificata. |
| **Risposte OCSP** | Si aprono come i certificati (anche trascinate): Riepilogo, Tutti i campi (con i certificati inclusi nella risposta), Testo e ASN.1 con i nomi dei campi RFC 6960. Si vedono esito, risponditore, ora di produzione, stato per ogni certificato (con motivo e data di revoca), validità e nonce. Verifica → «Verifica la firma con il certificato della CA...» controlla la firma (CA o risponditore delegato). Dal controllo di revoca (OCSP) la risposta ricevuta si può analizzare subito o salvare. |
| **Marche temporali (RFC 3161)** | Si aprono come i certificati, sia la marca sola (.tst, .p7s) sia la risposta completa della TSA (.tsr): data e ora, precisione, TSA, policy, impronta marcata, firmatario, attributi firmati, certificati inclusi, ASN.1 con i nomi dei campi. L'app controlla da sola integrità del contenuto, firma, uso «timeStamping» del certificato della TSA, coerenza con l'attributo signingCertificate e validità del certificato alla data della marca; con Verifica → «Verifica la firma con il certificato della CA...» aggiunge il controllo dell'emittente (un solo livello: il percorso fino alla radice è una funzione a parte). Verifica → «Confronta la marca temporale con un file...» calcola l'impronta del file (anche molto grande) e dice se è quella marcata. L'app non crea marche temporali. |
| **Conformità ETSI (EN 319 412)** | Scheda «Conformità» per ogni certificato: elenco dei controlli con esito (conforme, non conforme, avviso, informazione, non verificabile dal solo certificato, non applicabile), motivazione in italiano con norma, edizione e requisito, e distinzione tra regola letterale («testo») e dedotta («derivata»). Coprono l'intero catalogo: profilo del soggetto, campi base e nomi, algoritmi e chiavi (secondo gli ECCG Agreed Cryptographic Mechanisms per il Regolamento e TS 119 312 per l'ultima edizione), estensioni, AIA e punti di distribuzione delle CRL, QCStatements, policy, identificatori (semantics identifier), validity assured e la sezione «da verificare con evidenze esterne» per ciò che il certificato da solo non può dire. Le edizioni sono quelle richiamate dal Regolamento di esecuzione (UE) 2025/1943, l'ultima edizione ETSI o entrambe affiancate; ogni controllo cita la fonte con il titolo (norma, versione, requisito). Il catalogo e le sue fonti sono in `docs/controlli-etsi.md`. Opzioni in Qualificazione UE → «Opzioni di conformità ETSI...». I risultati sono uno strumento di supporto, non una certificazione di conformità. Gli ID dei controlli sono sigle interne: passando il mouse si vede il gruppo, il controllo e le norme; un clic sull'ID apre, nella tabella «Riferimenti normativi» sotto l'elenco, la norma (titolo ed edizione) e il requisito, e un clic sull'ID lì riporta al controllo. |
| **Percorso di certificazione** | Verifica → «Valida il percorso di certificazione...» costruisce il percorso dal certificato selezionato usando i certificati del file aperto e lo valida fino a un'ancora di fiducia **scelta da te** (nessuna fiducia nell'archivio di Windows), a una data a scelta. Per ogni anello controlla: nome dell'emittente, firma, validità, basicConstraints e pathLenConstraint, keyUsage (keyCertSign), nameConstraints (DNS, e-mail, URI, directory, IP), estensioni critiche non trattabili e algoritmi o chiavi deboli. Se ci sono percorsi alternativi (cross-firme) sceglie quello valido. Le ancore si importano da file in «Ancore di fiducia...» (si salva solo la parte pubblica) o si indicano per una singola verifica. **Non** elabora le policy (certificatePolicies, policyMappings, policyConstraints, inhibitAnyPolicy) né la revoca, e lo dichiara nel rapporto; i nomi si confrontano ignorando maiuscole e spazi doppi, non con la normalizzazione completa della RFC 5280. Esito riscontrato anche con `openssl verify`. Dal rapporto, «Verifica la revoca del percorso...» controlla la revoca di tutti gli anelli (tranne l'ancora) con **un solo consenso** che elenca ogni indirizzo, a scelta: OCSP con ripiego sulla CRL, solo OCSP o solo CRL. Si contattano solo gli indirizzi scritti in ciascun certificato; un anello che non risponde non ferma gli altri, e l'esito è per anello (valido, revocato con motivo e data, non determinabile). |
| **Liste di fiducia UE (Trusted List)** | Fiducia → «Liste di fiducia UE...»: si importano da file (o si scaricano, vedi «Sicurezza e privacy») le liste dei Paesi e la lista principale; si tiene la più recente per Paese. Qualificazione UE → «Verifica l'emittente nelle liste di fiducia UE...» cerca se l'emittente del certificato selezionato è un prestatore di servizi fiduciari: per certificato o chiave, identificativo della chiave (AKI/SKI) o nome. Mostra prestatore, Paese, servizio (es. emissione di certificati qualificati, CA/QC), a cosa serve, come è stato riconosciuto e lo **stato del servizio alla data di oggi e alla data di emissione del certificato** (con lo storico): un servizio ritirato oggi poteva essere qualificato quando il certificato fu emesso. Avverte se le liste sono scadute o se manca quella del Paese. **Firma XML delle liste**: si verifica (digest e firma, con RSA, RSA-PSS o ECDSA) e la colonna «Firma XML» dice se la lista è *verificata*, firmata da un certificato non riconosciuto, non valida, non firmata o non verificabile. Il punto di partenza fidato è il certificato di firma della lista principale: lo memorizza il programma al primo scarico dal server dell'UE (vedi «Sicurezza e privacy») oppure lo importi tu da «Firmatari fidati...» (per esempio da quelli pubblicati nella Gazzetta ufficiale dell'UE); le liste dei Paesi si verificano con i certificati che una lista principale verificata indica per quel Paese. |
| **Rapporto di qualificazione** | Qualificazione UE → «Rapporto di qualificazione...»: per il certificato selezionato riunisce in un solo rapporto la conformità ai profili ETSI, la validazione del percorso (con le ancore scelte da te), la ricerca dell'emittente nelle liste di fiducia UE e, solo se lo spunti e dopo il consenso in rete, la revoca lungo il percorso. Aggiunge controlli incrociati (es. il certificato dichiara QcCompliance e l'emittente era qualificato alla data di emissione; soggetto e scopo del servizio) e una conclusione: esito positivo, negativo o non determinabile (se mancano liste, ancore o revoca). Come la validazione del percorso, offre la spunta «Cerca anche nelle liste di fiducia UE importate»: usa come ancore i certificati dei servizi di emissione qualificati (CA/QC) con stato attivo alla data di verifica. Con «Solo le liste con firma XML verificata» si escludono quelle non autenticate; altrimenti è una scelta tua e il rapporto scrive per quali liste la firma non è verificata. Si salva in HTML autonomo (senza script né risorse esterne) o in testo. È uno strumento di supporto, **non una certificazione**; i limiti (stato della firma XML delle liste, criteri di certificazione non elaborati) sono scritti in fondo al rapporto. |
| **Confrontare** | Menu Verifica → «Confronta due certificati...». Si scelgono due certificati (da file diversi o due della stessa catena) e si vedono tutti i campi affiancati, con evidenza di quelli diversi, presenti solo da un lato o uguali. Le estensioni si abbinano per nome, quindi l'ordine non conta. Filtro «solo differenze» e salvataggio come testo. |
| **Estrarre** | Certificato, chiave pubblica, chiave privata (cifrata o no, su richiesta) e catena CA, in PEM o DER. |
| **Convertire** | PEM, DER e Base64 per certificati, chiavi e CSR. Le chiavi cifrate restano cifrate. |
| **P12** | Cambio password, ricifratura con algoritmi moderni, creazione da chiave, certificato e catena. |
| **CSR** | Generazione di chiave (RSA 2048/3072/4096, EC P-256/384/521) e CSR con soggetto, SAN, key usage, EKU, policy, estensioni personalizzate e attributi. Lettura di CSR esistenti. |

## Scarica

Prendi `CerTool.exe` dalla pagina delle [Release](../../releases): è un unico file, non richiede
installazione.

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

I test usano solo certificati, chiavi e P12 generati al volo, mai materiale reale. Alcuni test confrontano i risultati con la riga di comando `openssl` se è presente (per esempio per creare un P12 con RC2); se manca vengono saltati.

## Build

```powershell
.\scripts\build.ps1
```

Produce `dist\CerTool.exe` (circa 40 MB): eseguibile unico, non versionato. L'icona (`assets\icon.ico`) si rigenera con `.\.venv\Scripts\python scripts\make_icon.py`.

Note: al primo avvio l'exe si decomprime in una cartella temporanea dell'utente, quindi parte con qualche secondo di ritardo. Alcuni antivirus aziendali possono segnalare gli exe PyInstaller; in tal caso si valuta la modalità `--onedir`.

## Struttura del codice

```
src/certool/
  core/            logica crittografica e di parsing, senza interfaccia grafica
  services/        i casi d'uso (aprire, estrarre, convertire, P12, CSR, ...)
  ui/              solo presentazione (PySide6); parla solo con i servizi
  infrastructure/  file, impostazioni, log
tests/             pytest su core, servizi e interfaccia
docs/              requisiti e piano
scripts/           build e generazione dell'icona
```

Le dipendenze vanno in una sola direzione: interfaccia → servizi → core. Un test controlla che il core non importi PySide6 e che l'interfaccia non importi né il core né `cryptography`. Ogni nuova funzione è un caso d'uso nei servizi più una vista nell'interfaccia.

## Sicurezza e privacy

- Tutto avviene in locale. Nessuna chiave, certificato o password passa da servizi online o dalla rete.
- **Prima eccezione di rete: la verifica di revoca.** Parte solo se la chiedi (menu Verifica), mostra prima l'elenco degli URL che verranno contattati e aspetta la tua conferma (il pulsante predefinito è «Annulla»). Contatta solo gli URL scritti nel certificato (punti di distribuzione per la CRL, AIA per l'OCSP). Con la CRL è un semplice download: non viaggia nulla del certificato. Con l'OCSP la richiesta contiene l'identificativo del certificato (numero di serie e impronte del nome e della chiave dell'emittente), quindi **il server sa quale certificato stai controllando**: la finestra di conferma lo dice. In nessun caso si inviano chiavi, password o altri dati. Il server della CA vede anche il tuo indirizzo IP. Il codice di rete sta in un solo modulo (`infrastructure/network.py`), con timeout (10 s per operazione, 30 s in totale), limite di 10 MB, solo http/https, niente credenziali negli URL e al massimo 3 reindirizzamenti; un test impedisce a qualsiasi altro modulo di usare la rete. Gli URL non finiscono nei log. Unica differenza in «OCSP da CA e numero di serie»: senza il certificato non c'è un indirizzo da cui leggere il server, quindi si contatta solo l'indirizzo che scrivi tu, e la finestra di conferma lo mostra insieme a ciò che viaggia (seriale e impronte del nome e della chiave della CA).
- **Seconda eccezione di rete: lo scarico delle liste di fiducia UE** (Fiducia → «Liste di fiducia UE...» → «Scarica dalla rete...»). Parte solo se lo chiedi e dopo la tua conferma, che elenca ogni indirizzo (puoi togliere la spunta a quelli che non vuoi). Gli indirizzi ammessi sono solo la lista principale europea (indirizzo fisso nel programma) e i puntatori contenuti nella lista principale già importata: non si può scaricare da un indirizzo scelto a mano, e un indirizzo comparso in una lista aggiornata non viene contattato senza un nuovo consenso. Viaggia una normale richiesta web: non viene inviato nulla dei tuoi certificati, ma i server vedono il tuo indirizzo IP. **Fiducia al primo uso:** scaricando la lista principale dall'indirizzo fisso del programma, in https, se la firma è corretta e non hai ancora firmatari fidati, il certificato di firma contenuto nella lista viene memorizzato come fidato (la finestra di conferma e l'esito lo dicono, con l'impronta SHA-256). L'autenticità poggia quindi sul collegamento https con il server dell'UE. Un firmatario diverso da quelli già fidati (per esempio dopo un rinnovo) non viene mai accettato da solo: lo confermi tu importandolo da «Firmatari fidati». Le liste dei Paesi si verificano poi con i certificati indicati dalla lista principale verificata. L'importazione da file resta sempre possibile e non usa la rete.
- Le password non finiscono mai nei log, né in file temporanei, né in argomenti di comandi.
- Le chiavi private non si salvano se non su richiesta esplicita; quando si salvano si propone di cifrarle.
- I file prodotti vengono scritti in modo atomico (prima un file temporaneo, poi la sostituzione) e un P12 appena creato viene riaperto e confrontato con i dati di partenza prima di essere scritto.
- **Limite noto:** Python non permette di cancellare con certezza dalla memoria password e chiavi dopo l'uso. L'app tiene la password di un P12 solo finché il file è aperto e riapre il file per ogni estrazione, così la chiave esiste in memoria solo durante l'operazione.
- **Limite noto:** il controllo di integrità (MAC) dei P12 prodotti usa 2048 iterazioni, valore fissato dalla libreria. Scegliere password lunghe e casuali.
- **Limite noto (OCSP):** la richiesta non usa il «nonce» anti-replay, perché molti risponditori e le cache (CDN) non lo supportano. La freschezza si controlla con le date della risposta (dal/fino al), che l'app verifica.

## Log e impostazioni

L'app scrive due piccoli file in `%LOCALAPPDATA%\CerTool`:

- `certool.log`: eventi generici (tipo di operazione, formato, numero di certificati) e, per gli errori imprevisti, solo il tipo dell'eccezione e le righe di codice coinvolte. **Mai** password, chiavi, contenuto dei certificati, nomi o percorsi dei file. Ruota da solo (circa 256 KB, 2 copie).
- `settings.json`: tema scuro e soglia di scadenza imminente (giorni).

Con la variabile d'ambiente `CERTOOL_HOME` si sceglie un'altra cartella, per esempio per usare l'app da una chiavetta senza lasciare tracce sul computer.
