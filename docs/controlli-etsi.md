# Certool – Verifica conformità ETSI EN 319 412: catalogo dei controlli per lo sviluppo

Versione documento: 0.7 (bozza), 2026-11-30. Correzione di C-01 (basicConstraints critico nei certificati end-entity è consentito da RFC 5280 §4.2.1.9: la v0.5/0.6 lo segnalava a torto come falso FAIL). Include confronto tra edizioni del Reg. di esecuzione 2025/1943 e ultime edizioni, lettura di EN 319 411-1 V1.5.1 e TS 119 312 V2.1.1 e riscontro degli ECCG Agreed Cryptographic Mechanisms v2.0 sul PDF integrale.
Ambito: certificati end-entity **qualificati** di firma (persona fisica) e di sigillo (persona giuridica). I certificati per autenticazione web (EN 319 412-4) sono fuori ambito: la norma non è nell'indice del progetto.

## 0. Basi normative, versioni e limiti

### 0.1 Versioni usate
| Norma | Edizione letta (riferimento per questo catalogo) | Edizione resa obbligatoria dal Reg. di esecuzione (UE) 2025/1943 |
|---|---|---|
| EN 319 412-1 | V1.7.1 (2026-05) | V1.6.1 (All. I e II) |
| EN 319 412-2 | V2.5.1 (2026-08) | V2.4.1 (All. I e II) |
| EN 319 412-3 | V1.4.1 (2026-07) | V1.3.1 (solo All. II, sigilli) |
| EN 319 412-5 | V2.6.1 (2026-05) | V2.5.1 (All. I e II) |
| EN 319 411-2 | V2.6.1 (letti §5.3 e §6.6.1) | V2.6.1 |

Gerarchia in caso di conflitto: Reg. eIDAS > Reg. di esecuzione (UE) 2025/1943 > standard nella versione da esso richiamata > edizioni più recenti (stato dell'arte, prassi CAB).

### 0.2 Limiti (leggere prima di sviluppare)
- Le edizioni Reg. 2025/1943 (EN 319 412-1 V1.6.1, 412-2 V2.4.1, 412-3 V1.3.1, 412-5 V2.5.1) sono state **lette dall'archivio locale il 2026-11-30** e confrontate per clausola e ID con le edizioni più recenti (§0.4). Il confronto è per requisiti, non carattere per carattere: gli Annex informativi non sono stati confrontati.
- La colonna **Δ Reg.** riporta l'esito: **=** stesso ID e stessa sostanza nell'edizione richiamata dal Reg. 2025/1943; **≠ / solo latest** differenza da gestire con `edition_basis`.
- Fonti citate dagli standard e **non caricate** nel progetto: IETF RFC 9110, 4516; eIDAS SAML Attribute Profile v1.2; ETSI TS 119 495 (struttura PSD); ISO 3166-1/-2, 4217, 639, 17442. **Verificate online il 2026-11-30** (lette da rfc-editor.org e dal sito ENISA, non caricate nel progetto): RFC 3739 (id-pe-qcStatements 1.3.6.1.5.5.7.1.3; id-qcs-pkixQCSyntax-v2 1.3.6.1.5.5.7.11.2; l'estensione può essere critica o non critica), RFC 5280 (serialNumber intero positivo, max 20 ottetti; id-pe-authorityInfoAccess 1.3.6.1.5.5.7.1.1, non critica; id-ad-ocsp …48.1; id-ad-caIssuers …48.2; id-kp-OCSPSigning 1.3.6.1.5.5.7.3.9; CDP: la CRL deve essere puntata da URI HTTP o LDAP), RFC 9608 (id-ce-noRevAvail 2.5.29.56, syntax NULL, non critica, obbligatoria dove non si pubblicano informazioni di revoca; aggiorna RFC 5280) ed **ECCG Agreed Cryptographic Mechanisms v2.0 (aprile 2025, ENISA)**, versione indicata come applicabile; esiste una v3 in bozza per consultazione pubblica (2 giugno 2026), non applicabile.
- Lette anche EN 319 411-1 V1.5.1 (REV-6.2.4-03A, cl. 6.4.5, REV-6.3.9-15) e ETSI TS 119 312 V2.1.1 (2026-06) (Table 1, 2, 3, 4, 6, 7, §6.2.2, §8.4): per gli algoritmi i controlli B-03, B-04, B-04a, B-04b sono ora concreti. ECCG Agreed Cryptographic Mechanisms 2.0 (aprile 2025, 53 pagine), che TS 119 312 e il Reg. (UE) 2025/1943 richiamano, letti sul PDF integrale il 2026-11-30 (§1.2, §2.3, §4.1, §4.3, §5.2) e salvati in NORMATIVA come «ECCG Agreed Cryptographic Mechanisms version 2.pdf», non ancora nell'indice; l'Allegato A di TS 119 312 (capacità di emittenti e verificatori) non è un controllo sul certificato.
- **Importante**: i confronti del §0.4 tra edizioni confrontano gli *standard*. Il Regolamento 2025/1943 applica gli standard "con gli adeguamenti seguenti" (All. I e II): per la base regolamento valgono gli adeguamenti, che in alcuni casi (algoritmi e chiavi, organizationIdentifier, serialNumber) rendono obbligatorio ciò che lo standard lascia come raccomandazione. Letti il 2026-11-30 dal testo italiano del Regolamento.
- Table 1 di 412-2 §4.3.2 (key usage) **riscontrata visivamente sul PDF** (2026-11-30) in V2.4.1 e V2.5.1: identica nelle due edizioni (pagina 11 di entrambe).

### 0.3 Interpretazione
Distinzione richiesta dal progetto: **(a) testo** = "shall/shall not" letterale; **(b) interpretazione** = regola derivata o condizione dedotta. Nel report ogni esito porta `basis = TEXT | DERIVED`.

### 0.4 Esito del confronto edizioni richiamate dal Reg. 2025/1943 ↔ ultime edizioni
| Norma | Differenze rilevanti (requisiti) | Differenze non rilevanti |
|---|---|---|
| 412-2 V2.4.1 ↔ V2.5.1 | Tutti gli ID GEN/NAT/QCS identici nella sostanza (inclusi NoRevAvail GEN-4.3.11-2A/4.4.1-8A, GEN-4.3.11-1A, NAT-4.2.4-4 corretto, NAT-4.2.4-12A, Table 1). Solo V2.5.1: NOTE 0 sul key usage (mappatura bit ↔ RSA/EC/ML-KEM via RFC 3279, 5480, 9935) | Riferimenti aggiornati (RFC 7230-7235/2818 → RFC 9110; X.520 2012 → 2019). Anomalia di GEN-4.3.7-1 ("clause 4.2.5") presente in **entrambe** |
| **Adeguamenti del Reg. 2025/1943** (All. I e II) | Sul contenuto del certificato incidono: **GEN-4.2.2-2** e **GEN-4.2.5-2** (algoritmo di firma e chiave del soggetto: shall, ECCG Agreed Cryptographic Mechanisms; sostituiscono GEN-4.2.2-1/GEN-4.2.5-1 "should" con TS 119 312 e sopprimono la NOTE sulle raccomandazioni nazionali); **GEN-4.2.3.1-3** (organizationIdentifier dell'emittente = numero del registro ufficiale); **LEG-4.2.1-6** (idem per il soggetto persona giuridica); **GEN-4.2.6-01** (serialNumber unico per certificato rilasciato dal TSP); **GEN-6.6.1-05** (policy OID: già coperto da F-01); **GEN-6.3.3-02/-03** (soggetto persona fisica associato a organizzazione; identificatori di CP). Gli altri adeguamenti (5.2, 6.1, 6.2.2, 6.3.5, 6.3.10 CSS-6.3.10-08, 6.4.4, 6.4.9, 6.5.x) riguardano processi del TSP, non il certificato | Adeguamenti su CP/processi: non producono controlli sul certificato |
| 412-3 V1.3.1 ↔ V1.4.1 | Nessuna: LEG-4.1-1…LEG-4.3.1-4 identici | Solo aggiornamento riferimenti |
| 412-5 V2.5.1 ↔ V2.6.1 | **QCS-4.1-02A** (nessuno statement duplicato) solo in V2.6.1. Statement 1–9, Table 2, QCS-4.2.5-01, QCS-4.3.4-03 (https) e OID QcIdentMethod 1–4 già in V2.5.1 | QCS-4.3.4-01: "ISO 639-1" (2.5.1) vs "ISO 639:2023 Set 1" (2.6.1): equivalenti per codici a 2 lettere; riferimenti RFC 2818 → 9110 |
| 412-1 V1.6.1 ↔ V1.7.1 | Tipi **EOR** ed **EXC** (LEG-5.1.4-03) solo in V1.7.1. Già in V1.6.1: EID, TAX deprecato, TIN/VAT, PSD esteso, LEG-5.1.4-07/-08 (NTR/EUID, sottodivisione), NOTE di 5.2.2, correzioni ASN.1 | Nuovi riferimenti normativi in V1.7.1 (EORI, accise, CIR 2022/1860) |

Nota: l'Annex A di V1.7.1 data "February 2025 V1.7.0" l'elenco CR#1–#6, ma queste CR sono già nel testo di V1.6.1 (giugno 2025): la datazione in V1.7.1 è fuorviante, il contenuto è già nell'edizione richiamata dal Reg. (UE) 2025/1943.

### 0.5 Registro delle fonti: etichette leggibili nei messaggi del tool
Regola per Certool: **nessun messaggio, report o tooltip mostra le sigle interne del progetto** (A01, B04, C01a, D03a, E01…). Nel codice e nel catalogo-dati ogni fonte ha una chiave tecnica stabile (`source_key`) e un'etichetta leggibile; la UI e il testo `rationale_it` usano solo le etichette. Le sigle interne restano solo in questo documento, nei commenti del codice e nei nomi dei file di fixture.

| `source_key` | `label_breve` (nei messaggi) | `titolo_esteso` (nel dettaglio e nell'export) |
|---|---|---|
| `eidas` | Reg. (UE) n. 910/2014 (eIDAS) | Regolamento (UE) n. 910/2014 del Parlamento europeo e del Consiglio, del 23 luglio 2014, in materia di identificazione elettronica e servizi fiduciari per le transazioni elettroniche nel mercato interno (testo consolidato) |
| `ri_2025_1943` | Reg. di esecuzione (UE) 2025/1943 | Regolamento di esecuzione (UE) 2025/1943 della Commissione, del 29 settembre 2025, recante modalità di applicazione del regolamento (UE) n. 910/2014 per quanto riguarda le norme di riferimento applicabili ai certificati qualificati di firme elettroniche e ai certificati qualificati di sigilli elettronici |
| `en_319_412_1` | ETSI EN 319 412-1 | ETSI EN 319 412-1 – Electronic Signatures and Trust Infrastructures (ESI); Certificate Profiles; Part 1: Overview and common data structures |
| `en_319_412_2` | ETSI EN 319 412-2 | ETSI EN 319 412-2 – ESI; Certificate Profiles; Part 2: Certificate profile for certificates issued to natural persons |
| `en_319_412_3` | ETSI EN 319 412-3 | ETSI EN 319 412-3 – ESI; Certificate Profiles; Part 3: Certificate profile for certificates issued to legal persons |
| `en_319_412_5` | ETSI EN 319 412-5 | ETSI EN 319 412-5 – ESI; Certificate Profiles; Part 5: QCStatements |
| `en_319_411_1` | ETSI EN 319 411-1 | ETSI EN 319 411-1 – ESI; Policy and security requirements for Trust Service Providers issuing certificates; Part 1: General requirements |
| `en_319_411_2` | ETSI EN 319 411-2 | ETSI EN 319 411-2 – ESI; Policy and security requirements for Trust Service Providers issuing certificates; Part 2: Requirements for trust service providers issuing EU qualified certificates |
| `en_319_401` | ETSI EN 319 401 | ETSI EN 319 401 – ESI; General Policy Requirements for Trust Service Providers |
| `ts_119_312` | ETSI TS 119 312 | ETSI TS 119 312 – ESI; Cryptographic Suites |
| `rfc_5280` | IETF RFC 5280 | IETF RFC 5280 – Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile |
| `rfc_3739` | IETF RFC 3739 | IETF RFC 3739 – Internet X.509 Public Key Infrastructure: Qualified Certificates Profile |
| `eccg_acm` | ECCG Agreed Cryptographic Mechanisms | ECCG Agreed Cryptographic Mechanisms, versione 2.0 (aprile 2025), European Cybersecurity Certification Group, sottogruppo sulla crittografia, pubblicato da ENISA |
| `rfc_9608` | IETF RFC 9608 | IETF RFC 9608 – No Revocation Available for X.509 Public Key Certificates |
| `icao_9303` | ICAO Doc 9303 | ICAO Doc 9303 – Machine Readable Travel Documents, Parte 3 |

Titoli: `ri_2025_1943` e i titoli di EN 319 401, 411-1, 412-1, 412-2, 412-5 sono quelli riportati nel testo italiano del Reg. (UE) 2025/1943 (All. I), quindi la forma ufficiale richiamata dal Regolamento; EN 319 412-5 confermato anche sul frontespizio del PDF («Electronic Signatures and Trust Infrastructures (ESI); Certificate Profiles; Part 5: QCStatements»). Nota: nel Regolamento i titoli di 412-1 e 412-2 compaiono talvolta senza "Trust" («Electronic Signatures and Infrastructures (ESI)»): usare la forma del frontespizio del PDF per ciascuna norma. I titoli di RFC 3739, 5280 e 9608 sono quelli letti su rfc-editor.org il 2026-11-30. ICAO Doc 9303 resta da conoscenza generale: [fonte non caricata – da verificare].

**Etichetta di una citazione** (generata dal tool da `source_key` + edizione + requisito):
`<label_breve> V<edizione> – <titolo breve>, <ID requisito> (<clausola>)`.
Esempio: *ETSI EN 319 412-2 V2.4.1 – Certificate profile for natural persons, NAT-4.2.4-1 (§4.2.4 Subject)*.
Esempio per il filtro di edizione: *edizione resa obbligatoria dal Regolamento di esecuzione (UE) 2025/1943, Allegato I*, non "edizione B04".

Il `rationale_it` e i campi `requirement` del Finding usano queste etichette; la `source_key` resta nel Finding come campo tecnico per i test e per l'export JSON.

## 1. Modello degli esiti e della giustificazione

| Esito | Quando |
|---|---|
| FAIL | violato un "shall/shall not" e tutte le condizioni sono valutabili dal certificato o dagli input |
| WARN | violato un "should/should not", oppure euristica |
| INFO | "may", presenza di elementi facoltativi, osservazioni |
| NOT_ASSESSABLE | la condizione richiede dati esterni (config CA, trusted list, registri, log); indicare `needs` |
| N/A | requisito non pertinente al profilo rilevato |

Regole: mai FAIL su "may"; mai FAIL se una condizione non è valutabile (usare NOT_ASSESSABLE); mai segnalare come errore i limiti di lunghezza RFC 5280 sugli attributi di nome (NAT-4.2.4-18, LEG-4.2.1-9 li consentono).

Regola edizioni: ogni regola dichiara `in_reg` e `in_latest`. Con `edition_basis=regolamento` una regola con `in_reg=false` (E-04) non produce FAIL (al più INFO con nota); con `latest` vale. Con `edition_basis=entrambe` il report mostra le due colonne e segnala le divergenze (E-04, G-06, e la NOTE 0 di C-03).

Record `Finding` (ogni controllo ne produce uno):
```
check_id, verdict, basis(TEXT|DERIVED), modal(shall|shall_not|should|should_not|conditional),
requirement{source_key, standard_label, standard_title, edition_evaluated, requirement_id, clause},   # label e title dal registro §0.5
reg_edition_note,          # edizione richiamata dal Reg. (UE) 2025/1943 e stato del riscontro
eidas_ref,                 # punto Allegato I/III Reg. 910/2014 (via 412-5 Annex A, informativo)
evidence{path, oid, value, der_offset},
conditions_evaluated{...}, inputs_used{...},
rationale_it               # testo in italiano, vedi template
```
Template `rationale_it`: «[ID] <cosa è stato trovato nel certificato>. <Standard> <edizione>, <ID requisito> (<modale>): <sintesi requisito>. Base: testo|derivata. Riscontro sull'edizione richiamata dal Reg. (UE) 2025/1943 (<ver>): <stato>.»
Nel testo mostrato all'utente compaiono solo `standard_label`/`standard_title` (registro §0.5), mai le sigle interne del progetto.

## 2. Architettura suggerita (livelli separati)
1. Parser ASN.1 (già presente come scheda ASN.1) → modello certificato.
2. Rilevazione profilo (P-xx) con livello di confidenza e override utente.
3. Catalogo regole **come dati** (YAML/JSON): `check_id`, condizioni, test, riferimenti per edizione (`refs: {latest: ..., reg: ...}`), `delta`.
4. Motore di valutazione (puro, senza I/O).
5. Report (JSON + vista uniforme a certificati/CRL/TSA) con tracciabilità eIDAS → standard → clausola.
6. Sonde di rete opzionali (CRL/OCSP/PDS) isolate dal resto.
Input di configurazione: `edition_basis` (regolamento | latest | entrambe; nella UI: «edizione richiamata dal Reg. (UE) 2025/1943» / «ultima edizione ETSI»), `expected_qualified`, `ca_supports_crl`, `ca_supports_ocsp`, `policy_map` (OID TSP → classe ETSI QCP-n/l/n-qscd/l-qscd), `eu_eea_codes`.

## 3. Catalogo dei controlli

Sigle: 412-1, 412-2, 412-3, 412-5 = ETSI EN 319 412-x; 411-1, 411-2 = ETSI EN 319 411-x (edizioni della §0.1; etichette complete nel registro §0.5).

### A. Profilazione (precondizioni)
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID nell'edizione del Reg. 2025/1943 salvo Δ) | Δ Reg. |
|---|---|---|---|---|
| P-01 | Tipo certificato: end-entity (basicConstraints cA assente/false), CA, risponditore OCSP (EKU 1.3.6.1.5.5.7.3.9). Le regole 412-2 su estensioni/AIA/CDP si applicano agli end-entity; i risponditori OCSP sono esclusi da CDP e AIA | N/A sulle regole non pertinenti | 412-2 GEN-4.3.11-1A, GEN-4.4.1-1; §4.3.4/4.3.8/4.3.9/4.3.12 ("not applicable to end entity certificates addressed by the present document") | = |
| P-02 | Profilo soggetto, segnali in ordine: QcType (esign→fisica, eseal→giuridica); semantics identifier in qcStatement-2 (…194121.1.1 fisica / .1.2 giuridica); policy ETSI (…194112.1.0, .1.2 fisica / .1.1, .1.3 giuridica); attributi soggetto. Se in conflitto → finding di incoerenza (F-03) e richiesta di override. Profilo fisica ⇒ 412-2 §4.2.4; giuridica ⇒ 412-3 §4.2.1 (che esclude 412-2 §4.2.4) | DERIVED | 412-3 LEG-4.1-1, LEG-4.2.1-1; 412-5 Table 2 | = |
| P-03 | Qualificato: presenza di esi4-qcStatement-1 (0.4.0.1862.1.1). Se `expected_qualified` e assente → FAIL (vedi E-05); se non atteso → saltare gruppi E/F | TEXT | 412-5 QCS-5-01, Table 2 | = |

### B. Campi base
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID nell'edizione del Reg. 2025/1943 salvo Δ) | Δ Reg. |
|---|---|---|---|---|
| B-01 | version = v3 (intero 2) | FAIL | 412-2 GEN-4.2.1-1 | = |
| B-02 | Conformità generale a RFC 5280 (delegare a un lint PKIX; includere serial number positivo ≤20 ottetti). Il Regolamento aggiunge GEN-4.2.6-01: serialNumber unico per ogni certificato rilasciato dal TSP (non verificabile da un solo certificato: vedi sezione I; se Certool ha un archivio di certificati dello stesso issuer, segnalare duplicati come FAIL) | FAIL / bucket "extra-ETSI" | 412-2 GEN-4.1-1 [RFC 5280 non caricata]; GEN-4.2.6-01 (solo adeguamento del Reg. (UE) 2025/1943, All. I punto 2.5 e All. II punto 3.6) | **≠** (GEN-4.2.6-01 solo nel Regolamento) |
| B-03 | Algoritmo di firma del certificato (hash + schema). **Base regolamento**: conforme agli ECCG Agreed Cryptographic Mechanisms v2.0 (shall, Reg. 2025/1943 GEN-4.2.2-2). Esiti: R = PASS (SHA-256/384/512, SHA3-256/384/512; RSA-PSS; ECDSA/DSA/EC-KCDSA/EC-GDSA su parametri R; ML-DSA, SLH-DSA, LMS, XMSS); L = WARN "meccanismo legacy" (RSA PKCS#1 v1.5, §5.2: L senza data, quindi validità minima L[2031+] secondo §1.2; nota 48: verifica accurata del formato; non è FAIL); **SHA-224 e SHA-512/224: L[2025], scaduto il 2025-12-31 → FAIL DERIVED per certificati con notBefore successivo**; SHA-1 non è una funzione hash agreed (ACM §2.3, testo introduttivo; l'unica deroga riguarda HMAC-SHA-1, §3.3, nota 18, che non è una firma di certificato) → FAIL DERIVED (l'inferenza sulla firma con SHA-1 viene dalla nota 46 di §5.2: lo schema è agreed solo se lo è l'hash). **EdDSA (Ed25519/Ed448) non è elencato negli ACM v2.0** → FAIL DERIVED base regolamento, anche se TS 119 312 V2.1.1 lo classifica R (con nota che lo dichiara indipendente dagli ACM). **Base latest** (412-2 GEN-4.2.2-1 should → TS 119 312 V2.1.1 Table 1, 4): R = PASS, L = INFO, SHA-224 L[2028], EdDSA R; fuori tabella (SHA-1, MD5) = WARN alto | **base regolamento**: FAIL (DERIVED, perché gli ACM sono la fonte dell'obbligo e la mappatura sull'algoritmo è un'interpretazione); **base latest**: WARN | Reg. 2025/1943 GEN-4.2.2-2 → ECCG ACM v2.0 §1.2 (significato di R e L[anno]), §2.3 (hash), §5.2 (schemi, note 46-48). Ultima ed.: 412-2 GEN-4.2.2-1 (should) → TS 119 312 V2.1.1 §5.1, §6.2, §7 | **≠** (shall/ACM nel Regolamento; should/TS 119 312 nello standard; NOTE sulle raccomandazioni nazionali soppressa). **Gli ACM v2.0 e TS 119 312 V2.1.1 non coincidono**: SHA-224 (2025 vs 2028), RSA <3000 bit (2025 vs 2026), EdDSA (assente vs R) |
| B-04 | Chiave pubblica del soggetto. **Base regolamento**: secondo gli ACM v2.0 (shall, GEN-4.2.5-2). ECDSA: solo curve agreed (FRP256v1, brainpoolP256r1/P384r1/P512r1, P-256, P-384, P-521; altre curve → FAIL DERIVED). RSA: n ≥ 3000 bit R; 1900 ≤ n < 3000 L[2025] scaduto (B-04b); n < 1900 non agreed. DSA: log2(p) ≥ 3000 e log2(q) ≥ 250 R. **EdDSA non agreed** (vedi B-03). ML-DSA, SLH-DSA R. **Base latest**: TS 119 312 V2.1.1 Table 3, §8.4 (RSA 1900–2999 fino al 2026-12-31, EdDSA R) | **base regolamento**: FAIL (DERIVED) fuori ACM; **base latest**: WARN | Reg. 2025/1943 GEN-4.2.5-2 → ECCG ACM v2.0 §4.1 (RSA), §4.2 (DSA), §4.3 (curve). Ultima ed.: 412-2 GEN-4.2.5-1 (should) → TS 119 312 V2.1.1 §6.2.2.3 Table 3, §8.4 | **≠** (come B-03) |
| B-04a | RSA: log2(e) > 16 (ACM v2.0 §4.1); TS 119 312 V2.1.1 §6.2.2.1 richiede e dispari con 2^16 < e < 2^256. Controllare e > 2^16, e dispari, e < 2^256 | FAIL (DERIVED) base regolamento; WARN base latest | ECCG ACM v2.0 §4.1; TS 119 312 V2.1.1 §6.2.2.1 | **≠** (come B-04) |
| B-04b | RSA con modulo ≥1900 e <3000 bit (e DSA con p ≥1900/q ≥200 bit). **Base regolamento (ACM v2.0, nota 30-LegacyRSA)**: legacy con termine **2025-12-31**; una proroga nazionale è prevista solo per l'autenticazione di utente/dati, non per i certificati: notBefore successivo al 2025-12-31 → FAIL DERIVED. **Base latest (TS 119 312 V2.1.1 §8.4, Table 6/7)**: nuovi certificati ammessi fino al 2026-12-31 con notAfter ≤ 2028-12-31, poi non ammessi; stessa coppia di chiavi non ricertificabile dopo la scadenza. Modulo <1900: non agreed. Data di riferimento = notBefore; mostrare nel report la data di valutazione. Con data di valutazione prima del 2027-01-01 e notBefore nel 2026: base latest = INFO, base regolamento = FAIL DERIVED | FAIL (DERIVED) / WARN / INFO come sopra | ECCG ACM v2.0 §4.1 nota 30, §4.2; TS 119 312 V2.1.1 §8.4 | **≠** (data 2025-12-31 negli ACM; 2026-12-31 in TS 119 312 V2.1.1) |
| B-05 | Issuer persona giuridica: attributi countryName, organizationName, commonName presenti; ciascuno in una sola istanza | FAIL | 412-2 GEN-4.2.3.1-2, -5 | = |
| B-06 | Issuer persona giuridica: organizationIdentifier presente. Standard: "se esiste un numero di registrazione appropriato" l'identità dell'emittente contiene organizationIdentifier con valore diverso dal nome. Regolamento (adeguamento): il valore è il numero di registrazione quale indicato nel registro ufficiale. Se assente: non determinabile dal solo certificato → NOT_ASSESSABLE (o WARN se la TL del QTSP ne riporta uno); se uguale a organizationName → FAIL; corrispondenza al registro ufficiale → NOT_ASSESSABLE | FAIL / NOT_ASSESSABLE | 412-2 GEN-4.2.3.1-3, -8; Reg. 2025/1943 GEN-4.2.3.1-3 (adeguato); eIDAS All. I(b) via 412-5 Annex A | **≠** (il Regolamento vincola il valore al registro ufficiale) |
| B-07 | Issuer: organizationName = denominazione registrata completa; countryName = paese di stabilimento | NOT_ASSESSABLE (needs: trusted list/registro) | 412-2 GEN-4.2.3.1-6, -7 | = |
| B-08 | Issuer persona fisica (ramo se manca organizationName e ci sono givenName/surname): countryName, (givenName e/o surname) o pseudonym, serialNumber, commonName; una istanza ciascuno. Pseudonym per issuer persona fisica: contrario a eIDAS (NOTE 2) | FAIL / WARN | 412-2 GEN-4.2.3.2-2…-7 | = |
| B-09 | Subject persona fisica: presenti countryName, (givenName e/o surname) **oppure** pseudonym, commonName | FAIL | 412-2 NAT-4.2.4-1 | = |
| B-10 | Subject persona fisica: al più una istanza di commonName e di countryName | FAIL | 412-2 NAT-4.2.4-3 | = |
| B-11 | Subject persona fisica: pseudonym non presente se ci sono givenName/surname | FAIL | 412-2 NAT-4.2.4-4 | = |
| B-12 | Subject persona fisica: givenName/surname presenti se noti; formal representation come da documento d'identità; serialNumber se necessario a garantire unicità del nome nel contesto dell'issuer | NOT_ASSESSABLE (needs: dati di registrazione; INFO se serialNumber assente) | 412-2 NAT-4.2.4-2, -10, -11, -12, -13; eIDAS All. I(c) | = |
| B-13 | Se il nome richiede traslitterazione: conforme a ICAO Doc 9303 Parte 3 §6. Il fatto e il motivo vanno registrati negli eventi di registrazione (EN 319 411-1 V1.5.1 cl. 6.4.5: REG-6.4.5-03, REG-6.4.5-04, OVR-6.4.5-04A; l'elenco di REG-6.4.5-04 non cita la traslitterazione, il legame è la NOTE 2 di NAT-4.2.4-12A) | NOT_ASSESSABLE (needs: log di registrazione) | 412-2 NAT-4.2.4-12A (conditional) + NOTE 2; 411-1 V1.5.1 cl. 6.4.5 | = |
| B-14 | Subject persona fisica: givenName, surname e commonName non dovrebbero usare codifiche/script diversi (euristica per script Unicode; l'esempio della norma lo dichiara "not allowed" pur essendo la regola "should not") | WARN | 412-2 NAT-4.2.4-19 | = |
| B-15 | Subject persona giuridica: presenti countryName, organizationName, organizationIdentifier, commonName; una sola istanza ciascuno | FAIL | 412-3 LEG-4.2.1-2, -3 | = |
| B-16 | Subject persona giuridica: organizationIdentifier presente e diverso da organizationName (standard). Regolamento (LEG-4.2.1-6 adeguato): se è noto un numero di registrazione appropriato, l'attributo contiene il valore di quel numero quale indicato nel registro ufficiale. Controllo sul certificato: diverso dal nome (FAIL se uguale); struttura del valore coerente con G-06 (WARN); corrispondenza al registro → NOT_ASSESSABLE | FAIL / WARN / NOT_ASSESSABLE | 412-3 LEG-4.2.1-6; Reg. 2025/1943, All. II punto 2.2 (adeguamento) | **≠** (vincolo al registro ufficiale solo nel Regolamento) |
| B-17 | Subject persona giuridica: organizationName = denominazione registrata completa; countryName = paese di stabilimento. Euristica: confrontare countryName con il prefisso paese di organizationIdentifier | NOT_ASSESSABLE / WARN (DERIVED) | 412-3 LEG-4.2.1-4, -5 | = |
| B-18 | **Non** applicare a persona giuridica i requisiti NAT-4.2.4 di 412-2 | N/A | 412-3 LEG-4.2.1-1 | = |
| B-19 | **Non** segnalare come errore lunghezze oltre i limiti RFC 5280 per givenName, surname, pseudonym, commonName, organizationName, organizationalUnitName (INFO: ricordare che eventuali limiti applicati vanno dichiarati nel CPS) | regola negativa | 412-2 NAT-4.2.4-18; 412-3 LEG-4.2.1-9 | = |

### C. Estensioni standard (end-entity)
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID nell'edizione del Reg. 2025/1943 salvo Δ) | Δ Reg. |
|---|---|---|---|---|
| C-01 | Nessuna estensione marcata critical se la criticità non è «explicitly allowed or required» da EN 319 412-2 **o da IETF RFC 5280** (GEN-4.1-2: il rinvio a RFC 5280 è parte del requisito). **Possono essere critiche**: keyUsage (RFC 5280 §4.2.1.3: SHOULD critical; 412-2 non lo richiede né lo vieta) e **basicConstraints** (RFC 5280 §4.2.1.9: nei certificati end-entity «MAY appear as a critical or non-critical extension»; 412-2 non ne parla). Altre estensioni critiche → FAIL con il riferimento più specifico: SAN, IAN, EKU, CRL DP e qcStatements «shall not be marked critical» (412-2 GEN-4.3.5-1, 4.3.6-1, 4.3.10-1, 4.3.11-5; 412-5 QCS-4.1-02; esito TEXT); authorityKeyIdentifier e subjectKeyIdentifier MUST essere non critical (RFC 5280 §4.2.1.1, §4.2.1.2); AIA non critical (RFC 5280 §4.2.2.1); estensione non elencata o sconosciuta marcata critical → FAIL DERIVED (nessuna fonte la consente). certificatePolicies critica: C-08 (WARN). SAN critica: RFC 5280 §4.1.2.6 la richiede se il subject è vuoto, ma 412-2 GEN-4.3.5-1 la vieta e prevale (più specifico); in quel caso segnalare anche il subject vuoto. **Il messaggio deve citare il testo completo di GEN-4.1-2 e indicare perché la criticità non è consentita; non deve riassumerlo come «nessuna estensione critica oltre a keyUsage», che è scorretto.** | FAIL (TEXT per SAN/IAN/EKU/CRL DP/qcStatements/AKI/SKI/AIA; DERIVED per le altre) | 412-2 GEN-4.1-2 → RFC 5280 §4.2.1.3, §4.2.1.9 (consentite); GEN-4.3.5-1, 4.3.6-1, 4.3.10-1, 4.3.11-5; 412-5 QCS-4.1-02; RFC 5280 §4.2.1.1, §4.2.1.2, §4.2.2.1 | = |
| C-02 | authorityKeyIdentifier presente con keyIdentifier | FAIL | 412-2 GEN-4.3.1-1 | = |
| C-03 | keyUsage presente e uguale a **uno solo** dei tipi A–F di Table 1. Table 1 verificata sul PDF: A = nonRepudiation; B = nonRepudiation+digitalSignature; C = digitalSignature; D = digitalSignature+(keyEncipherment o keyAgreement); E = (keyEncipherment o keyAgreement); F = nonRepudiation+digitalSignature+(keyEncipherment o keyAgreement). Altri bit (dataEncipherment, keyCertSign, cRLSign, encipher/decipherOnly) fuori tabella | FAIL (bit fuori tabella: DERIVED) | 412-2 NAT-4.3.2-1, Table 1; 412-3 LEG-4.3.1-1, -2 | = (NOTE 0 su ML-KEM solo in V2.5.1) |
| C-04 | Tipi A, C o E da preferire per evitare uso misto | WARN se B, D o F | 412-2 NAT-4.3.2-1 (should) | = |
| C-05 | Se il certificato valida impegno su contenuto firmato/sigillato (QcType esign/eseal, o profilo qualificato di firma/sigillo): tipo A, B o F | FAIL (condizione DERIVED) | 412-2 NAT-4.3.2-2; 412-3 LEG-4.3.1-3 | = |
| C-06 | Tra i tipi ammessi per commitment, tipo A da preferire | WARN se B o F | 412-2 NAT-4.3.2-3; 412-3 LEG-4.3.1-4 | = |
| C-07 | certificatePolicies presente con almeno un identificatore di policy | FAIL | 412-2 GEN-4.3.3-2 | = |
| C-08 | certificatePolicies non critica | WARN | 412-2 GEN-4.3.3-1 (should not) | = |
| C-09 | Assenti: policyMappings, nameConstraints, policyConstraints, inhibitAnyPolicy | FAIL se presenti | 412-2 GEN-4.3.4-1, 4.3.8-1, 4.3.9-1, 4.3.12-1 | = |
| C-10 | subjectAltName, issuerAltName, extendedKeyUsage non critiche | FAIL se critiche | 412-2 GEN-4.3.5-1, 4.3.6-1, 4.3.10-1 | = |
| C-11 | subjectDirectoryAttributes, se presente, non contiene attributi di identificazione del soggetto. **Anomalia del testo**: il requisito rimanda alla "clause 4.2.5" (Subject public key info); presumibilmente intende 4.2.4. Implementare sugli attributi di 4.2.4 e marcare DERIVED | FAIL (DERIVED) | 412-2 GEN-4.3.7-1 | = |
| C-12 | Nome aggiuntivo in altra codifica: ammesso solo in SAN come directoryName | INFO | 412-2 NAT-4.2.4-20 (may) | = |

### D. Informazioni di revoca e AIA
Parametri di configurazione: `ca_supports_crl`, `ca_supports_ocsp` (non dedurli dal certificato: il controllo diventerebbe tautologico). Il risponditore OCSP (P-01) è esente.

| ID | Controllo | Esito | Ref (ultima ed.; stessi ID nell'edizione del Reg. 2025/1943 salvo Δ) | Δ Reg. |
|---|---|---|---|---|
| D-01 | AIA presente | FAIL | 412-2 GEN-4.4.1-2 | = |
| D-02 | AIA con id-ad-caIssuers (1.3.6.1.5.5.7.48.2) e almeno una location; almeno una con schema http:// o https:// | FAIL | 412-2 GEN-4.4.1-3, -4; eIDAS All. I(h) | = |
| D-03 | Se `ca_supports_ocsp`: AIA con id-ad-ocsp (…48.1), almeno una location http/https | FAIL | 412-2 GEN-4.4.1-5, -6 | = |
| D-04 | Se `ca_supports_ocsp`: risponditore pubblico che accetta richieste non firmate e non autenticate (richiede sonda di rete) | NOT_ASSESSABLE offline | 412-2 GEN-4.4.1-7 | = |
| D-05 | Se `ca_supports_crl`: cRLDistributionPoints presente | FAIL | 412-2 GEN-4.3.11-1 | = |
| D-06 | Se CDP presente: almeno un riferimento a CRL pubblica (sonda opzionale); almeno uno con schema **http:// o ldap://** (un CDP solo https:// è non conforme al testo); estensione non critica | FAIL | 412-2 GEN-4.3.11-3, -4, -5 | = |
| D-07 | Senza OCSP in AIA e senza validity assured: CDP obbligatorio. Senza CDP e senza validity assured: riferimento OCSP obbligatorio | FAIL | 412-2 GEN-4.3.11-2, GEN-4.4.1-8; eIDAS All. I(i) | = |
| D-08 | Con validity assured e senza né CDP né OCSP: estensione No Revocation Available (RFC 9608, OID 2.5.29.56) obbligatoria | FAIL | 412-2 GEN-4.3.11-2A, GEN-4.4.1-8A [RFC 9608 verificata online]; 411-2 V2.6.1 CSS-6.3.10-02A (il TSP può non fornire servizi di stato per certificati short-term validity-assured) | = |

### E. QCStatements (EN 319 412-5, con 412-2 §5 e 411-2 §6.6.1)
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID nell'edizione del Reg. 2025/1943 salvo Δ) | Δ Reg. |
|---|---|---|---|---|
| E-01 | Estensione qcStatements (1.3.6.1.5.5.7.1.3) presente nei QC | FAIL | 412-2 QCS-5.1-1; 411-2 GEN-6.6.1-02 | = |
| E-02 | Sintassi conforme a RFC 3739 §3.2.6 e ai moduli ASN.1 dell'Annex B (che prevale sul testo); decodifica DER stretta. Statement sconosciuti: INFO (il modulo è estensibile) | FAIL | 412-5 QCS-4.1-01, -03, -04 | = |
| E-03 | qcStatements non critica | FAIL | 412-5 QCS-4.1-02 | = |
| E-04 | Nessuno statement definito dalla norma ripetuto | FAIL | 412-5 QCS-4.1-02A | **solo latest** |
| E-05 | Table 2: esi4-qcStatement-1 (QcCompliance, 0.4.0.1862.1.1) **obbligatorio**; esi4-qcStatement-7 (QcCClegislation, …1.7) **vietato** per QC UE | FAIL | 412-5 QCS-5-01, Table 2, QCS-4.2.1-01 a/b, QCS-4.2.4-01 | = |
| E-06 | esi4-qcStatement-4 (QcSSCD, …1.4): obbligatorio se la chiave è in QSCD; vietato se la policy non è QCP-n-qscd/QCP-l-qscd. Richiede `policy_map` o input utente | FAIL / NOT_ASSESSABLE | 412-5 Table 2; 411-2 GEN-6.6.1-03, -04; eIDAS All. I(j) | = |
| E-07 | esi4-qcStatement-6 (QcType, …1.6): esattamente un OID (SIZE(1)) tra esign (…1.6.1), eseal (…1.6.2), web (…1.6.3); obbligatorio per sigilli (All. III) | FAIL | 412-5 4.2.3, Table 2; eIDAS All. I(a)/III(a) | = |
| E-08 | esi4-qcStatement-5 (PDS, …1.5), se presente: almeno un URL con language "en"; al più un PDS per lingua; language = codice ISO 639 Set 1 a 2 caratteri; schema **https://** | FAIL | 412-5 Table 2 (a, b), QCS-4.3.4-01, -03 | = |
| E-09 | PDS: struttura secondo EN 319 411-1 Annex A (sonda opzionale sul documento) | WARN | 412-5 QCS-4.3.4-02 (should) | = |
| E-10 | esi4-qcStatement-2 (limite valore, …1.2), se presente: valuta ISO 4217 (alfabetica a 3 lettere o numerica 1..999); forma alfabetica da preferire; valore = amount·10^exponent. Nota: non richiesto da eIDAS 910/2014 | FAIL / WARN | 412-5 QCS-4.3.2-01, -02, NOTE 1 | = |
| E-11 | esi4-qcStatement-3 (retention, …1.3), se presente: INTEGER (anni dopo la scadenza) | INFO | 412-5 4.3.3 | = |
| E-12 | esi4-qcStatement-8 (QcIdentMethod, …1.8), se presente: SIZE(1) con OID ∈ {…1.8.1 eIDAS1 a/b, …1.8.2 eIDAS1 c/d, …1.8.3 eIDAS2 1a a/c/d, …1.8.4 eIDAS2 1a b}; l'OID deve corrispondere al metodo usato (verificabile solo con i dati di registrazione) | FAIL (decodifica) / NOT_ASSESSABLE (corrispondenza) | 412-5 QCS-4.3.5-01, -02, Annex B | = |
| E-13 | esi4-qcStatement-9 (QcQSCDlegislation, …1.9), se presente: CountryName ISO 3166-1 alpha-2 non UE, non SEE, non "EU", non gruppi UE/SEE (lista `eu_eea_codes` da mantenere in config: non è nello standard) | FAIL | 412-5 QCS-4.2.5-01 | = |
| E-14 | Attenzione: **qcStatement-2 di RFC 3739** (semantics, id-qcs-pkixQCSyntax-v2) è cosa diversa da esi4-qcStatement-2 (limite valore, 0.4.0.1862.1.2). Non confondere negli OID e nei messaggi | nota implementativa | 412-1 §5.1.1; 412-5 Annex B | = |

### F. Policy e coerenza
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID nell'edizione del Reg. 2025/1943 salvo Δ) | Δ Reg. |
|---|---|---|---|---|
| F-01 | Presenza di almeno un OID policy ETSI di 411-2 §5.3: 0.4.0.194112.1.0 (QCP-n), .1.1 (QCP-l), .1.2 (QCP-n-qscd), .1.3 (QCP-l-qscd). Con solo OID del TSP: richiede `policy_map` per ricondurlo alla classe; senza mappa → NOT_ASSESSABLE. Nessun OID riconducibile → FAIL | WARN / FAIL / NOT_ASSESSABLE | 412-2 QCS-5.2-1 (should); 411-2 GEN-6.6.1-05 | = |
| F-02 | Coerenza policy ↔ QCStatements: QCP-n-qscd e QCP-l-qscd ⇒ QcSSCD presente; QCP-n e QCP-l ⇒ QcSSCD assente; QCP-l* ⇒ QcType eseal; QCP-n* ⇒ QcType esign o assente | FAIL (regola testuale per QcSSCD; abbinamento QcType: DERIVED) | 412-2 QCS-5.2-2 (shall); 411-2 GEN-6.6.1-03, -04; 412-5 Table 2 | = |
| F-03 | Coerenza profilo: segnali di P-02 in conflitto tra loro (es. QcType esign con organizationIdentifier e senza givenName/surname) | WARN (DERIVED) | 412-3/412-2 + 412-5 | = |

### G. Semantics identifier (EN 319 412-1 §5.1) – raggruppano i requisiti sul formato di serialNumber e organizationIdentifier
Gli identificatori stanno in qcStatement-2 di RFC 3739 (OID id-qcs-pkixQCSyntax-v2 1.3.6.1.5.5.7.11.2 [verificato su RFC 3739]). OID ETSI: …194121.1.1 Natural, .1.2 Legal, .1.3 eIDASNatural, .1.4 eIDASLegal (prefisso 0.4.0).
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID nell'edizione del Reg. 2025/1943 salvo Δ) | Δ Reg. |
|---|---|---|---|---|
| G-01 | Codici paese: ISO 3166-1 alpha-2; ammessi "EU", "UN", "XG" (identificatori globali; per XG l'unicità vale solo nel contesto dell'issuer); codici non assegnati da evitare | FAIL (formato) / WARN | 412-1 GEN-5.1.1-01, -02, -03 | = |
| G-02 | Se c'è l'identificatore Natural e serialNumber: struttura `<3 car. tipo><2 car. paese>-<identificativo>`. Tipi: PAS, IDC, PNO, TAX, TIN, EID, oppure schema locale `XX:` | FAIL | 412-1 NAT-5.1.3-02, -03 | = |
| G-03 | "TAX" deprecato (usare TIN) | WARN | 412-1 NAT-5.1.3-04 (should) | = |
| G-04 | TIN con Grecia: "EL" ammesso al posto di "GR" | regola di accettazione | 412-1 NAT-5.1.3-03 NOTE | = |
| G-05 | Schema locale (`XX:`) o analoghi: nameRegistrationAuthorities presente con almeno un uniformResourceIdentifier; il prefisso a 2 caratteri univoco nel contesto di quell'URI | FAIL | 412-1 NAT-5.1.3-05, -06, -07; LEG-5.1.4-05, -06 | = |
| G-06 | Se c'è l'identificatore Legal e organizationIdentifier: struttura `<3 car. tipo><2 car. paese>-<identificativo>`. Tipi nell'edizione richiamata dal Reg. 2025/1943 (V1.6.1): VAT, NTR, PSD, LEI, oppure `XX:`; **EOR** ed **EXC** esistono solo in V1.7.1 (con `edition_basis=regolamento` un prefisso EOR/EXC è FAIL perché "reserved for future amendments"; con `latest` è ammesso) | FAIL | 412-1 LEG-5.1.4-02, -03 | **≠** (EOR/EXC solo in V1.7.1) |
| G-07 | LEI: paese = "XG". PSD: struttura estesa di TS 119 495 §5.2.1 (**norma non caricata**: controllare solo il prefisso e segnalare). VAT: ammesso il prefisso di Dir. 2006/112/CE art. 215 (es. EL, XI) al posto di ISO 3166-1 | FAIL / NOT_ASSESSABLE | 412-1 LEG-5.1.4-03 (4), (3), LEG-5.1.4-04 | = |
| G-08 | NTR: identificativo nazionale **oppure** EUID (`<id registro>.<numero>`); per identificativi non unici a livello nazionale: forma `NTR<paese>+<sottodivisione ISO 3166-2, max 3 car.>-<id>` | FAIL | 412-1 LEG-5.1.4-07, -08 | = |
| G-09 | Identificatori eIDAS (Natural/Legal): serialNumber/organizationIdentifier conformi a PersonIdentifier/LegalPersonIdentifier (formato nel SAML Attribute Profile v1.2, **non caricato**); equivalenze surname↔FamilyName, givenName↔FirstName, dateOfBirth↔DateOfBirth, organizationName↔LegalName | NOT_ASSESSABLE | 412-1 NAT-5.1.5-01…-04; LEG-5.1.6-01…-04 | = |
| G-10 | Struttura codificata in serialNumber/organizationIdentifier **senza** il relativo semantics identifier | INFO/WARN (euristica) | 412-1 §5.1.1 | = |

### H. Validity assured (short-term)
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID nell'edizione del Reg. 2025/1943 salvo Δ) | Δ Reg. |
|---|---|---|---|---|
| H-01 | Estensione 0.4.0.194121.2.1 con valore NULL (modulo ASN.1) | FAIL (decodifica) | 412-1 GEN-5.2.3-01, §5.2.2 | = |
| H-02 | Se presente: validità (notAfter − notBefore, estremi inclusi) ≤ 24 h. Il limite è derivato: definizione di short-term certificate (412-1 §3.1: validità più breve del ritardo massimo di revoca dichiarato nel CPS) + REV-6.2.4-03A (ritardo massimo di revoca ≤ 24 h) + NOTE di §5.2.2 (informativa). Se il CPS dichiara un ritardo inferiore vale quello (input `cps_max_revocation_delay`; senza input → solo il tetto 24 h) | FAIL (DERIVED) se > 24 h; NOT_ASSESSABLE sul confronto con il CPS | 412-1 §3.1, §5.2.2 NOTE → 411-1 V1.5.1 REV-6.2.4-03A; REV-6.3.9-15/15A | = |
| H-03 | Interazione con revoca: vedi D-07, D-08 | — | 412-1 §5.2.1 NOTE 1, 2 | = |
| H-04 | Un certificato short-term validity-assured **deve** portare l'estensione di §5.2.2. Il certificato da solo non dice se il TSP lo qualifica così: con validità ≤ 24 h e senza estensione → INFO "verificare la qualifica nel CPS" | INFO / NOT_ASSESSABLE | 411-2 V2.6.1 CSS-6.3.10-02B → 412-1 §5.2 | = |
| H-05 | Estensione validity-assured: 411-1 V1.5.1 vieta di usarla in certificati che non sono short-term (GEN-6.6.1-05) e in short-term revocabili (GEN-6.6.1-04); la raccomanda nei short-term non revocabili (GEN-6.6.1-03, should). Dal solo certificato: se presente e validità > 24 h → FAIL (stesso esito di H-02, citare anche GEN-6.6.1-05); se presente su certificato con CDP o OCSP → WARN "verificare nel CPS se il certificato è revocabile" (GEN-6.6.1-04, NOT_ASSESSABLE sulla revocabilità) | FAIL (DERIVED sulla definizione di short-term) / WARN / NOT_ASSESSABLE | 411-1 V1.5.1 GEN-6.6.1-03, -04, -05; REV-6.3.9-15/15A | n/a (411-1 è la stessa edizione richiamata dal Reg. 2025/1943) |

### I. Non verificabili dal solo certificato (sezione obbligatoria del report, "Da verificare con evidenze esterne")
Unicità del serial number per QTSP (eIDAS All. I(f)); unicità del subject nel contesto issuer (NAT-4.2.4-13); denominazione registrata e paese di stabilimento (GEN-4.2.3.1-6/-7, LEG-4.2.1-4/-5); forma ufficiale di nome/cognome (NAT-4.2.4-12); traslitterazione (NAT-4.2.4-12A); esistenza del numero di registrazione (GEN-4.2.3.1-3); effettiva residenza della chiave in QSCD; metodo di identificazione usato (QcIdentMethod). Per ciascuno indicare la fonte di riscontro (trusted list TS 119 612 (non caricata nel progetto come Knowledge), log di registrazione, CPS).

### Fuori perimetro (nota)
Certificati dei responder OCSP: 411-1 CSS-6.6.3-01A (should: estensione OCSPnoCheck) e CSS-6.6.3-01B (shall not: AIA id-ad-ocsp nel certificato del responder). Non sono controlli sul certificato qualificato end-entity; eventuale profilo opzionale "certificato di responder OCSP" (EKU id-kp-OCSPSigning 1.3.6.1.5.5.7.3.9, verificato su RFC 5280). Gli adeguamenti del Reg. 2025/1943 su CRL/OCSP (CSS-6.3.10-08) riguardano il servizio, non il certificato.

## 4. Tracciabilità eIDAS → controlli (da 412-5 Annex A, informativo)
La tabella dell'Annex A cita il Reg. 910/2014 e le lettere dell'Allegato I. **Riscontrata il 2026-11-30 sul testo consolidato del Reg. (UE) n. 910/2014 (18/10/2024)**: le lettere (a)–(j) corrispondono; le lettere (i) di Allegato I e III sono state riformulate dal Reg. 2024/1183 («informazioni relative alla validità del certificato qualificato o ubicazione dei servizi cui è possibile rivolgersi»). Allegato III (sigilli): (c) richiede nome del creatore del sigillo e, se del caso, numero di registrazione. Allegato IV (QWAC) ha lettere diverse e non è coperto.

| Allegato I | Controlli |
|---|---|
| (a) indicazione QC di firma | E-05, E-07 |
| (b) dati del QTSP emittente | B-05…B-08 |
| (c) nome del firmatario o pseudonimo (Allegato III(c) per i sigilli) | B-09…B-17 |
| (d) dati di convalida | B-04 |
| (e) validità | B-02 (lint) |
| (f) codice identificativo univoco | B-02, sez. I |
| (g) firma avanzata/sigillo del QTSP | B-03 |
| (h) posizione del certificato dell'emittente | D-02 |
| (i) posizione servizi di stato | D-03…D-08 |
| (j) indicazione QSCD | E-06 |

## 5. Strategia di test e fette di sviluppo
- Per ogni `check_id`: una fixture conforme e almeno una non conforme ottenuta per mutazione di **un solo** campo da un certificato valido; golden file del report. Usare solo certificati di test o sintetici, mai dati personali reali.
- Test dedicati alle regole negative (B-18, B-19) e alle condizioni (D-03…D-08, E-06) con configurazioni diverse.
- Fette: S1 parser + profilo (P-xx) + modello Finding; S2 campi base (B); S3 estensioni (C); S4 revoca/AIA (D, H); S5 QCStatements (E); S6 semantics (G); S7 policy e coerenza (F); S8 sonde di rete opzionali; S9 doppia valutazione edizione-regolamento/latest (dati di confronto già in §0.4).

## 6. Anomalie e punti aperti
1. 412-2 GEN-4.3.7-1 rimanda alla clause 4.2.5 (Subject public key info) in **entrambe** le edizioni (V2.4.1 e V2.5.1): probabile refuso per 4.2.4, da segnalare a ETSI/CAB se rilevante.
2. 412-1 V1.7.1: Annex A attribuisce a V1.7.0 CR già presenti in V1.6.1 (vedi §0.4): nessun impatto sull'edizione richiamata dal Reg. 2025/1943.
3. Divergenze reali tra edizione richiamata dal Reg. 2025/1943 e ultima edizione da gestire in codice: E-04 (QCS-4.1-02A), G-06 (EOR/EXC), NOTE 0 su key usage (C-03).
4. Table 1 di 412-2: chiusa. Riscontrata sul PDF, identica in V2.4.1 e V2.5.1; la NOTE 0 (mappatura dei bit Key Encipherment/Key Agreement su RSA, EC, ML-KEM) è solo in V2.5.1.
5. 412-2 V2.5.1 ha data di annuncio 30/11/2026 e recepimento nazionale 31/05/2027: prevedere la valutazione affiancata edizione-regolamento/ultima edizione.
6. Regola a data in TS 119 312 V2.1.1 §8.4: dal 2027-01-01 nessun nuovo certificato con RSA <3000 bit. Con data di valutazione 2026-11-30 mancano 31 giorni: segnalare nel report le chiavi RSA tra 1900 e 2999 bit anche quando il certificato è conforme. Livello di obbligo: chiarito e verificato sul testo degli ACM (2026-11-30). Il Regolamento rende obbligatori gli ECCG Agreed Cryptographic Mechanisms (GEN-4.2.2-2, GEN-4.2.5-2, OVR-6.5.1-01A/B/C) e non cita TS 119 312 come obbligatoria. Gli ACM v2.0 sono stati letti sul PDF integrale scaricato da ENISA (2026-11-30, nella cartella NORMATIVA, non ancora nell'indice) e **non coincidono con TS 119 312 V2.1.1**: SHA-224 (L[2025] contro L[2028]), RSA 1900–2999 bit (2025-12-31 contro 2026-12-31), EdDSA (assente contro R). Sulla base regolamento valgono gli ACM; TS 119 312 serve per la base latest. Riscontrati sul PDF: SHA-224 e SHA-512/224 L[2025] (§2.3), RSA 1900–2999 bit L[2025] con nota 30 (§4.1; la proroga nazionale è prevista solo per l'autenticazione di utente/dati), EdDSA non presente (§4.3 e §5.2), SHA-1 non agreed (§2.3). Secondo §1.2, L[2025] significa che il meccanismo smette di essere agreed il 2025-12-31. Da fare: valutare se AgID/ACN abbiano fissato proroghe nazionali. Attenzione: la guida «EUCC Guidelines on Cryptography», 7 pagine, scaricata per errore nella stessa cartella, non contiene le tabelle e dice solo che gli sviluppatori «should consider» e gli evaluator verificano «preferably» gli ACM v2: non è la fonte di questi controlli.
7. 411-1 non dichiara direttamente il limite di 24 h per la validità short-term: lo ricava 412-1 (NOTE di §5.2.2) da REV-6.2.4-03A. Per questo H-02 è FAIL solo come regola derivata.

## 7. Modifiche proposte all'indice (da confermare)
- Aggiungere ECCG Agreed Cryptographic Mechanisms v2.0 (aprile 2025, ENISA) come riga di tipo "altro" tra gli standard, applicabilità Obbligatoria (richiamata da Reg. 2025/1943 All. I e II, e da B06, B09, B10): letto sul PDF integrale il 2026-11-30; il file è già in NORMATIVA come «ECCG Agreed Cryptographic Mechanisms version 2.pdf», da rinominare secondo la convenzione dell'indice.
- Aggiungere come "Da reperire": ETSI TS 119 495 (richiamata da 412-1 LEG-5.1.4-03 e dal Reg. di esecuzione (UE) 2025/2162, All. II, per i sigilli); IETF RFC 5280, 3739, 9608 (riferimento tecnico, gratuiti; già letti online il 2026-11-30); eIDAS SAML Attribute Profile v1.2.
- Valutare riga per ETSI EN 319 412-4 (non pertinente salvo QWAC, già esclusi in sezione B).
- Nella mappa "Rimandi" aggiungere le differenze di edizione di §0.4 (E-04, EOR/EXC, NOTE 0) come note alle righe di EN 319 412-1/-2/-5 (D03/D04/D07 nell'indice).
