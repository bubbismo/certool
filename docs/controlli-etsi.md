# Certool – Verifica conformità ETSI EN 319 412: catalogo dei controlli per lo sviluppo

Versione documento: 0.3 (bozza), 2026-11-30. Include confronto B04 vs ultime edizioni e lettura di EN 319 411-1 V1.5.1 e TS 119 312 V2.1.1.
Ambito: certificati end-entity **qualificati** di firma (persona fisica) e di sigillo (persona giuridica). I certificati per autenticazione web (EN 319 412-4) sono fuori ambito: la norma non è nell'indice del progetto.

## 0. Basi normative, versioni e limiti

### 0.1 Versioni usate
| Norma | Edizione letta (riferimento per questo catalogo) | Edizione resa obbligatoria da Reg. (UE) 2025/1943 (B04) |
|---|---|---|
| EN 319 412-1 | V1.7.1 (2026-05) [D03] | V1.6.1 [D03a] (All. I e II) |
| EN 319 412-2 | V2.5.1 (2026-08) [D04] | V2.4.1 [D04a] (All. I e II) |
| EN 319 412-3 | V1.4.1 (2026-07) [D05] | V1.3.1 [D05a] (solo All. II, sigilli) |
| EN 319 412-5 | V2.6.1 (2026-05) [D07] | V2.5.1 [D07a] (All. I e II) |
| EN 319 411-2 | V2.6.1 [D02] (letti §5.3 e §6.6.1) | V2.6.1 |

Gerarchia in caso di conflitto: Reg. eIDAS > B04 > standard nella versione richiamata da B04 > edizioni più recenti (stato dell'arte, prassi CAB).

### 0.2 Limiti (leggere prima di sviluppare)
- Le edizioni B04 (D03a, D04a, D05a, D07a) sono state **lette dall'archivio locale il 2026-11-30** e confrontate per clausola e ID con le edizioni più recenti (§0.4). Il confronto è per requisiti, non carattere per carattere: gli Annex informativi non sono stati confrontati.
- La colonna **Δ B04** riporta l'esito: **=** stesso ID e stessa sostanza nella versione B04; **≠ / solo latest** differenza da gestire con `edition_basis`.
- Fonti citate dagli standard e **non caricate** nel progetto: IETF RFC 5280, 3739, 9608, 9110, 4516; eIDAS SAML Attribute Profile v1.2; ETSI TS 119 495 (struttura PSD); ISO 3166-1/-2, 4217, 639, 17442. Gli OID IETF riportati sotto sono da conoscenza generale: [fonte non caricata – da verificare].
- Lette anche EN 319 411-1 V1.5.1 [D01] (REV-6.2.4-03A, cl. 6.4.5, REV-6.3.9-15) e ETSI TS 119 312 V2.1.1 (2026-06) [C03] (Table 1, 2, 3, 4, 6, 7, §6.2.2, §8.4): per gli algoritmi i controlli B-03, B-04, B-04a, B-04b sono ora concreti. Non caricati: ECCG Agreed Cryptographic Mechanisms 2.0 (aprile 2025), che TS 119 312 e B04 richiamano; l'Allegato A di TS 119 312 (capacità di emittenti e verificatori) non è un controllo sul certificato.
- Le tabelle di verità (Key usage, Table 1 di 412-2 §4.3.2) sono state estratte da testo piatto: **riscontrare visivamente sul PDF** prima di codificarle.

### 0.3 Interpretazione
Distinzione richiesta dal progetto: **(a) testo** = "shall/shall not" letterale; **(b) interpretazione** = regola derivata o condizione dedotta. Nel report ogni esito porta `basis = TEXT | DERIVED`.

### 0.4 Esito del confronto edizioni B04 ↔ ultime edizioni
| Norma | Differenze rilevanti (requisiti) | Differenze non rilevanti |
|---|---|---|
| 412-2 V2.4.1 ↔ V2.5.1 | Tutti gli ID GEN/NAT/QCS identici nella sostanza (inclusi NoRevAvail GEN-4.3.11-2A/4.4.1-8A, GEN-4.3.11-1A, NAT-4.2.4-4 corretto, NAT-4.2.4-12A, Table 1). Solo V2.5.1: NOTE 0 sul key usage (mappatura bit ↔ RSA/EC/ML-KEM via RFC 3279, 5480, 9935) | Riferimenti aggiornati (RFC 7230-7235/2818 → RFC 9110; X.520 2012 → 2019). Anomalia di GEN-4.3.7-1 ("clause 4.2.5") presente in **entrambe** |
| 412-3 V1.3.1 ↔ V1.4.1 | Nessuna: LEG-4.1-1…LEG-4.3.1-4 identici | Solo aggiornamento riferimenti |
| 412-5 V2.5.1 ↔ V2.6.1 | **QCS-4.1-02A** (nessuno statement duplicato) solo in V2.6.1. Statement 1–9, Table 2, QCS-4.2.5-01, QCS-4.3.4-03 (https) e OID QcIdentMethod 1–4 già in V2.5.1 | QCS-4.3.4-01: "ISO 639-1" (2.5.1) vs "ISO 639:2023 Set 1" (2.6.1): equivalenti per codici a 2 lettere; riferimenti RFC 2818 → 9110 |
| 412-1 V1.6.1 ↔ V1.7.1 | Tipi **EOR** ed **EXC** (LEG-5.1.4-03) solo in V1.7.1. Già in V1.6.1: EID, TAX deprecato, TIN/VAT, PSD esteso, LEG-5.1.4-07/-08 (NTR/EUID, sottodivisione), NOTE di 5.2.2, correzioni ASN.1 | Nuovi riferimenti normativi in V1.7.1 (EORI, accise, CIR 2022/1860) |

Nota: l'Annex A di V1.7.1 data "February 2025 V1.7.0" l'elenco CR#1–#6, ma queste CR sono già nel testo di V1.6.1 (giugno 2025): la datazione in V1.7.1 è fuorviante, il contenuto è in B04.

## 1. Modello degli esiti e della giustificazione

| Esito | Quando |
|---|---|
| FAIL | violato un "shall/shall not" e tutte le condizioni sono valutabili dal certificato o dagli input |
| WARN | violato un "should/should not", oppure euristica |
| INFO | "may", presenza di elementi facoltativi, osservazioni |
| NOT_ASSESSABLE | la condizione richiede dati esterni (config CA, trusted list, registri, log); indicare `needs` |
| N/A | requisito non pertinente al profilo rilevato |

Regole: mai FAIL su "may"; mai FAIL se una condizione non è valutabile (usare NOT_ASSESSABLE); mai segnalare come errore i limiti di lunghezza RFC 5280 sugli attributi di nome (NAT-4.2.4-18, LEG-4.2.1-9 li consentono).

Regola edizioni: ogni regola dichiara `in_b04` e `in_latest`. Con `edition_basis=B04` una regola con `in_b04=false` (E-04) non produce FAIL (al più INFO con nota); con `latest` vale. Con `edition_basis=entrambe` il report mostra le due colonne e segnala le divergenze (E-04, G-06, e la NOTE 0 di C-03).

Record `Finding` (ogni controllo ne produce uno):
```
check_id, verdict, basis(TEXT|DERIVED), modal(shall|shall_not|should|should_not|conditional),
requirement{standard, edition_evaluated, requirement_id, clause},
b04_edition_note,          # edizione B04 e stato del riscontro ("da verificare" finché D0xa non letta)
eidas_ref,                 # punto Allegato I/III Reg. 910/2014 (via 412-5 Annex A, informativo)
evidence{path, oid, value, der_offset},
conditions_evaluated{...}, inputs_used{...},
rationale_it               # testo in italiano, vedi template
```
Template `rationale_it`: «[ID] <cosa è stato trovato nel certificato>. <Standard> <edizione>, <ID requisito> (<modale>): <sintesi requisito>. Base: testo|derivata. Riscontro su versione B04 <ver>: <stato>.»

## 2. Architettura suggerita (livelli separati)
1. Parser ASN.1 (già presente come scheda ASN.1) → modello certificato.
2. Rilevazione profilo (P-xx) con livello di confidenza e override utente.
3. Catalogo regole **come dati** (YAML/JSON): `check_id`, condizioni, test, riferimenti per edizione (`refs: {latest: ..., b04: ...}`), `delta`.
4. Motore di valutazione (puro, senza I/O).
5. Report (JSON + vista uniforme a certificati/CRL/TSA) con tracciabilità eIDAS → standard → clausola.
6. Sonde di rete opzionali (CRL/OCSP/PDS) isolate dal resto.
Input di configurazione: `edition_basis` (B04 | latest | entrambe), `expected_qualified`, `ca_supports_crl`, `ca_supports_ocsp`, `policy_map` (OID TSP → classe ETSI QCP-n/l/n-qscd/l-qscd), `eu_eea_codes`.

## 3. Catalogo dei controlli

Sigle: 412-1 = D03, 412-2 = D04, 412-3 = D05, 412-5 = D07, 411-2 = D02 (edizioni della §0.1).

### A. Profilazione (precondizioni)
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID in B04 salvo Δ) | Δ B04 |
|---|---|---|---|---|
| P-01 | Tipo certificato: end-entity (basicConstraints cA assente/false), CA, risponditore OCSP (EKU 1.3.6.1.5.5.7.3.9). Le regole 412-2 su estensioni/AIA/CDP si applicano agli end-entity; i risponditori OCSP sono esclusi da CDP e AIA | N/A sulle regole non pertinenti | 412-2 GEN-4.3.11-1A, GEN-4.4.1-1; §4.3.4/4.3.8/4.3.9/4.3.12 ("not applicable to end entity certificates addressed by the present document") | = |
| P-02 | Profilo soggetto, segnali in ordine: QcType (esign→fisica, eseal→giuridica); semantics identifier in qcStatement-2 (…194121.1.1 fisica / .1.2 giuridica); policy ETSI (…194112.1.0, .1.2 fisica / .1.1, .1.3 giuridica); attributi soggetto. Se in conflitto → finding di incoerenza (F-03) e richiesta di override. Profilo fisica ⇒ 412-2 §4.2.4; giuridica ⇒ 412-3 §4.2.1 (che esclude 412-2 §4.2.4) | DERIVED | 412-3 LEG-4.1-1, LEG-4.2.1-1; 412-5 Table 2 | = |
| P-03 | Qualificato: presenza di esi4-qcStatement-1 (0.4.0.1862.1.1). Se `expected_qualified` e assente → FAIL (vedi E-05); se non atteso → saltare gruppi E/F | TEXT | 412-5 QCS-5-01, Table 2 | = |

### B. Campi base
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID in B04 salvo Δ) | Δ B04 |
|---|---|---|---|---|
| B-01 | version = v3 (intero 2) | FAIL | 412-2 GEN-4.2.1-1 | = |
| B-02 | Conformità generale a RFC 5280 (delegare a un lint PKIX; includere serial number positivo ≤20 ottetti) | FAIL / bucket "extra-ETSI" | 412-2 GEN-4.1-1 [RFC 5280 non caricata] | = |
| B-03 | Algoritmo di firma del certificato (hash + schema) secondo TS 119 312 V2.1.1 Table 4 e Table 1: R (raccomandato) = PASS: RSA-PSS con SHA-2/SHA-3, ECDSA con SHA-2/SHA-3, Ed25519, Ed448, ML-DSA, SLH-DSA, DSA con SHA-2/3; L (legacy) = WARN con nota "ammesso per interoperabilità": RSA PKCS#1 v1.5 con SHA-256/384/512, EC-SDSA-opt; SHA-224 è L[2028]. Hash o suite fuori tabella (es. MD5, SHA-1) = WARN di fascia alta (DERIVED: §5.1 e §7 "shall be used") | WARN (il requisito referente 412-2 è "should") | 412-2 GEN-4.2.2-1 → TS 119 312 V2.1.1 [C03] §5.1 Table 1, §6.2, §7 Table 4, §4 | n/a (TS 119 312 non risulta richiamata per nome nell'estratto B04 letto; B04 cita gli ECCG Agreed Cryptographic Mechanisms: verificare il livello di obbligo) |
| B-04 | Chiave pubblica del soggetto: algoritmo e parametri secondo TS 119 312 V2.1.1. ECDSA solo con curve di Table 3 (FRP256v1, brainpoolP256r1/P384r1/P512r1, P-256, P-384, P-521; altre curve fuori tabella, es. P-224 o secp256k1 = WARN alto, DERIVED). RSA: lunghezza modulo da §8.4 Table 6 (vedi B-04b). EdDSA, ML-DSA, SLH-DSA: R | WARN (il requisito referente 412-2 è "should") | 412-2 GEN-4.2.5-1 → TS 119 312 V2.1.1 §6.2.2.3 Table 3, §8.4 | n/a |
| B-04a | RSA: esponente pubblico e dispari con 2^16 < e < 2^256 | WARN (shall di TS 119 312, ma il referente 412-2 è "should") | TS 119 312 V2.1.1 §6.2.2.1 | n/a |
| B-04b | RSA (e DSA, Table 7) con modulo ≥1900 e <3000 bit: classe L[2026]. Regola a data: se notBefore > 2026-12-31 → non ammesso per nuovi certificati; se notBefore ≤ 2026-12-31 → notAfter ≤ 2028-12-31; la stessa coppia di chiavi non va ricertificata dopo la scadenza. Modulo <1900 bit: fuori tabella (non raccomandato). Modulo ≥3000: R. La data di riferimento è notBefore, non la data del controllo; esporre comunque la data di valutazione nel report | WARN alto (shall di TS 119 312 §8.4) / INFO | TS 119 312 V2.1.1 §8.4 Table 6, Table 7, NOTE 1 | n/a |
| B-05 | Issuer persona giuridica: attributi countryName, organizationName, commonName presenti; ciascuno in una sola istanza | FAIL | 412-2 GEN-4.2.3.1-2, -5 | = |
| B-06 | Issuer: organizationIdentifier presente e diverso da organizationName. Se assente: la condizione "se esiste un numero di registrazione appropriato" non è determinabile dal solo certificato → NOT_ASSESSABLE (o WARN se la TL del QTSP ne riporta uno); se uguale a organizationName → FAIL | FAIL / NOT_ASSESSABLE | 412-2 GEN-4.2.3.1-3, -8; eIDAS All. I(b) via 412-5 Annex A | = |
| B-07 | Issuer: organizationName = denominazione registrata completa; countryName = paese di stabilimento | NOT_ASSESSABLE (needs: trusted list/registro) | 412-2 GEN-4.2.3.1-6, -7 | = |
| B-08 | Issuer persona fisica (ramo se manca organizationName e ci sono givenName/surname): countryName, (givenName e/o surname) o pseudonym, serialNumber, commonName; una istanza ciascuno. Pseudonym per issuer persona fisica: contrario a eIDAS (NOTE 2) | FAIL / WARN | 412-2 GEN-4.2.3.2-2…-7 | = |
| B-09 | Subject persona fisica: presenti countryName, (givenName e/o surname) **oppure** pseudonym, commonName | FAIL | 412-2 NAT-4.2.4-1 | = |
| B-10 | Subject persona fisica: al più una istanza di commonName e di countryName | FAIL | 412-2 NAT-4.2.4-3 | = |
| B-11 | Subject persona fisica: pseudonym non presente se ci sono givenName/surname | FAIL | 412-2 NAT-4.2.4-4 | = |
| B-12 | Subject persona fisica: givenName/surname presenti se noti; formal representation come da documento d'identità; serialNumber se necessario a garantire unicità del nome nel contesto dell'issuer | NOT_ASSESSABLE (needs: dati di registrazione; INFO se serialNumber assente) | 412-2 NAT-4.2.4-2, -10, -11, -12, -13; eIDAS All. I(c) | = |
| B-13 | Se il nome richiede traslitterazione: conforme a ICAO Doc 9303 Parte 3 §6. Il fatto e il motivo vanno registrati negli eventi di registrazione (EN 319 411-1 V1.5.1 cl. 6.4.5: REG-6.4.5-03, REG-6.4.5-04, OVR-6.4.5-04A; l'elenco di REG-6.4.5-04 non cita la traslitterazione, il legame è la NOTE 2 di NAT-4.2.4-12A) | NOT_ASSESSABLE (needs: log di registrazione) | 412-2 NAT-4.2.4-12A (conditional) + NOTE 2; 411-1 V1.5.1 [D01] cl. 6.4.5 | = |
| B-14 | Subject persona fisica: givenName, surname e commonName non dovrebbero usare codifiche/script diversi (euristica per script Unicode; l'esempio della norma lo dichiara "not allowed" pur essendo la regola "should not") | WARN | 412-2 NAT-4.2.4-19 | = |
| B-15 | Subject persona giuridica: presenti countryName, organizationName, organizationIdentifier, commonName; una sola istanza ciascuno | FAIL | 412-3 LEG-4.2.1-2, -3 | = |
| B-16 | Subject persona giuridica: organizationIdentifier diverso da organizationName | FAIL | 412-3 LEG-4.2.1-6 | = |
| B-17 | Subject persona giuridica: organizationName = denominazione registrata completa; countryName = paese di stabilimento. Euristica: confrontare countryName con il prefisso paese di organizationIdentifier | NOT_ASSESSABLE / WARN (DERIVED) | 412-3 LEG-4.2.1-4, -5 | = |
| B-18 | **Non** applicare a persona giuridica i requisiti NAT-4.2.4 di 412-2 | N/A | 412-3 LEG-4.2.1-1 | = |
| B-19 | **Non** segnalare come errore lunghezze oltre i limiti RFC 5280 per givenName, surname, pseudonym, commonName, organizationName, organizationalUnitName (INFO: ricordare che eventuali limiti applicati vanno dichiarati nel CPS) | regola negativa | 412-2 NAT-4.2.4-18; 412-3 LEG-4.2.1-9 | = |

### C. Estensioni standard (end-entity)
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID in B04 salvo Δ) | Δ B04 |
|---|---|---|---|---|
| C-01 | Nessuna estensione critica se non esplicitamente consentita (consentito: keyUsage, anche perché RFC 5280 lo raccomanda critico) | FAIL | 412-2 GEN-4.1-2 | = |
| C-02 | authorityKeyIdentifier presente con keyIdentifier | FAIL | 412-2 GEN-4.3.1-1 | = |
| C-03 | keyUsage presente e uguale a **uno solo** dei tipi A–F di Table 1. Ricostruzione (da riscontrare sul PDF): A = nonRepudiation; B = nonRepudiation+digitalSignature; C = digitalSignature; D = digitalSignature+(keyEncipherment o keyAgreement); E = (keyEncipherment o keyAgreement); F = nonRepudiation+digitalSignature+(keyEncipherment o keyAgreement). Altri bit (dataEncipherment, keyCertSign, cRLSign, encipher/decipherOnly) fuori tabella | FAIL (bit fuori tabella: DERIVED) | 412-2 NAT-4.3.2-1, Table 1; 412-3 LEG-4.3.1-1, -2 | = (NOTE 0 su ML-KEM solo in V2.5.1) |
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

| ID | Controllo | Esito | Ref (ultima ed.; stessi ID in B04 salvo Δ) | Δ B04 |
|---|---|---|---|---|
| D-01 | AIA presente | FAIL | 412-2 GEN-4.4.1-2 | = |
| D-02 | AIA con id-ad-caIssuers (1.3.6.1.5.5.7.48.2) e almeno una location; almeno una con schema http:// o https:// | FAIL | 412-2 GEN-4.4.1-3, -4; eIDAS All. I(h) | = |
| D-03 | Se `ca_supports_ocsp`: AIA con id-ad-ocsp (…48.1), almeno una location http/https | FAIL | 412-2 GEN-4.4.1-5, -6 | = |
| D-04 | Se `ca_supports_ocsp`: risponditore pubblico che accetta richieste non firmate e non autenticate (richiede sonda di rete) | NOT_ASSESSABLE offline | 412-2 GEN-4.4.1-7 | = |
| D-05 | Se `ca_supports_crl`: cRLDistributionPoints presente | FAIL | 412-2 GEN-4.3.11-1 | = |
| D-06 | Se CDP presente: almeno un riferimento a CRL pubblica (sonda opzionale); almeno uno con schema **http:// o ldap://** (un CDP solo https:// è non conforme al testo); estensione non critica | FAIL | 412-2 GEN-4.3.11-3, -4, -5 | = |
| D-07 | Senza OCSP in AIA e senza validity assured: CDP obbligatorio. Senza CDP e senza validity assured: riferimento OCSP obbligatorio | FAIL | 412-2 GEN-4.3.11-2, GEN-4.4.1-8; eIDAS All. I(i) | = |
| D-08 | Con validity assured e senza né CDP né OCSP: estensione No Revocation Available (RFC 9608, OID 2.5.29.56) obbligatoria | FAIL | 412-2 GEN-4.3.11-2A, GEN-4.4.1-8A [RFC 9608 non caricata]; 411-2 V2.6.1 CSS-6.3.10-02A (il TSP può non fornire servizi di stato per certificati short-term validity-assured) | = |

### E. QCStatements (EN 319 412-5, con 412-2 §5 e 411-2 §6.6.1)
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID in B04 salvo Δ) | Δ B04 |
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
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID in B04 salvo Δ) | Δ B04 |
|---|---|---|---|---|
| F-01 | Presenza di almeno un OID policy ETSI di 411-2 §5.3: 0.4.0.194112.1.0 (QCP-n), .1.1 (QCP-l), .1.2 (QCP-n-qscd), .1.3 (QCP-l-qscd). Con solo OID del TSP: richiede `policy_map` per ricondurlo alla classe; senza mappa → NOT_ASSESSABLE. Nessun OID riconducibile → FAIL | WARN / FAIL / NOT_ASSESSABLE | 412-2 QCS-5.2-1 (should); 411-2 GEN-6.6.1-05 | = |
| F-02 | Coerenza policy ↔ QCStatements: QCP-n-qscd e QCP-l-qscd ⇒ QcSSCD presente; QCP-n e QCP-l ⇒ QcSSCD assente; QCP-l* ⇒ QcType eseal; QCP-n* ⇒ QcType esign o assente | FAIL (regola testuale per QcSSCD; abbinamento QcType: DERIVED) | 412-2 QCS-5.2-2 (shall); 411-2 GEN-6.6.1-03, -04; 412-5 Table 2 | = |
| F-03 | Coerenza profilo: segnali di P-02 in conflitto tra loro (es. QcType esign con organizationIdentifier e senza givenName/surname) | WARN (DERIVED) | 412-3/412-2 + 412-5 | = |

### G. Semantics identifier (EN 319 412-1 §5.1) – raggruppano i requisiti sul formato di serialNumber e organizationIdentifier
Gli identificatori stanno in qcStatement-2 di RFC 3739 (OID id-qcs-pkixQCSyntax-v2 1.3.6.1.5.5.7.11.2 [fonte non caricata]). OID ETSI: …194121.1.1 Natural, .1.2 Legal, .1.3 eIDASNatural, .1.4 eIDASLegal (prefisso 0.4.0).
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID in B04 salvo Δ) | Δ B04 |
|---|---|---|---|---|
| G-01 | Codici paese: ISO 3166-1 alpha-2; ammessi "EU", "UN", "XG" (identificatori globali; per XG l'unicità vale solo nel contesto dell'issuer); codici non assegnati da evitare | FAIL (formato) / WARN | 412-1 GEN-5.1.1-01, -02, -03 | = |
| G-02 | Se c'è l'identificatore Natural e serialNumber: struttura `<3 car. tipo><2 car. paese>-<identificativo>`. Tipi: PAS, IDC, PNO, TAX, TIN, EID, oppure schema locale `XX:` | FAIL | 412-1 NAT-5.1.3-02, -03 | = |
| G-03 | "TAX" deprecato (usare TIN) | WARN | 412-1 NAT-5.1.3-04 (should) | = |
| G-04 | TIN con Grecia: "EL" ammesso al posto di "GR" | regola di accettazione | 412-1 NAT-5.1.3-03 NOTE | = |
| G-05 | Schema locale (`XX:`) o analoghi: nameRegistrationAuthorities presente con almeno un uniformResourceIdentifier; il prefisso a 2 caratteri univoco nel contesto di quell'URI | FAIL | 412-1 NAT-5.1.3-05, -06, -07; LEG-5.1.4-05, -06 | = |
| G-06 | Se c'è l'identificatore Legal e organizationIdentifier: struttura `<3 car. tipo><2 car. paese>-<identificativo>`. Tipi in B04 (V1.6.1): VAT, NTR, PSD, LEI, oppure `XX:`; **EOR** ed **EXC** esistono solo in V1.7.1 (con `edition_basis=B04` un prefisso EOR/EXC è FAIL perché "reserved for future amendments"; con `latest` è ammesso) | FAIL | 412-1 LEG-5.1.4-02, -03 | **≠** (EOR/EXC solo in V1.7.1) |
| G-07 | LEI: paese = "XG". PSD: struttura estesa di TS 119 495 §5.2.1 (**norma non caricata**: controllare solo il prefisso e segnalare). VAT: ammesso il prefisso di Dir. 2006/112/CE art. 215 (es. EL, XI) al posto di ISO 3166-1 | FAIL / NOT_ASSESSABLE | 412-1 LEG-5.1.4-03 (4), (3), LEG-5.1.4-04 | = |
| G-08 | NTR: identificativo nazionale **oppure** EUID (`<id registro>.<numero>`); per identificativi non unici a livello nazionale: forma `NTR<paese>+<sottodivisione ISO 3166-2, max 3 car.>-<id>` | FAIL | 412-1 LEG-5.1.4-07, -08 | = |
| G-09 | Identificatori eIDAS (Natural/Legal): serialNumber/organizationIdentifier conformi a PersonIdentifier/LegalPersonIdentifier (formato nel SAML Attribute Profile v1.2, **non caricato**); equivalenze surname↔FamilyName, givenName↔FirstName, dateOfBirth↔DateOfBirth, organizationName↔LegalName | NOT_ASSESSABLE | 412-1 NAT-5.1.5-01…-04; LEG-5.1.6-01…-04 | = |
| G-10 | Struttura codificata in serialNumber/organizationIdentifier **senza** il relativo semantics identifier | INFO/WARN (euristica) | 412-1 §5.1.1 | = |

### H. Validity assured (short-term)
| ID | Controllo | Esito | Ref (ultima ed.; stessi ID in B04 salvo Δ) | Δ B04 |
|---|---|---|---|---|
| H-01 | Estensione 0.4.0.194121.2.1 con valore NULL (modulo ASN.1) | FAIL (decodifica) | 412-1 GEN-5.2.3-01, §5.2.2 | = |
| H-02 | Se presente: validità (notAfter − notBefore, estremi inclusi) ≤ 24 h. Il limite è derivato: definizione di short-term certificate (412-1 §3.1: validità più breve del ritardo massimo di revoca dichiarato nel CPS) + REV-6.2.4-03A (ritardo massimo di revoca ≤ 24 h) + NOTE di §5.2.2 (informativa). Se il CPS dichiara un ritardo inferiore vale quello (input `cps_max_revocation_delay`; senza input → solo il tetto 24 h) | FAIL (DERIVED) se > 24 h; NOT_ASSESSABLE sul confronto con il CPS | 412-1 §3.1, §5.2.2 NOTE → 411-1 V1.5.1 REV-6.2.4-03A; REV-6.3.9-15/15A | = |
| H-03 | Interazione con revoca: vedi D-07, D-08 | — | 412-1 §5.2.1 NOTE 1, 2 | = |
| H-04 | Un certificato short-term validity-assured **deve** portare l'estensione di §5.2.2. Il certificato da solo non dice se il TSP lo qualifica così: con validità ≤ 24 h e senza estensione → INFO "verificare la qualifica nel CPS" | INFO / NOT_ASSESSABLE | 411-2 V2.6.1 CSS-6.3.10-02B → 412-1 §5.2 | = |

### I. Non verificabili dal solo certificato (sezione obbligatoria del report, "Da verificare con evidenze esterne")
Unicità del serial number per QTSP (eIDAS All. I(f)); unicità del subject nel contesto issuer (NAT-4.2.4-13); denominazione registrata e paese di stabilimento (GEN-4.2.3.1-6/-7, LEG-4.2.1-4/-5); forma ufficiale di nome/cognome (NAT-4.2.4-12); traslitterazione (NAT-4.2.4-12A); esistenza del numero di registrazione (GEN-4.2.3.1-3); effettiva residenza della chiave in QSCD; metodo di identificazione usato (QcIdentMethod). Per ciascuno indicare la fonte di riscontro (trusted list TS 119 612 [C04, Archivio], log di registrazione, CPS).

## 4. Tracciabilità eIDAS → controlli (da 412-5 Annex A, informativo)
La tabella dell'Annex A cita il Reg. 910/2014 e le lettere dell'Allegato I: **riscontrare la numerazione sul consolidato A01 (2024-10-18)**, non letto in questa chat.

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
- Fette: S1 parser + profilo (P-xx) + modello Finding; S2 campi base (B); S3 estensioni (C); S4 revoca/AIA (D, H); S5 QCStatements (E); S6 semantics (G); S7 policy e coerenza (F); S8 sonde di rete opzionali; S9 doppia valutazione B04/latest (dati di confronto già in §0.4).

## 6. Anomalie e punti aperti
1. 412-2 GEN-4.3.7-1 rimanda alla clause 4.2.5 (Subject public key info) in **entrambe** le edizioni (V2.4.1 e V2.5.1): probabile refuso per 4.2.4, da segnalare a ETSI/CAB se rilevante.
2. 412-1 V1.7.1: Annex A attribuisce a V1.7.0 CR già presenti in V1.6.1 (vedi §0.4): nessun impatto su B04.
3. Divergenze reali B04 ↔ latest da gestire in codice: E-04 (QCS-4.1-02A), G-06 (EOR/EXC), NOTE 0 su key usage (C-03).
4. Table 1 di 412-2: V2.4.1 ha le stesse X di V2.5.1 (A: 1 X; B: 2; C: 1; D: 2; E: 1; F: 3); la posizione delle X resta da riscontrare visivamente sul PDF.
5. 412-2 V2.5.1 ha data di annuncio 30/11/2026 e recepimento nazionale 31/05/2027: prevedere la valutazione affiancata B04/latest.
6. Regola a data in TS 119 312 V2.1.1 §8.4: dal 2027-01-01 nessun nuovo certificato con RSA <3000 bit. Con data di valutazione 2026-11-30 mancano 31 giorni: segnalare nel report le chiavi RSA tra 1900 e 2999 bit anche quando il certificato è conforme. Livello di obbligo di TS 119 312 / ECCG ACM tramite B04: da verificare sull'atto (estratto letto: solo referenze di 411-2).
7. 411-1 non dichiara direttamente il limite di 24 h per la validità short-term: lo ricava 412-1 (NOTE di §5.2.2) da REV-6.2.4-03A. Per questo H-02 è FAIL solo come regola derivata.

## 7. Modifiche proposte all'indice (da confermare)
- Aggiungere come "Da reperire": ETSI TS 119 495 (richiamata da 412-1 LEG-5.1.4-03 e da B11 All. II per i sigilli); IETF RFC 5280, 3739, 9608 (riferimento tecnico, gratuiti); eIDAS SAML Attribute Profile v1.2.
- Valutare riga per ETSI EN 319 412-4 (non pertinente salvo QWAC, già esclusi in sezione B).
- Nella mappa "Rimandi" aggiungere le differenze B04 ↔ latest di §0.4 (E-04, EOR/EXC, NOTE 0) come note alle righe D03/D04/D07.
