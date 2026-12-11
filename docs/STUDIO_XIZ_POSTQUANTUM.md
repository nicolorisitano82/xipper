# XIZ e la crittografia post-quantum: stato, lacune, proposta 1.15

*Studio dell'11/12/2026, su XIZ 1.14 (Xipper 3.5.3, libxiz, app Windows 0.7.0). Fonti: [XIZ_SPEC.md](XIZ_SPEC.md) §6, §13, §17, §20, §22–§24; `Sources/XipperKit/Xiz/XizAccess.swift`, `XizEnclave.swift`, `XizForensic.swift`; `libxiz/src/keys.c`, `sign.c`, `writer.c`, `mlkem.h`, `mldsa.h`; `windows/src/core.cpp`. Solo progetto: nessun codice. Le dimensioni delle chiavi vengono da FIPS 203/204/205; le stime sugli attacchi quantistici sono ordini di grandezza, non misure.*

## 1. In breve

- **La cifratura dei dati è già a posto.** AES-256-GCM, HKDF/HMAC-SHA-256 e SHA-256 restano sicuri contro un computer quantistico: Grover porta AES-256 a circa 128 bit di sicurezza, abbastanza. Non serve cambiarli.
- **La password non diventa più debole.** Argon2id con 256 MiB non si può eseguire in un circuito quantistico di dimensioni realistiche. Il rischio resta quello di oggi: una password con poca entropia (vedi [STUDIO_XIZ_ATTACCHI.md](STUDIO_XIZ_ATTACCHI.md)).
- **La parte a chiave pubblica è coperta solo in parte.** X-Wing (stanze 6 e 7) e le firme ibride (algoritmi 4 e 5) esistono già. Restano però **cinque lacune**:
  1. **anello debole:** un archivio con un destinatario X-Wing e uno X25519, oppure con custodi misti, vale quanto la stanza classica. Né il formato né l'app lo segnalano;
  2. **un solo livello:** ML-KEM-768 e ML-DSA-65 (categoria 3). Mancano ML-KEM-1024 e ML-DSA-87 (categoria 5, richiesti da CNSA 2.0) e una firma basata solo su hash (SLH-DSA);
  3. **firme con certificato** (algoritmi 2 e 3) e **marche temporali RFC 3161** ancora solo classiche. È il punto debole del profilo forense, che deve reggere per anni;
  4. **nessuna agilità:** ogni nuova combinazione richiede un nuovo tipo di stanza o un nuovo byte di algoritmo, con formato e lunghezze fissi;
  5. **libxiz e Windows** verificano ML-DSA-65 e aprono X-Wing, ma non firmano e non conoscono altri livelli.
- **Proposta, XIZ 1.15, senza bit obbligatori:**
  - una stanza KEM generica (tipi 10 e 11) con un registro di algoritmi: ML-KEM-1024 + X25519 e, se l'SDK lo consente, una chiave nel Secure Enclave;
  - un algoritmo di firma **composito** (6) con registro di componenti: Ed25519, P-256, X.509, ML-DSA-65/87, SLH-DSA. Una firma è valida solo se lo sono tutti i componenti;
  - il **rinnovo delle marche temporali** (prove d'esistenza in stile RFC 4998), prima in un file accanto all'archivio, poi nei segmenti di custodia del profilo forense.
- **Si parte senza cambiare il formato** (fase 0): l'app e libxiz calcolano e mostrano lo «stato post-quantum» di un archivio (anello debole compreso), il profilo forense firma in modo ibrido per impostazione predefinita, e la lista di fiducia lega l'algoritmo alla chiave.

## 2. Stato attuale

### 2.1 Primitive e dove sono usate

| Primitiva | Uso in XIZ | Spec | Contro un computer quantistico |
|---|---|---|---|
| AES-256-GCM | frame, catalogo STREAM, involucri delle stanze, slot cancellabili | §6.4, §6.5, §13.3, §13.7 | Grover: ~2¹²⁸ operazioni **sequenziali**, non praticabile. Il tag da 128 bit non si indebolisce: la falsificazione è un attacco online sul singolo file |
| HKDF / HMAC-SHA-256 | sottochiavi, KEK, digest con chiave, commitment | §6.1, §6.3, §24.1 | PRF a 256 bit: resta ≥ 128 bit |
| SHA-256 | catalogo, directory, Merkle (RFC 6962), catena delle firme, hash forensi, impronta delle marche | §7, §13.5, §13.6, §20 | preimmagine ~2¹²⁸; collisioni: in teoria ~2⁸⁵ (BHT), in pratica non meglio dell'attacco classico 2¹²⁸ per il costo della memoria quantistica. Adeguato |
| Argon2id | KEK da password (stanze 1, 2, 5, 8) | §6.2, §24.3 | Grover darebbe una radice quadrata sul numero di tentativi, ma ogni tentativo richiede 256 MiB di stato coerente. Irrealistico. Conta l'entropia |
| CRC32C | integrità non crittografica | §1 | irrilevante |
| X25519 | destinatari e custodi di tipo 3 e 5 (kind 2) | §13.3 | **rotto da Shor.** Esposto a «registra ora, decifra dopo» |
| X-Wing (ML-KEM-768 + X25519) | destinatari e custodi di tipo 6 e 7 | §17 | sicuro se regge almeno una delle due metà |
| Ed25519 | firme, algoritmo 1 | §13.5 | **rotto da Shor:** si possono falsificare nuove firme con la stessa chiave |
| ECDSA P-256 / RSA + X.509 | firme con certificato, algoritmi 2 e 3 | §13.5 | **rotti da Shor** |
| Ed25519 + ML-DSA-65 | algoritmo 4 | §22 | sicuro finché regge ML-DSA-65 |
| P-256 (Secure Enclave) + ML-DSA-65 | algoritmo 5 | §23 | come sopra |
| CMS RSA/ECDSA dell'autorità | marche temporali RFC 3161 | §13.5 | **rotte da Shor:** la marca non prova più nulla dopo la rottura |

### 2.2 Implementazioni

| Componente | Cifratura PQ | Firme PQ |
|---|---|---|
| Xipper (Swift, CryptoKit) | scrive e legge le stanze 6 e 7 (`XWingMLKEM768X25519`, `XizAccess.swift` `StanzaType`, `xwingKEK`). Chiavi `xizpq1…`, `XIZ-SECRET-KEY-PQ-1-…`, import di age `age1pq1…`. Nuove identità PQ per impostazione predefinita | firma e verifica gli algoritmi 4 (`MLDSA65`, contesto `XIZ112hybrid`) e 5 (`SecureEnclave.MLDSA65`, `XizEnclave.swift`) |
| CLI `xipper` | `keygen --pq`, destinatari `xizpq1`/`age1pq1` | `keygen --signing --pq`, firma e verifica |
| libxiz (C99) | decapsula (lettura, `keys.c` tipi 6/7) e incapsula (scrittura, `writer.c` `xwing_encap`) con mlkem-native 2.0.0, solo ML-KEM-768 (`mlkem.h`) | **solo verifica** di 4 e 5 con mldsa-native 2.0.0, solo ML-DSA-65, senza firma né generazione (`mldsa.h`). Non firma segmenti |
| App Windows 0.7.0 | apre con identità X-Wing; crea archivi 1.3/1.14 con destinatari X-Wing e genera identità PQ (`core.cpp` `new_stored_key`) | mostra e verifica le firme ibride (`core.cpp`, «AlgHybrid»); non firma |

### 2.3 Cosa protegge già bene

- **Rimozione delle stanze PQ:** `keys_length` sta nel superblocco, che entra nei dati associati di **ogni** stanza (§6.2, §13.3). Togliere una stanza rompe tutte le altre.
- **Riuso di metà firma:** il messaggio firmato contiene il byte d'algoritmo e la chiave intera (§13.5). La metà Ed25519 di un algoritmo 4 non vale come algoritmo 1, e i contesti FIPS 204 separano 4 da 5.
- **Retrocompatibilità:** le stanze sconosciute si saltano (§6.2) e gli algoritmi di firma sconosciuti si riportano come tali (§13.5). Finora le novità PQ non hanno avuto bisogno di bit obbligatori.

## 3. Minacce

### 3.1 Registra ora, decifra dopo (cifratura)

Chi copia oggi un archivio può aspettare un computer quantistico crittograficamente rilevante (CRQC). Le stanze che vengono aperte, e con esse tutto il contenuto dei gruppi che sbloccano:

| Stanza | Con un CRQC |
|---|---|
| 1, 2 password | no, se la password è forte; altrimenti cade già oggi |
| 8 password + fattore | no: senza `S` restano 2¹²⁸ tentativi anche con Grover |
| 3 X25519 | **sì** |
| 4 soglia | dipende dai custodi: T si ricostruisce con *k* quote qualsiasi |
| 5 custode, kind 1 (password) | come una password |
| 5 custode, kind 2 (X25519) | **sì:** la quota è esposta |
| 6, 7 X-Wing | no, finché regge ML-KEM-768 |
| 9 commitment | non è un segreto |

**Regola dell'anello debole.** La sicurezza PQ di un gruppo è il minimo su **tutti** i percorsi che lo aprono: ogni destinatario e ogni sottoinsieme di *k* custodi. Un archivio «PQ» con un secondo destinatario X25519, o con *k* custodi su X25519, non è PQ. Oggi né l'ispettore di Xipper, né `xiz`, né l'app Windows lo dicono.

### 3.2 Falsificazione delle firme

Le firme non soffrono del «registra ora». Dopo un CRQC, però, chi ha una chiave pubblica classica può:

- **firmare segmenti nuovi** a nome dell'autore, con un campo `time` retrodatato (è l'orologio del firmatario);
- **riscrivere la storia:** ricostruire un archivio troncato e rifirmarlo, con una catena coerente;
- **falsificare le marche temporali,** perché le autorità RFC 3161 firmano oggi con RSA o ECDSA.

Il valore di una firma vecchia, dopo la rottura, regge solo se una prova **PQ** mostra che esisteva prima: una marca o un'altra firma PQ apposta allora. È il caso del **profilo forense** (§20), dove le copie hanno valore probatorio per anni e i segmenti di custodia vengono spesso firmati da terzi con smart card (algoritmi 2 e 3, classici).

Rischio aggiuntivo nell'interfaccia: l'etichetta del firmatario (`label`) è scelta da chi firma. Un falsario con un CRQC può firmare con l'algoritmo 1, usando la metà Ed25519 ricavata da una chiave ibrida fidata, e la stessa etichetta. La firma non coincide con la chiave fidata (la chiave del record è diversa), ma l'utente potrebbe non notarlo se l'interfaccia mette in evidenza l'etichetta.

### 3.3 Cosa è fuori ambito

Gli attacchi ai frame tramite query in sovrapposizione (Simon, GHASH quantistico) non valgono per file memorizzati. Sono fuori ambito anche malware, coercizione e canali laterali su hardware dell'utente. Lo studio non tocca ZIP AES, 7z e Apple Archive: lì solo password e simmetrico. Le firme CAdES/PAdES di `Sources/XipperKit/Signatures` dipendono dall'ecosistema eIDAS e vanno trattate a parte.

## 4. Lacune

| # | Lacuna | Gravità | Cambio di formato? |
|---|---|---|---|
| L1 | Anello debole non rilevato né segnalato (destinatari e custodi misti) | alta | no (fase 0) |
| L2 | Profilo forense con firme classiche ammesse e predefinite dove manca la chiave ibrida | alta | no (politica) |
| L3 | Marche temporali solo classiche, nessun rinnovo | alta per il forense | sì (file accanto, poi 1.15) |
| L4 | Firme con certificato (2, 3) senza metà PQ | media | sì (algoritmo 6) |
| L5 | Solo categoria 3: niente ML-KEM-1024 / ML-DSA-87 | media (requisiti CNSA 2.0, clienti pubblici) | sì |
| L6 | Nessuna firma solo hash (SLH-DSA) per chiavi radice e archivi a lunghissimo termine | media | sì; richiede codice esterno approvato |
| L7 | Agilità: combinazioni fisse per tipo di stanza e per byte d'algoritmo | media | sì (registri) |
| L8 | Lista di fiducia e interfaccia: il legame chiave ↔ algoritmo va reso esplicito | media | no |
| L9 | libxiz: niente ML-KEM-1024 / ML-DSA-87, niente firma; Windows di conseguenza | media | no (codice) |
| L10 | Destinatari nel Secure Enclave (oggi solo firma) | bassa | sì, se l'SDK lo consente |
| L11 | Primitive simmetriche e hash | — | **no:** restano invariati (§5.6) |

## 5. Proposta di formato: XIZ 1.15

Principi: nessun bit obbligatorio nuovo; tutto ciò che è nuovo è saltabile da un lettore 1.3–1.14; `version_minor = 15` quando l'archivio usa una delle novità. I registri sono **chiusi nella spec**: un ID non registrato equivale a un tipo sconosciuto e non viene negoziato a runtime. XIZ è un formato di file, non un protocollo: la «negoziazione» consiste nello scegliere l'algoritmo dalla chiave del destinatario.

### 5.1 Stanze KEM generiche (tipi 10 e 11)

| Tipo | Nome | Intestazione | KEK |
|---:|---|---|---|
| 10 | destinatario KEM | `kem u8`, `ct_length u16`, `ciphertext[ct_length]`, key id[8], label | HKDF-SHA-256(ss, salt = key id, info `xiz/1.15/kem` ‖ `kem`) |
| 11 | quota di custode KEM | threshold id u8, x u8, poi come il tipo 10 | come il tipo 10; il testo sigillato è la quota da 32 byte |

- Bundle, nonce, dati associati (`superblock[0..<60] ‖ type ‖ header`) ed etichette come al §13.3. Il tipo 11 si combina con le quote dei tipi 5 e 7 della stessa soglia.
- Il key id resta i primi 8 byte di SHA-256 della chiave pubblica **preceduta dal byte `kem`**, così due algoritmi diversi non condividono mai un ID.
- Un lettore **deve** rifiutare la stanza (e non l'archivio) se `ct_length` non è quella fissata per `kem`.

**Registro KEM** (proposto):

| kem | Nome | Chiave pubblica | Ciphertext | Segreto | Combinatore | Stato |
|---:|---|---:|---:|---|---|---|
| 1 | X-Wing (ML-KEM-768 + X25519) | 1216 | 1120 | seed 32 | X-Wing (§17) | riservato: i writer continuano a scrivere il tipo 6, che i lettori 1.7+ conoscono già |
| 2 | ML-KEM-1024 + X25519 | 1568 + 32 = 1600 | 1568 + 32 = 1600 | seed 32 → SHAKE-256 → d ‖ z ‖ sk_X (come X-Wing) | SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ `XIZ115-1024`) | **proposto per la 1.15**. Da allineare alla variante a 1024 del lavoro CFRG sui KEM ibridi, se esce prima del congelamento |
| 3 | ML-KEM-768 + ECDH P-256, entrambi nel Secure Enclave | 1184 + 65 | 1088 + 65 | blob del Secure Enclave | SHA3-256(ss_M ‖ ss_P ‖ ct_P ‖ pk_P ‖ `XIZ115-SE`) | **da verificare** che CryptoKit offra `SecureEnclave.MLKEM768` sul sistema minimo |
| 4 | ML-KEM-1024 solo | 1568 | 1568 | seed 64 | HKDF diretto | riservato (profilo CNSA 2.0 «puro»); non proposto ora |

- Il combinatore del kem 2 replica X-Wing: ML-KEM è IND-CCA, quindi basta legare ct e pk della sola metà classica. Il risultato va comunque fatto rivedere (§9).
- Dimensioni: una stanza kem 2 occupa ~1,7 KB, quindi ~37 per keys block da 64 KiB. Il limite di 65 536 byte **non** cambia, perché i lettori vecchi rifiuterebbero l'intero archivio.
- **Testi delle chiavi:** pubblica `xizkem1` + base64url(`kem` ‖ chiave); segreta `XIZ-SECRET-KEY-KEM-1-` + base64url(`kem` ‖ seed). `xizpq1…` resta il testo di X-Wing. Per age si importa solo `age1pq1…` (kem 1), perché age non ha ML-KEM-1024.

### 5.2 Firma composita (algoritmo 6)

Una sola struttura per ogni combinazione presente e futura, al posto di un byte nuovo per ciascuna:

```
key        u8 count (2–4), count × (component u8, u16 length, key bytes)      componenti in ordine strettamente crescente
signature  count × (u32 length, signature bytes)                               stesso ordine della chiave
```

- **Messaggio:** quello del §13.5, invariato. Contiene `algorithm = 6` e il campo `key` intero, quindi la lista dei componenti è firmata: nessun componente si può togliere, aggiungere o riordinare.
- **Ogni componente firma lo stesso messaggio.** I componenti PQ in forma pura, con contesto FIPS 204/205 `XIZ115c` ‖ byte del componente. I componenti classici come oggi (Ed25519 sul messaggio, ECDSA su SHA-256 del messaggio, RSA PKCS#1 v1.5).
- **Valida solo se lo sono tutti i componenti.** Deve esserci almeno un componente PQ. Un lettore che non conosce un componente riporta la firma come «algoritmo sconosciuto» (come oggi) ed elenca i componenti che ha potuto verificare.
- **Catena e marca temporale** come al §13.5. L'impronta è SHA-256 dell'intero campo `signature`.

**Registro dei componenti** (proposto):

| ID | Componente | Chiave | Firma | Note |
|---:|---|---:|---:|---|
| 1 | Ed25519 | 32 | 64 | |
| 2 | ECDSA P-256 + catena X.509 | catena (§13.5) | DER | identità da smart card o Portachiavi |
| 3 | RSA PKCS#1 v1.5 + catena X.509 | catena | modulo | |
| 4 | ECDSA P-256 grezza (Secure Enclave) | 65 | 64 (r ‖ s) | |
| 16 | ML-DSA-65 | 1952 | 3309 | |
| 17 | ML-DSA-87 | 2592 | 4627 | categoria 5 |
| 32 | SLH-DSA-SHA2-128s | 32 | 7856 | solo hash; firma lenta, va bene per pochi segmenti |
| 33 | SLH-DSA-SHA2-256s | 64 | 29 792 | chiavi radice, archivi da decenni |

Combinazioni attese:

- **Ed25519 + ML-DSA-87:** il livello alto dell'algoritmo 4.
- **P-256 + ML-DSA-87 nel Secure Enclave:** da verificare se l'SDK ha `SecureEnclave.MLDSA87`.
- **X.509 (2 o 3) + ML-DSA-65:** colma L4. Il certificato lega la persona, la metà ML-DSA rende la firma resistente. Il legame tra le due metà è la firma stessa, perché entrambe firmano un messaggio che contiene entrambe le chiavi.
- **ML-DSA-87 + SLH-DSA-128s:** «doppio PQ», con due ipotesi indipendenti (reticoli e hash).

Gli algoritmi 4 e 5 restano validi e i writer continuano a usarli per le chiavi esistenti. L'algoritmo 6 è per le chiavi nuove. Il testo della chiave è `xizsigc1` + base64url(campo `key`), mostrato come `xizsigc1:` + 16 byte di SHA-256.

### 5.3 Rinnovo delle marche temporali

L'obiettivo è che una firma (anche classica) resti dimostrabile **dopo** la rottura del suo algoritmo. Serve una prova, apposta prima della rottura, che la firma esisteva già.

- **Fase A, senza cambiare il formato:** un file accanto all'archivio, `nome.xiz.ers`, con una *evidence record* nello stile RFC 4998. È una sequenza di marche, ciascuna sull'hash (SHA-256 o SHA-512) delle firme, delle marche precedenti e della propria posizione. Xipper la rinnova quando l'utente lo chiede o quando scade il certificato dell'autorità. Quando esisteranno autorità RFC 3161 con ML-DSA (le specifiche IETF LAMPS per ML-DSA/SLH-DSA in CMS ci sono già), una sola marca PQ protegge tutta la storia precedente.
- **Fase B, profilo forense:** un nuovo record del blocco forense (§20.2), `0x0008 renewal` (non critico): un elenco di marche sui `previous` digest e sulle marche già presenti. Si scrive in un **segmento di custodia**, che non richiede le chiavi del contenuto. I lettori 1.10–1.14 lo saltano.
- **Più autorità:** oggi c'è un solo `token`. Il record `renewal` ne ammette più d'uno, così si può tenere una marca classica qualificata eIDAS insieme a una PQ.
- Senza un'autorità PQ, la miglior difesa disponibile è firmare il segmento di custodia stesso con l'algoritmo 4, 5 o 6.

### 5.4 Politica nel formato

- **Profilo forense:** da 1.15 un writer forense **deve** firmare i segmenti normali con un algoritmo che include un componente PQ (4, 5, 6). I segmenti di custodia firmati con 2 o 3 restano ammessi, perché le smart card non fanno ML-DSA, ma il lettore li segnala come «classici».
- **Indicatore facoltativo nel keys block?** Si scarta: una stanza «politica PQ» non autenticata non proverebbe nulla, e lo stato si calcola dalle stanze stesse (§6, fase 0).

### 5.5 Versioni e retrocompatibilità

| Lettore | Archivio 1.15 con password + tipo 10 | Solo tipo 10 | Firma algoritmo 6 |
|---|---|---|---|
| Xipper 2.2–3.5, libxiz attuale | apre con la password | «nessuna stanza apribile» | «algoritmo sconosciuto», catena successiva non verificabile |
| Windows 0.7.0 | come libxiz | come libxiz | come libxiz |
| Lettore 1.15 | apre con entrambe | apre | verifica i componenti |

- I lettori 1.15 dicono «stanza di tipo 10, kem N: serve un Xipper più recente» al posto di «nessuna stanza apribile».
- I writer, finché c'è una base di lettori vecchi, offrono come **secondo destinatario** una stanza X-Wing (tipo 6), che i lettori 1.7+ già aprono.
- `version_minor` è 15 solo se si usa un tipo 10/11, l'algoritmo 6 o un record `renewal`. Un append su un archivio più vecchio non cambia il superblocco (§12).

### 5.6 Cosa non cambia, e perché

- **AES-256-GCM, HKDF/HMAC-SHA-256:** già categoria 5 per la parte simmetrica. Passare ad AES-256-GCM-SIV o a SHA-384 non darebbe guadagni PQ e romperebbe i lettori.
- **SHA-256 per Merkle, catena e impronte:** 128 bit contro le preimmagini quantistiche bastano. Le prove `xiz-proof-1` (§13.6) dipendono solo dall'algoritmo di firma, che le nuove regole coprono.
- **Argon2id e i parametri:** l'argomento PQ non giustifica profili più pesanti. Valgono le proposte dello studio sugli attacchi (entropia, fattore).
- **Shamir in GF(2⁸):** sicurezza informazionale, indipendente dal quantistico.

## 6. Fasi di implementazione

### Fase 0: nessun cambio di formato (valore alto, costo basso) — ✅ fatta (11/12/2026, Xipper 3.6)

*Come è stata fatta:* XipperKit `XizPostQuantum.swift` (`XizPQReport`), libxiz `xiz_pq_status` e `xiz_stanza.quantum_safe`, spec §25. La regola sui gruppi k-di-n: esposto se almeno k custodi sono X25519. La metà Ed25519 si confronta con le chiavi ibride dell'archivio e con quelle del Portachiavi. Test: `XizPQStatusTests`, `XizPQCLITests` (anche `xiz` e `xipper-forensic`), libxiz `security.c` (`test_pq_status`), Wine `pq-status-*`.

- **Stato PQ di un archivio**, calcolato in XipperKit e in libxiz (`xiz_pq_status`, nome da definire) dalle stanze e dalle firme:
  - **cifratura:** «PQ completa» se ogni percorso verso ogni gruppo è PQ o simmetrico (password, fattore); «parziale» se ne esiste uno classico, indicando la stanza; «classica» se non c'è alcuna stanza PQ;
  - **firme:** per ogni segmento, «PQ» (4, 5, poi 6) o «classica» (1, 2, 3).
  - Dove si vede: l'ispettore di Xipper, `xipper info` e `xiz info` (anche in JSON), il dialogo delle proprietà dell'app Windows.
- **Avvisi del writer:** nel foglio «Accesso» e in `xipper`/`xiz create`, un avviso se si mescolano destinatari X-Wing e X25519, o custodi misti. Un'opzione `--require-pq` / «Solo post-quantum» rifiuta le chiavi classiche.
- **Profilo forense:** `xipper-forensic` propone o crea per impostazione predefinita una chiave ibrida (algoritmo 4, o 5 se c'è il Secure Enclave), e avvisa se si firma con 1, 2 o 3.
- **Lista di fiducia (L8):** confrontare la chiave del record **e** l'algoritmo. Quando un segmento è firmato con l'algoritmo 1 e la sua chiave Ed25519 coincide con la metà Ed25519 di una chiave ibrida fidata, l'interfaccia lo deve segnalare esplicitamente («stessa chiave classica di X, ma senza la parte post-quantum»), senza mostrarlo come firma di X.
- **Windows 0.7.x:** verificare che «Nuova identità» crei X-Wing per impostazione predefinita, come sul Mac.
- **Spec:** una sezione informativa «Post-quantum: stato e politica» con la regola dell'anello debole e la tabella del §3.1.

### Fase 1: XIZ 1.15, stanze KEM (kem 2) — ✅ fatta (11/12/2026, Xipper 3.7)

*Come è stata fatta:* XipperKit `XizKEM.swift` (SHAKE-256 proprio, espansione del seme verificata contro X-Wing di CryptoKit, combinatore `XIZ115-1024`), tipi 10 e 11 in `XizAccess.swift`; libxiz `mlkem1024.c` (mlkem-native 2.0.0 a 1024, prefisso `xiz_mlkem1024`), lettura in `keys.c`, scrittura in `writer.c` (`XIZ_RECIPIENT_KEM`), testi in `keyfile.c`; Windows: «Livello alto» in «Nuova chiave», `/keygen NOME /pq-high`, destinatari e custodi `xizkem1…`. Spec §26.1. Test: `XizKEMTests`, `XizPQCLITests.highLevel` (anche `xiz`), libxiz `security.c` (`test_kem_stanza`, `test_kem_writer`) e fixture `kem2.xiz`, Wine `kem2-*`. kem 3 (Secure Enclave, ML-KEM-1024 + P-256) fatto l'11/12/2026: §26.1. Revisione indipendente del 11/12/2026: [REVISIONE_KEM2.md](REVISIONE_KEM2.md) (rilievi corretti, resta la revisione esterna umana).

- **Xipper e CLI:** CryptoKit `MLKEM1024` + `Curve25519.KeyAgreement`, combinatore del §5.1. Portachiavi, `keygen --pq --level 5`, «Livello: standard / alto» in Impostazioni › Chiavi. Tipi 10 e 11 in `XizAccess.swift` (scrittura e lettura).
- **libxiz:** una seconda configurazione di mlkem-native 2.0.0 (`MLK_CONFIG_PARAMETER_SET 1024`, prefisso `xiz_mlkem1024`; la libreria supporta build multiple con namespace diversi), per incapsulare e decapsulare. Tipi 10 e 11 in `keys.c` e `writer.c`. `xiz_parse_secret` e `xiz_parse_public_key` per i nuovi testi. Nessun codice esterno nuovo.
- **Windows:** passa a libxiz aggiornata. La scelta del livello va in «Nuova identità».
- **kem 3 (Secure Enclave):** solo dopo aver verificato l'API su macOS 26/27. Altrimenti resta riservato.

### Fase 2: XIZ 1.15, firma composita (ML-DSA-65/87, X.509 + ML-DSA) — ✅ fatta in parte (11/12/2026, Xipper 3.7)

*Come è stata fatta:* XipperKit `XizComposite.swift` (registro dei componenti, contesto `XIZ115c` ‖ id, verifica di 1, 2, 3, 4, 16, 17; 32 e 33 riservati e riportati come sconosciuti); chiave Ed25519 + ML-DSA-87 (`xizsigc1…`, `XIZ-SIGNING-KEY-C-1-…`) con `keygen --signing --pq --level 5` e in Impostazioni › Chiavi; libxiz `mldsa87.c` (solo verifica) e algoritmo 6 in `sign.c` e nelle prove; Windows mostra i componenti. Spec §26.2. Test: `XizCompositeSignatureTests`, fixture `kem2.xiz` firmata, `history-composite`, Wine `kem2-info`. **Non fatto:** firma composita con certificato o smart card + ML-DSA e con `SecureEnclave.MLDSA87` (il formato e i lettori le accettano già; manca la scrittura in Xipper); firma in libxiz e Windows (decisione aperta, §10).

- **Xipper:** l'algoritmo 6 con CryptoKit `MLDSA65`/`MLDSA87`, e `SecureEnclave.MLDSA87` se disponibile. Firma con certificato + ML-DSA: la smart card o il Portachiavi firmano la metà classica (codice di `XizCertificate.swift`), CryptoKit quella PQ. Chiavi `xizsigc1…`, `keygen --signing --composite`.
- **libxiz:** una seconda configurazione di mldsa-native per ML-DSA-87, sempre solo verifica. Algoritmo 6 in `sign.c` (parser dei componenti, verifica di tutti, riporto per componente) e in `xiz_verify_proof`.
- **Windows:** mostra i componenti nel dialogo delle firme (`core.cpp`, oggi `AlgHybrid`).
- **Firma in libxiz e Windows:** **non** proposta ora. libxiz resta un lettore indipendente; firmare richiederebbe di abilitare le API di firma di mldsa-native e di gestire chiavi segrete su Windows. È una decisione aperta (§10).

### Fase 3: SLH-DSA (componenti 32, 33)

- CryptoKit non ha SLH-DSA: servirebbe codice esterno sia nell'app sia in libxiz. **Da approvare.** PQClean non è approvato. Candidati da valutare: l'implementazione SLH-DSA del PQ Code Package (stessa provenienza di mlkem-native e mldsa-native) o quella di riferimento SPHINCS+ / FIPS 205. Controllare licenza, manutenzione e copertura con i vettori ACVP.
- Solo verifica in libxiz, firma in Xipper. Uso consigliato: chiavi radice di un'organizzazione e profilo forense, dove i segmenti sono pochi e i 7,8–29,8 KB a firma pesano poco.

### Fase 4: marche temporali a lungo termine

- Fase A (§5.3): `nome.xiz.ers`, `xipper timestamp renew`, verifica in `xipper verify` e in libxiz (sola lettura).
- Fase B: record `renewal` nei segmenti di custodia forensi, scritto da `xipper-forensic` e letto da `xiz forensic`.
- Autorità PQ: configurabili come oggi (URL dell'utente, nessuna connessione altrimenti).

### Ordine e stima

| Fase | Contenuto | Formato | Codice esterno | Stima |
|---|---|---|---|---|
| 0 | stato PQ, avvisi, forense ibrido, lista di fiducia | no | no | 3–5 giorni |
| 1 | tipi 10/11, kem 2 | 1.15 | no (mlkem-native già approvata) | 1 settimana |
| 2 | algoritmo 6, ML-DSA-87, X.509 + ML-DSA | 1.15 | no (mldsa-native già approvata) | 1–1,5 settimane |
| 3 | SLH-DSA | 1.15 | **sì, da approvare** | 1 settimana dopo l'approvazione |
| 4 | rinnovo delle marche | A no, B 1.15 | no | 1 settimana |

Le fasi 1 e 2 conviene rilasciarle insieme, per una sola versione 1.15.

## 7. Test e vettori

- **Vettori noti:** ACVP/NIST per ML-KEM-1024 (keygen deterministico, incapsulamento, decapsulazione), ML-DSA-87 (verifica) e SLH-DSA, eseguiti su CryptoKit e sulle configurazioni di libxiz. Per il combinatore del kem 2: vettori propri (seed → pk, ct, ss, KEK) generati da Xipper e verificati da libxiz, pubblicati nell'appendice della spec come i vettori di X-Wing.
- **Fixture incrociate** (`libxiz/tests/fixtures`, `make_fixtures.sh`):
  - Xipper scrive, libxiz legge: tipo 10, tipo 11 in una soglia mista con i tipi 5 e 7, algoritmo 6 con ogni combinazione del §5.2;
  - libxiz scrive (tipo 10), Xipper legge;
  - l'app Windows scrive sotto Wine (`windows/test-wine.sh`), Xipper legge.
- **Test negativi** (`libxiz/tests/security.c` e i test Swift):
  - un bit cambiato in ciascuna metà del ciphertext e in ciascun componente di firma;
  - `ct_length` sbagliata per il kem;
  - `kem` sconosciuto (la stanza va saltata, non l'archivio rifiutato);
  - key id di un altro algoritmo;
  - componenti duplicati, fuori ordine o tolti;
  - una firma 6 ricodificata come 4 o 1;
  - una firma 1 con la metà Ed25519 di una chiave ibrida fidata, da segnalare come al §6 fase 0;
  - keys block oltre i 64 KiB.
- **Retrocompatibilità:** gli archivi 1.15 aperti da Xipper 3.5.3, da libxiz attuale e da Windows 0.7.0 si comportano come nella tabella del §5.5 (password accanto al tipo 10; solo tipo 10; firma 6).
- **Stato PQ:** casi tabellari per la regola dell'anello debole (destinatari misti, soglie 2-di-3 con 0, 1, 2 custodi classici, gruppi diversi con stanze diverse).
- **Fuzzing:** estendere `libxiz/fuzz/fuzz_open.c` e `xiz.dict` ai tipi 10/11 e all'algoritmo 6; un target dedicato per il parser dei componenti.
- **Prestazioni:** tempi di firma SLH-DSA-128s/256s su Mac e di verifica in libxiz su Windows; dimensioni del keys block con 1–37 stanze kem 2.

## 8. Rischi

| Rischio | Mitigazione |
|---|---|
| Combinatore del kem 2 fatto in casa | stesso schema di X-Wing; revisione esterna; allineamento ai lavori CFRG prima del congelamento della 1.15 (stato «draft» come la 1.10–1.14) |
| Standard ancora in movimento (X-Wing e KEM ibridi in bozza, ML-DSA/SLH-DSA in X.509 e CMS appena pubblicati, autorità PQ rare) | registri chiusi ma estendibili; tipi riservati; nessun bit obbligatorio |
| Falsa sicurezza: archivio «PQ» con un anello classico | fase 0 prima di tutto; stato visibile ovunque, anche su Windows |
| Bug nelle nuove implementazioni (decapsulazione a tempo non costante, parser dei componenti) | solo codice già approvato e a tempo costante (mlkem-native, mldsa-native); fuzzing; vettori ACVP |
| Keys block limitato a 64 KiB | ~37 stanze kem 2; si documenta il limite e non lo si alza (i lettori vecchi rifiuterebbero l'archivio) |
| Firme grandi (fino a ~30 KB con SLH-DSA-256s) e testi delle chiavi lunghi (2,6–4 KB) | impronte corte nell'interfaccia; SLH-DSA solo dove serve |
| Chiavi nel Secure Enclave perse con il Mac | come per l'algoritmo 5: proporre sempre un secondo destinatario |
| Codice esterno non approvato (SLH-DSA) | fase 3 separata e bloccata sull'approvazione; nessuna dipendenza dalle fasi 0–2 |
| Interoperabilità con age | solo kem 1 (X-Wing); ML-KEM-1024 resta specifico di XIZ |
| Smart card senza ML-DSA | algoritmo 6 con X.509 + ML-DSA in software o nel Secure Enclave; il componente classico resta sulla carta |

## 9. Riferimenti

- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA); draft-connolly-cfrg-xwing-kem; CNSA 2.0 (NSA), che chiede ML-KEM-1024, ML-DSA-87 e AES-256.
- RFC 3161 (marche temporali), RFC 4998 (Evidence Record Syntax), RFC 6962 (Merkle), RFC 9106 (Argon2).
- Lavori IETF LAMPS su ML-DSA e SLH-DSA in X.509 e CMS; lavori CFRG sui KEM ibridi.
- In questo repository: [XIZ_SPEC.md](XIZ_SPEC.md), [STUDIO_XIZ_ATTACCHI.md](STUDIO_XIZ_ATTACCHI.md), [STUDIO_WINDOWS_XIZ.md](STUDIO_WINDOWS_XIZ.md), [ROADMAP.md](ROADMAP.md) (3.0 §B, 3.2 §B), `libxiz/README.md`.

## 10. Decisioni aperte

1. **Livello alto:** ML-KEM-1024 + X25519 (proposto) oppure ML-KEM-1024 da solo (CNSA «puro»)?
2. **Firma composita** (algoritmo 6 con registro) oppure nuovi byte fissi (6 = Ed25519 + ML-DSA-87, 7 = …)? Il composito è più flessibile ma ha un parser in più.
3. **SLH-DSA:** sì o no, e con quale libreria (serve l'approvazione).
4. **Firma in libxiz e Windows:** restare solo verificatori o firmare anche (abilitare la firma di mldsa-native)?
5. **Rinnovo delle marche:** solo nel file `.xiz.ers` oppure anche nei segmenti di custodia forensi (fase B)?
6. **Profilo forense:** rendere obbligatoria una componente PQ nei segmenti normali dalla 1.15 (proposto) o lasciarla consigliata?
