# Roadmap di Xipper

Aggiornata al 02/11/2026. Le decisioni di fondo sono in [STUDIO.md](../STUDIO.md), lo stato dell'app in [FASE2.md](../FASE2.md).

**Distribuzione:** solo DMG su GitHub, firmato self-signed. Gli aggiornamenti si controllano a mano dall'app. Niente Developer ID né Mac App Store per ora.

---

## 1.0: uscita dalla beta

| # | Attività | Stato |
|---|---|---|
| 1 | Test manuali da fare a mano: Touch ID sulla password salvata, trascinamento di una voce dal browser al Finder, azioni di Comandi Rapidi | da fare (serve una persona) |
| 2 | Feedback dei tester su beta3 e beta4 e correzione delle issue | in corso |
| 3 | Nuova grafica: icone dei documenti per formato, glifo piccolo dell'icona, simbolo della barra dei menu, sfondo del DMG, illustrazione di benvenuto (prompt in [design/icon-sprite-prompt.md](design/icon-sprite-prompt.md)) | fatto: icona, simboli e sfondo del DMG (sprite A), icone dei documenti e miniature (sprite C); manca l'illustrazione di benvenuto |
| 4 | Passata finale sui testi italiani e inglesi, note di versione 1.0 | da fare |
| 5 | Controllo del marchio "Xipper" (EUIPO/UIBM/USPTO, classi 9 e 42) | da fare prima del lancio pubblico |
| 6 | Tag `v1.0.0` non pre-release: l'aggiornamento lo propone a tutti, beta comprese | ultimo passo |

Restano **fuori dalla 1.0** per scelta: RAR, ZIP Deflate64, scrittura di lz4 e brotli. XIZ è diventato stabile il 22/10/2026 (formato 1.0, vedi sotto).

---

## 2.0 — pubblicata il 23/10/2026 (v2.0.0)

### 1. ⭐ Montaggio degli archivi come volume (prima priorità)

L'archivio si apre come un volume, in lettura e scrittura: lo si sfoglia nel Finder e le app aprono i file senza estrarre. Nessun concorrente lo offre in modo nativo.

- **Spike fatto il 21/10/2026 → [FSKIT.md](FSKIT.md):**
  - il modulo si registra e si attiva, e `FSPathURLResource` (macOS 26) monta un file;
  - ma `com.apple.developer.fskit.fsmodule` è un **entitlement riservato**: con la firma self-signed AMFI rifiuta l'estensione ("No matching profile found").
- **Decisione del 21/10/2026: niente account Apple.** Si usa l'opzione C, un **server WebDAV locale** in sola lettura montato con il client di macOS.
  - Lo spike funziona: montaggio come utente, contenuto identico, si smonta da solo se il server cade.
  - Limite: il client scarica l'intero file alla prima apertura.
  - Dettagli in [FSKIT.md](FSKIT.md).
- **Stato al 23/10/2026 (✅ per la 2.0):**
  - ✅ montaggio in lettura e scrittura su WebDAV locale (classe 2) con NetFS: `xipper mount`, «Monta»/«Espelli» nel browser e nel menu del Finder;
  - ✅ formati: ZIP (anche AES, password dal Portachiavi), 7z, tar e tar compressi, XIZ, cpio, Apple Archive; gz/xz/zst/BGZF di un solo file in sola lettura;
  - ✅ file letti su richiesta (`streamEntry`), richieste Range, credenziali usa e getta per ogni montaggio, date e dimensioni come nell'archivio;
  - ✅ modifiche in un overlay copy-on-write, salvate all'espulsione con `Xipper.edit` (ZIP e XIZ senza ricomprimere il resto);
  - ✅ estrazione sicura condivisa (nomi validati, nessun symlink verso l'esterno);
  - ✅ test: overlay e whiteout, server WebDAV di classe 2, upload a blocchi, montaggio reale e smontaggio quando il server termina.
- **Dopo la 2.0:**
  - cache dei blocchi decompressi con limite di memoria (oggi tar.gz/xz senza indice si rileggono dall'inizio a ogni apertura di file);
  - 7z solidi: cache per cartella;
  - fuzzing del percorso di montaggio;
  - permessi e xattr: solo con FSKit o NFS (FSKit richiede un entitlement riservato: [FSKIT.md](FSKIT.md)).

### 2. ⭐ Ottimizzazioni in assembler ARM64/NEON e GPU — primo giro ✅ 23/10/2026

Misure in [BENCHMARK.md](BENCHMARK.md):

- ✅ **GF(2^16) di PAR2 in NEON** (tabelle di nibble e `TBL`): creazione 2,3× più veloce, output identico;
- ✅ **bzip2 decodificato a blocchi in parallelo** (ricerca del magic a 48 bit a ogni offset di bit): circa 5×;
- ✅ **xz con il ciclo ARM64 di 7-Zip** per gli stream a blocco unico: 1,31×; i multiblocco restano a liblzma multi-thread, che li sovrappone meglio;
- già accelerati, nulla da guadagnare: CRC-32 (PMULL di libdeflate), CRC-32C (istruzioni ARMv8), deflate (libdeflate), zstd (percorsi NEON propri), AES e SHA-256 (hardware via CryptoKit/CommonCrypto);
- non accelerabile con SIMD: il match finder a albero binario di LZMA (`bt_find_func`, 68% della creazione di tar.xz e 7z), limitato dalla latenza della memoria;
- GPU: nessun punto caldo dove il trasferimento si ripaghi (PAR2 in NEON fa 13 GB/s per core);
- da valutare: CRC-64 con PMULL (12% della decodifica xz a blocco unico).

Ogni ottimizzazione deve avere un percorso portabile di riserva, test di equivalenza e un benchmark in [BENCHMARK.md](BENCHMARK.md). GPU (Metal) solo dove il guadagno è misurabile, per esempio sulla compressione a blocchi indipendenti di XIZ.

### 3. XIZ stabile (v1 del formato)

**Fatto il 22/10/2026: XIZ 1.0, formato congelato, fuori dalla beta.** Specifica pubblica: [XIZ_SPEC.md](XIZ_SPEC.md).

- ✅ cifratura autenticata di dati e nomi (Argon2id, AES-256-GCM, catalogo STREAM);
- ✅ chunking basato sul contenuto (FastCDC, deduplicazione dentro i file);
- ✅ catalogo estensibile (campi TLV con bit "critico") e flag delle funzioni obbligatorie e facoltative;
- ✅ XIZ 1.1 (22/10/2026): **modifica in place** con segmenti aggiunti in coda (rinomina, elimina, aggiungi senza riscrivere nulla; `compact` per recuperare spazio);
- ✅ dati di recupero: file **PAR2** standard accanto all'archivio (vale per XIZ e per ogni altro formato);
- ✅ XIZ 1.2 (23/10/2026): **dizionari zstd** addestrati sui file piccoli (funzione obbligatoria `dictionaries`), dal livello 9: −1% su 20.000 sorgenti;
- ✅ ordinamento per somiglianza (23/10/2026): i dati vanno nei frame ordinati per estensione, nome, dimensione e percorso (come il «sort by type» di 7-Zip); −6,3% su 20.000 sorgenti, il formato non cambia. Provato anche un MinHash del contenuto: fa peggio.

### 4. Robustezza e riparazione — ✅ 22/10/2026

- ✅ dati di recupero **PAR2** scritti da zero dalla specifica (Reed-Solomon su GF(2^16)), compatibili con par2cmdline e MultiPar: `xipper par2 create|verify|repair`, «Crea dati di recupero» nell'inspector, opzione per crearli dopo ogni compressione;
- ✅ «Ripara» nella vista delle voci danneggiate quando c'è un `.par2`;
- ✅ accelerazione NEON di GF(2^16) (punto 2); ✅ ricerca dei blocchi spostati (come par2cmdline), fatta il 23/10/2026 (vedi sotto).

### 5. Modifica degli archivi — ✅ 22/10/2026

- ✅ `Xipper.edit` / `xipper edit`: elimina, rinomina, aggiungi (le cartelle si fondono), crea cartelle;
  - ZIP: le voci non toccate vengono copiate così come sono (anche AES e data descriptor), solo il nuovo viene compresso;
  - XIZ: segmento aggiunto in coda, nulla viene riscritto;
  - altri formati: ricostruiti nel loro formato e con la loro password;
- ✅ nel browser: «Rinomina…», «Elimina», «Aggiungi file…» e trascinamento di file dentro la tabella;
- ✅ il salvataggio dei volumi montati usa lo stesso percorso (ZIP e XIZ non ricomprimono più tutto);
- ✅ 7z senza ricompressione: nella 2.1 (vedi sotto).

### 6. Automazione

- Tasks MCP per i lavori lunghi;
- nuove azioni di Comandi Rapidi (monta, manifest).

### 7. Genomica

- ✅ **indici** per altri formati (23/10/2026): `.bai`/`.csi` per BAM, `.crai`, `.csi` per BCF, `.fai` (+`.gzi`), tabix per SAM; `xipper index`;
- ✅ **CRAM 3.1** in lettura e scrittura (23/10/2026: CRAM ↔ BAM con riferimento FASTA, htscodecs vendorizzato, interop con samtools; nell'app e in MCP dal 23/10/2026);
- MPEG-G: in backlog, senza data (vedi sotto).

### Rinviate

- Cartelle sorvegliate (comprimi o estrai all'arrivo): non interessano in questa fase (23/10/2026). Il progetto resta in UI_SPEC §8.6.

---

## 2.1 — pubblicata il 23/10/2026 (v2.1.0)

- ✅ **modifica di 7z senza ricompressione** (23/10/2026): un blocco (cartella 7z) i cui file sopravvivono tutti, anche rinominati, viene copiato byte per byte con i suoi coder, le chiavi AES e i CRC; un blocco che perde o sostituisce anche un solo file viene decompresso e i superstiti ricompressi insieme ai file nuovi. Nei 7z non solidi si ricomprime solo il nuovo; nei solidi solo i blocchi toccati. Restano ricostruiti i 7z a volumi;
- ✅ **ricerca dei blocchi spostati** nella verifica e riparazione PAR2 (23/10/2026), come par2cmdline: CRC-32 scorrevole su ogni offset, conferma con MD5; i dati spostati da un inserimento o una cancellazione non consumano blocchi di recupero (verifica di 512 MB: 1,2 s con uno spostamento, 1,6 s nel caso peggiore);
- ✅ **ZIP a volumi in scrittura** (23/10/2026): `xipper create -v SIZE` scrive il formato diviso di PKWARE/Info-ZIP (`nome.z01`…`nome.zip`, offset per volume, intestazioni mai spezzate; letto da 7-Zip, WinZip, WinRAR e da `zip -s 0`), oppure con `--numbered` pezzi `nome.zip.001`… che concatenati sono uno ZIP normale;
- ✅ **Deflate64** negli ZIP (23/10/2026), in lettura e in scrittura: decoder in streaming ed encoder scritti da zero (CXipShims/inflate64.c, deflate64.c: finestra 64 KiB, codici 285/30/31, blocchi dinamici/fissi/stored, file grandi a pezzi in parallelo); interop con 7-Zip e con unzip 6;
- ✅ **creazione di lz4 e brotli** (23/10/2026): tar.lz4/.lz4 a blocchi indipendenti da 4 MiB compressi in parallelo (veloce 1–2, HC 3–12) e tar.br/.br (qualità 0–11), con lz4 1.10.0 e brotli 1.2.1 vendorizzati; verificati con i tool di riferimento;
- ✅ **AES di RAR5** (23/10/2026): lettura dei RAR5 cifrati, anche con i nomi cifrati e solidi. Scritto dalla descrizione pubblica del formato (niente codice unrar): PBKDF2-HMAC-SHA256, AES-256-CBC, checksum "tweaked" con HMAC verificati da Xipper; l'archivio viene riscritto al volo nel RAR5 in chiaro che libarchive decomprime. Restano fuori i RAR 4 cifrati e i RAR5 cifrati a volumi;

---

## 2.2 — pubblicata il 25/10/2026 (v2.2.0): XIZ 1.3, accesso per cartella, sblocco k-di-n, cronologia firmata, prove, cancellazione

Funzioni che nessun formato d'archivio comune ha (scelte il 25/10/2026; spec in [XIZ_SPEC.md §13](XIZ_SPEC.md)):

- ✅ **accesso per cartella** (25/10/2026): gruppi di accesso cifrati con chiavi diverse; più destinatari, ciascuno con una password o una chiave pubblica X25519, vedono ed estraggono solo i gruppi per cui hanno la chiave (gli altri non compaiono nemmeno nell'elenco);
- ✅ **sblocco k-di-n** (25/10/2026): un gruppo si apre solo se k custodi su n danno insieme la loro credenziale (Shamir su GF(2⁸));
- ✅ **cronologia firmata** (25/10/2026): ogni modifica aggiunta all'archivio è firmata Ed25519 dal suo autore, concatenata alla firma precedente e, a richiesta, marcata temporalmente da un'autorità RFC 3161; `xipper history` mostra chi ha cambiato cosa e quando, e se la catena è integra (la verifica non richiede la password);
- ✅ **prova di appartenenza** (25/10/2026): ogni segmento si impegna su tutte le voci con un albero di Merkle (RFC 6962, foglie salate); `xipper prove` estrae la prova per un file e `xipper verify-proof` la verifica con il solo file, senza archivio né password, insieme alla firma del segmento;
- ✅ **cancellazione crittografica** (25/10/2026): negli archivi creati con `"erasable": true` ogni file ha una chiave propria in uno slot sovrascrivibile; `xipper erase` azzera lo slot e il contenuto diventa illeggibile in tutti i segmenti dell'archivio e nelle copie fatte dopo (le copie precedenti conservano la chiave); firme e prove degli altri file restano valide;
- da riga di comando (`xipper keygen`, `--access`, `--identity`, `--sign`, `--timestamp`, `history`, `erase`, `prove`, `verify-proof`);
- possibile seguito: chiavi dei file fuori dall'archivio, perché la cancellazione valga anche per le copie già fatte; chiavi P-256 nel Secure Enclave (estensione del formato).

## 2.3 — pubblicata il 29/10/2026 (v2.3.0): XIZ 1.3 nell'app, chiavi nel Portachiavi

- ✅ **nell'app** (29/10/2026): pulsante «Accesso» alla creazione (cartelle riservate, destinatari, custodi, file cancellabili, firma), scheda di sblocco con più credenziali, cronologia firmata e accesso nell'inspector, «Crea prova di appartenenza…» e «Cancella definitivamente…» nel menu contestuale, «Verifica prova di appartenenza…» nel menu Archivio, firma automatica delle modifiche;
- ✅ **chiavi nel Portachiavi** (29/10/2026): identità e chiavi di firma nel Portachiavi, con Touch ID, gestite in Impostazioni › Chiavi; la CLI le usa con `keychain:NOME` e `keygen --keychain`.

## 2.3.1 — pubblicata il 31/10/2026 (v2.3.1): correzione di sicurezza

- ✅ **link in estrazione** (31/10/2026): i symlink che escono dalla destinazione passando per altri link vengono rimossi; i link fisici non attraversano symlink già presenti nella destinazione;
- ✅ **suite di stabilità e sicurezza** (31/10/2026): uso concorrente, alberi insoliti, annullamento e troncamento in ogni punto, descrittori, link, permessi, quarantena, cifratura, WebDAV, MCP (204 test);
- ✅ generatore di password nel pannello di compressione, etichette VoiceOver sui pulsanti a icona;

## 2.4 — pubblicata il 31/10/2026 (v2.4.0): errori con azione, Apple Archive firmati, nomi per Windows

- ✅ **nomi compatibili con Windows** (31/10/2026): ZIP e 7z, opzione nell'app (attiva di default), `--windows-names` nella CLI, `windows_names` nell'MCP; i nomi già validi hanno la precedenza in caso di collisione;
- ✅ **errori con azione** (31/10/2026): quando un'estrazione o una verifica fallisce, il lavoro propone **Individua…** (parte mancante di un archivio a volumi, `Xipper.missingVolume`), **Ripara** (dati PAR2 accanto all'archivio), **Estrai altrove…** (destinazione piena, in sola lettura o senza permessi) o **Riprova** (volume scollegato);
- ✅ **Apple Archive firmati** (31/10/2026): profilo AEA 0 (ECDSA P-256, non cifrato) con una chiave derivata dalla chiave di firma XIZ e legata a essa da una firma Ed25519 nei dati autenticati; `xipper create -f aar --sign`, `xipper history --aea-pem` per verificare con `aea decrypt -sign-pub`; pulsante **Firma** nell'app e sezione Firma nell'inspector. AEA non ha un profilo con password e firma insieme;
- studio sulla firma elettronica qualificata ([reports/Studio firma elettronica qualificata.md](../reports/Studio%20firma%20elettronica%20qualificata.md)): eIDAS, CAdES/PAdES/ASiC, CSC API, roadmap;
- ✅ **pronto per il touch** (31/10/2026, v2.4.1; MacBook Pro con schermo touch, macOS 27): pulsanti a icona con area di tocco di 36 punti, pulsanti più grandi nell'inspector; le ragioni per cui Password o Firma non sono disponibili compaiono al tocco invece che solo al passaggio del mouse; chiave pubblica di chi ha firmato visibile e copiabile; menu **Azioni** nella barra del browser (le stesse voci del menu contestuale, più Seleziona tutto e **Selezione multipla** con caselle), **Estrai** con menu (Estrai in… senza ⌥), cartelle che si aprono con un tocco sulla freccia. Da provare sul dispositivo;
- seguito dall'analisi UI/UX ([reports/Analisi UI UX concorrenti macOS.md](../reports/Analisi%20UI%20UX%20concorrenti%20macOS.md)): annunci VoiceOver, altre lingue.

## 2.5 — pubblicata il 02/11/2026 (v2.5.0): sicurezza e «Cambia formato»

Dallo studio [Algoritmi e funzioni per Xipper](reports/Algoritmi%20e%20funzioni%20per%20Xipper.md). Tema della release: **nessun archivio dell'utente si perde, nessun archivio ostile passa, e si cambia formato senza ricomprimere.** I codec nuovi, la ricompressione dei JPEG e la modalità a poco spazio restano fuori (vedi in fondo).

### Fatto
- ✅ **codec aggiornati** (01/11/2026): liblzma 5.8.4 (corregge CVE-2026-34743 e GHSA-5qpq-xqfv-j9pg), libarchive 3.8.11;
- ✅ **salvataggio durevole** (01/11/2026): ogni archivio scritto va su disco con `F_FULLFSYNC` prima di prendere il nome definitivo, così un'interruzione di corrente non lascia un archivio vuoto al posto dell'originale.

### Ordine di lavoro

| Fase | Contenuto | Dipende da | Costo |
|---|---|---|---|
| **A. Banco di prova** | corpus di interop e script di verifica con i lettori esterni | — | basso |
| **B. Lettura ZIP rigorosa** | ambiguità tra parser, corpus ostile | A | basso-medio |
| **C. Quarantena e nomi ingannevoli** | test di regressione, avviso RTLO e doppia estensione | — | basso |
| **D. «Cambia formato» v1** | motore, CLI, app | A, B (e il salvataggio durevole, fatto) | medio |
| **E. Piccole cose** | codifica dei nomi ZIP, manifest dei codec, filtro ARM64 misurato | — | basso |
| **F. Rilascio** | test completi, note, DMG | tutte | basso |

C ed E si possono fare in parallelo ad A–D.

#### A. Banco di prova — ✅ fatto (01/11/2026)
Serve a B e D, e resta per le release successive.
- ✅ **corpus** in `Tests/XipperKitTests/Fixtures/interop/` (46 archivi, 788 KB, solo contenuto sintetico), prodotto da `scripts/make-interop-corpus.sh`. Contiene archivi di Info-ZIP (anche ZipCrypto, ZIP64, data descriptor), Finder/ditto con `__MACOSX`, 7-Zip (ZIP Deflate/Deflate64/BZip2/LZMA/PPMd/AES; 7z LZMA/LZMA2 solido e non, PPMd, BZip2, Deflate, Copy, filtro ARM64, AES con e senza nomi cifrati, volumi), bsdtar (pax, ustar, gnutar, newc, odc, zip, 7z, tar.gz/bz2/xz), zstd con finestra lunga e più frame, xz multiblocco e multistream, gzip multimembro, bzip2 multistream, lz4, brotli, Apple Archive (lzfse, lzma, zlib, raw), un nome CP437 senza flag UTF-8. `InteropCorpusTests` verifica ed estrae ognuno e confronta albero, contenuti, link e bit di esecuzione.
- ✅ **`scripts/interop.sh`**: crea con Xipper ogni tipo di archivio che scrive (ZIP in 7 metodi, AES, ZIP64, volumi; 7z solido, non solido, AES, nomi in chiaro, volumi; tar e varianti, cpio, aar, file singoli) e lo fa verificare ed estrarre da `7zz`, `unzip`, `ditto`, `bsdtar`, `gzip`, `bzip2`, `xz`, `zstd` e `aa`, confrontando l'albero estratto: 61 controlli, 0 errori.
- **Trovato:** Xipper non legge gli ZIP con metodo 98 (PPMd variante I, scritto da 7-Zip con `-mm=PPMd`); il 7z PPMd (variante H) sì. Il test lo segnala e fallirà quando funzionerà → aggiunto in E. L'`unzip` di macOS non ha bzip2: non è un problema di Xipper.
- Mancano archivi scritti da WinRAR ed Esplora risorse (servono le macchine Windows).

#### B. Lettura ZIP rigorosa — ✅ fatto (01/11/2026)
Un ZIP che lettori diversi interpretano in modi diversi viene rifiutato con «ambiguous ZIP», invece di sceglierne un'interpretazione. C'era già il controllo delle voci sovrapposte (`ZipReader.checkOverlaps`). Ora in più:
- ✅ un solo record di fine archivio che arriva esattamente alla fine del file: un secondo nascosto nel commento → rifiutato; i byte aggiunti dopo l'archivio restano tollerati;
- ✅ il numero di voci del record di fine deve coincidere con quelle del central directory, e dopo l'ultima voce non può esserci altro (solo la firma digitale facoltativa); tollerato il contatore a 16 bit che riparte da 0 oltre le 65535 voci, nei vecchi ZIP senza ZIP64;
- ✅ record ZIP64 coerente con quello classico: un campo che il classico non segna come «vedi ZIP64» deve avere lo stesso valore;
- ✅ header locale uguale al central directory: nome, metodo, cifratura e, senza data descriptor, CRC e dimensioni;
- ✅ nomi: NUL rifiutato; due voci con lo stesso percorso (anche NFC e NFD) rifiutate; flag UTF-8 più un nome Unicode Info-ZIP diverso rifiutato. I nomi che differiscono solo per le maiuscole restano validi: in estrazione su un volume che non distingue le maiuscole si tengono entrambi («A 2.txt»);
- ✅ nella verifica (`xipper test`, Verifica nell'app): header locali nascosti negli spazi tra le voci, che solo i lettori in streaming vedono;
- ✅ test: `ZipAmbiguityTests` con un ZIP costruito byte per byte per ogni caso, più le varianti legittime (commento, byte in coda, ZIP64 coerente); nessun falso positivo sul corpus di interop né su 122 ZIP, documenti Office, EPUB e JAR veri presenti sul Mac.
- ✅ **confronto con i 14 tipi di ZipDiff** (12/12/2026, dal testo integrale, §5.2 dell'articolo). Rifiutati con «ambiguous ZIP», ognuno con un caso costruito byte per byte in `ZipAmbiguityTests` e la variante legittima accanto:

  | Tipo | Cosa | In Xipper |
  |---|---|---|
  | A1 metodo | metodo diverso tra header locale e central directory | rifiutato (2.5) |
  | A2 dimensioni | header locale, data descriptor, campi ZIP64 locali e doppi | rifiutati: header locale (2.5); **nuovi**: data descriptor diverso, ZIP64 locale diverso, due campi ZIP64 |
  | A3 nome | nome Unicode Info-ZIP (0x7075) | flag UTF-8 + nome diverso (2.5); **nuovi**: due campi, campo con CRC o versione non validi e nome diverso, nome Unicode solo nell'header locale |
  | A4 cartella finta | cartella secondo il nome o gli attributi, con dati | **nuovo**: una cartella con contenuto è rifiutata |
  | A5 cifratura finta | flag di cifratura, campo AES | flag diverso (2.5); **nuovo**: campo WinZip AES senza metodo 99 o senza flag |
  | B1 doppioni | stesso percorso due volte | rifiutato (2.5), anche NFC/NFD |
  | B2 caratteri non validi | NUL, controllo, caratteri vietati su Windows | NUL rifiutato; gli altri restano come sono (nessuna sostituzione, quindi nessun doppione creato da Xipper) |
  | B3 forma del percorso | `./a`, `a//b`, `a\b`, `/a`, `C:a` | **nuovo**: confrontati nella forma in cui si estraggono, i doppioni sono rifiutati |
  | B4 maiuscole | `A.txt` e `a.txt` | accettato per scelta: su un volume che non distingue le maiuscole l'estrazione li tiene entrambi |
  | C1 streaming | header locali senza voce, data descriptor ambigui | spazi tra le voci (2.5); **nuovi**: header locale prima della prima voce, firma di data descriptor dentro i dati non compressi con descriptor |
  | C2 record di fine | più record, commento troncato | più record (2.5); **nuovo**: un record con commento troncato dopo quello vero |
  | C3 numero di voci | contatori e dimensione del central directory | contatore totale e dimensione (2.5); **nuovo**: voci del disco diverse dal totale con un solo disco. Tollerato il contatore che riparte da 0 oltre 65535 voci senza ZIP64 |
  | C4 offset | offset contro dimensione del central directory | **nuovi**: offset oltre la posizione data dalla dimensione; dati in testa con un altro central directory dove punta l'offset (gli autoestraenti restano validi) |
  | C5 ZIP64 | locatore, record ZIP64 e classico | campi coerenti (2.5); **nuovo**: due record ZIP64 diversi (dove punta il locatore e subito prima) |

  Nessun falso positivo nuovo su 400 ZIP, documenti Office, EPUB e JAR presenti sul Mac (l'unico rifiutato, un JAR di Nextflow, contiene davvero due `Capsule.class` diversi, ed era già rifiutato). La firma «sui byte estratti» non riguarda ZIP: Xipper firma solo XIZ e Apple Archive.

#### C. Quarantena e nomi ingannevoli — ✅ fatto (01/11/2026)
- ✅ **buco chiuso: volume montato.** I file di un archivio montato non avevano la quarantena: un'app scaricata, aperta dal volume, saltava Gatekeeper (la classe di CVE-2022-42821 di Archive Utility). Ora il server WebDAV presenta accanto a ogni file e cartella un «._nome» AppleDouble con la quarantena dell'archivio, che il client WebDAV di macOS legge come attributo esteso. Il valore è identico a quello dell'archivio: copyfile lo riscriverebbe nella forma interna «q/…», quindi viene impacchettato con un nome sostitutivo poi scambiato. Rispetta la preferenza dell'app; in CLI `xipper mount --no-quarantine`;
- ✅ **test di regressione** (`QuarantineTests`): estrazione in ZIP, 7z, tar.zst, Apple Archive, XIZ e cpio con quarantena su file, cartelle e link; archivio senza quarantena o con la propagazione spenta; archivi annidati, anche al secondo livello (CVE-2025-0411 di 7-Zip); elementi preparati per Quick Look e trascinamento; quarantena salvata *dentro* un Apple Archive (anche con il flag «approvato dall'utente») mai ripristinata; volume montato, sia nel server sia con un montaggio reale;
- ✅ **nomi ingannevoli** (`DeceptiveName`): caratteri di controllo bidirezionali (RTLO e simili), estensione di documento davanti a una eseguibile (`fattura.pdf.app`, `foto.jpg.command`, `invoice.docx.exe`), spazi che nascondono l'estensione vera. Non blocca l'estrazione, avvisa: un banner nel browser con i nomi reali (`⟨U+202E⟩` visibile), il «Nome reale» nell'inspector con la spiegazione, il riepilogo del lavoro dopo l'estrazione e un `warning:` della CLI;
- verificato: le altre vie che fanno uscire file dall'archivio (anteprima, trascinamento, archivi annidati, MCP) usano già la propagazione; l'anteprima Quick Look dell'estensione legge i dati in memoria e non crea file.

#### D. «Cambia formato» v1 — ✅ fatto (02/11/2026)
Converte un archivio in un altro formato copiando i dati compressi così come sono dove i due formati hanno lo stesso codec, e ricomprimendo il resto. Il nuovo archivio viene scritto con un nome temporaneo accanto alla destinazione, verificato e solo allora prende il suo nome; l'originale non viene mai modificato.
- ✅ **piano** (`Xipper.conversionPlan`): per ogni file dice se è *copiato* o *ricompresso* e perché (metodo che il formato di arrivo non ha, blocco solido, voce cifrata, metadati macOS da unire…), lo spazio libero necessario e cosa si perde (firme XIZ e AEA, gruppi di accesso XIZ, password, dati PAR2 accanto all'originale);
- ✅ **copia senza ricomprimere:** ZIP → 7z per store, Deflate, Deflate64 e bzip2 (ogni voce diventa una cartella 7z non solida con quel codec); 7z → ZIP per le cartelle non solide con un solo file in quei metodi. Andata e ritorno ZIP → 7z → ZIP: i byte compressi di ogni voce sono identici a quelli dello ZIP di partenza;
- ✅ **tutto il resto ricompresso** con le impostazioni del formato di arrivo (tar.*, XIZ, Apple Archive, cpio, 7z solidi, RAR). Le voci da ricomprimere vengono estratte una volta in una cartella di lavoro accanto alla destinazione: la v1 non le ricomprime in streaming, e lo spazio necessario lo mette in conto;
- ✅ **cifratura:** con la password dell'originale le voci vengono decifrate; un archivio di arrivo con password ricomprime tutto (i dati in chiaro non si copiano dentro un archivio cifrato);
- ✅ **sicurezza:** verifica completa del nuovo archivio (test, più stessi percorsi, dimensioni e CRC dell'originale) prima del rename; `F_FULLFSYNC` su file e cartella; mai sovrascrivere una destinazione esistente senza `--overwrite`; un processo ucciso a metà (SIGKILL) lascia l'originale intatto e nessun file con il nome di destinazione, e la conversione successiva ripulisce la sua cartella di lavoro; a richiesta l'originale va nel Cestino, solo dopo la verifica;
- ✅ **trovato e corretto durante i test:** il lettore 7z di Xipper non decodificava il Deflate64 (la verifica ha bloccato la conversione invece di produrre un archivio illeggibile): ora sì;
- ✅ **CLI** `xipper convert ARCHIVIO --to FMT [-o FILE] [--dry-run] [--json] [--encrypt] [--trash-original] [--accept-losses]`; **MCP** `archive_convert` (con `dry_run`); **app**: «Cambia formato…» nel menu Azioni del browser, con un foglio che mostra il piano prima di partire e il lavoro nel pannello dei lavori;
- ✅ **test** (`ConvertTests`): 4 metodi ZIP → 7z → ZIP con payload identici, `7zz t` e `unzip -t` sui risultati, 7z solido → ZIP, tar.xz verso 7 formati con l'albero identico, password in entrambi i versi, destinazione esistente, annullamento, processo ucciso in 4 momenti diversi;
- spostato alla v1.5: ZIP zstd → XIZ senza ricomprimere (XIZ calcola SHA-256 e deduplica sui dati in chiaro, quindi serve almeno la decodifica) e il ricomprimere in streaming senza cartella di lavoro;
- da provare a mano: il foglio nell'app (compila, ma non l'ho aperto a schermo).

#### E. Piccole cose — ✅ fatto (02/11/2026)
- ✅ **ZIP PPMd (metodo 98):** decoder PPMd variante I dell'LZMA SDK 26.05 (`Ppmd8.c`, `Ppmd8Dec.c`, pubblico dominio) con una sorgente «a richiesta» sui byte della voce, anche cifrati AES o ZipCrypto. Provato su archivi di 7-Zip a -mx=1, 5, 9 e con AES-256; il caso del corpus di interop, prima segnato come non supportato, ora si legge;
- ✅ **codifica dei nomi ZIP:** i nomi senza flag UTF-8 non sono più letti sempre come CP437. Xipper indovina la code page dall'insieme dei nomi, con un punteggio sulla struttura dei byte di ogni candidata (CP437, CP866, Shift-JIS, GBK, Big5, EUC-KR), e tiene CP437 se nessuna è chiaramente migliore. EUC-KR e GBK hanno la stessa struttura: a parità decide la lingua del Mac. Il riconoscimento di Foundation, provato prima, sbagliava russo e occidentale. Scelta a mano nell'app (menu Azioni › Codifica dei nomi, solo per gli ZIP che ne hanno bisogno) e da CLI con `--names-encoding`, anche con Windows-1252/1251 e CP850. Il corpus di interop ora ha nomi davvero senza flag: il vecchio «CP437» di Python aveva in realtà il flag UTF-8;
- ✅ **manifest dei codec** (`Vendor/MANIFEST.json`, `scripts/make-vendor-manifest.py`): versione, sorgente e SHA-256 di ognuno dei 511 file vendorizzati, con i file nostri segnati; `VendorManifestTests` fallisce se un file cambia, manca o si aggiunge senza rigenerare il manifest;
- ✅ **filtro ARM64 nei binari universali: misurato, nessun cambiamento.** Su 8 binari universali di app installate (123 MB), con 7z -mx=9 e rispetto a nessun filtro: ARM64 su tutto il file (quello che fa Xipper) −6,1%; filtri per architettura compressi separatamente −1,8% (si perde la ridondanza tra le due parti); ARM64 solo sulla parte arm64 +4,2%. Il comportamento attuale è il migliore. Per XIZ 1.4 il filtro per architettura va valutato solo dentro un unico flusso compresso.

#### F. Rilascio — ✅ (02/11/2026)
- ✅ 250 test automatici e i 61 controlli di `scripts/interop.sh`;
- ✅ testi italiani e inglesi, note di versione, DMG 2.5.0;
- da provare a mano dopo l'uscita: il foglio «Cambia formato…», il menu «Codifica dei nomi», il banner dei nomi ingannevoli su un archivio vero, un'app aperta da un volume montato (Gatekeeper deve chiedere conferma).

### Fuori dalla 2.5
Spostato nelle versioni qui sotto: «Cambia formato» v1.5 e v2, XIZ 1.4, banco di misura, ricompressione JPEG, recovery record in XIZ, riparazione ZIP, decoder isolati.

---

## Prossime versioni

Aggiornato il 02/11/2026, dallo studio [Algoritmi e funzioni per Xipper](reports/Algoritmi%20e%20funzioni%20per%20Xipper.md) e da quello che la 2.5 ha lasciato aperto. Le versioni sono un ordine di lavoro, non date. Regola che viene dalla 2.5: **prima si misura, poi si sceglie.** Due idee dello studio non hanno retto alla prova: il filtro ARM64 per architettura e il riconoscimento delle code page di Foundation.

### 2.5.1 — pubblicata il 02/11/2026 (v2.5.1): prove a mano e correzioni
- **prove a mano**:
  - ✅ codifica dei nomi, provata dal proprietario con gli ZIP di prova (02/11/2026);
  - da fare con il kit in `dist/test-2.5.1/` (con istruzioni in `LEGGIMI.txt`, fuori dal repo): banner dei nomi ingannevoli, Gatekeeper su un'app aperta da un volume montato, foglio «Cambia formato…» su ZIP e 7z solido;
- ✅ **147 archivi «veri» dai test di libarchive 3.8.11** (WinZip AES in 6 metodi, PKWARE, 7-Zip, jar, nomi CP866/CP932, SFX, casi malformati e di fuzzing) in `Fixtures/libarchive`, con `LibarchiveVectorTests`: quelli validi devono passare, quelli malformati vanno rifiutati senza crash, come in libarchive. Problemi trovati e corretti:
  - un 7z **vuoto** era rifiutato come «scrittura interrotta»: ora si distinguono dal CRC;
  - filtro **IA64** nei 7z, mancante: ✅ aggiunto (`BranchFilter`, come liblzma `simple/ia64.c`);
  - **7z autoestraenti** (.exe e ELF) non riconosciuti: ora si aprono, si verificano e si convertono; modificarli è rifiutato, perché si perderebbe il programma;
  - il controllo «ambiguo» della 2.5 rifiutava un nome diverso tra header locale e central directory anche quando il nome Unicode (0x7075) dell'header locale è proprio quello del central directory: ora è accettato, gli altri casi restano rifiutati;
  - messaggio più chiaro per un central directory cifrato (PKWARE strong encryption, non supportata);
- ✅ uno ZIP senza record di fine archivio (`extra_padding.zip`), che libarchive legge come flusso: Xipper lo rifiuta ancora all'apertura, ma `xipper repair` lo ricostruisce (2.6);
- archivi scritti da WinRAR ed Esplora risorse: servono ancora una VM Windows o un tester.

### 2.6 — pubblicata il 02/11/2026 (v2.6.0): banco di misura, XIZ 1.4, «Cambia formato» v1.5
1. ✅ **Banco di misura**: `swift run -c release xipper-bench` su un corpus Mac vero di 735 MB (binari delle app, sorgenti, documenti, testo strutturato, foto), solo in locale. Risultati in `docs/BENCHMARK.md` («Codec per XIZ 1.4»). zxc, bsc e kanzi non sono stati misurati (lzbench non compilato).
2. ✅ **XIZ 1.4** (decisione del 02/11/2026: **solo LZMA2**, il formato resta aperto):
   - LZMA2 (codec 2) per la modalità «massima»: −10% sui binari e −3% sui sorgenti rispetto a zstd 19, ma decompressione circa 10 volte più lenta. Nell'app è un'opzione delle Impostazioni (XIZ › Livello «Massimo» con LZMA2), da riga di comando `--lzma2`;
   - filtro ARM64 + LZMA2 (codec 3) per i frame fatti per lo più di eseguibili arm64, su tutto il frame: un solo flusso compresso, come misurato (−6,1% contro −1,8% per architettura);
   - niente codec «veloce»: zstd decomprime già a 1,4–2,9 GB/s per core e i frame vanno in parallelo, più dell'SSD. LZ4 farebbe archivi molto più grandi (binari: 47% contro 31%);
   - niente filtro x86: su Apple Silicon i binari sono arm64 o universali, e per gli universali il filtro ARM64 su tutto il file è risultato il migliore;
   - compatibile all'indietro: un lettore 1.3 rifiuta l'archivio con un messaggio chiaro (bit richiesto `lzma2`, spec §14).
3. **«Cambia formato» v1.5:**
   - ✅ coppie con sola intestazione nuova, senza ricomprimere:
     - ZIP LZMA ↔ 7z LZMA: le 5 proprietà passano dall'intestazione ZIP al coder 7z e viceversa. Verso ZIP, il flusso viene decodificato una volta per sapere se ha il marcatore di fine (bit 1), che 7-Zip controlla;
     - 7z LZMA2 → ZIP xz (metodo 95): un contenitore xz costruito attorno ai dati LZMA2, con controllo CRC-32, che è quello del 7z;
     - ZIP Deflate/bzip2/zstd/xz → tar.gz/.bz2/.zst/.xz: ogni file copiato diventa un membro del flusso compresso (un membro gzip con CRC e dimensione dello ZIP, un flusso bzip2, zstd o xz intero);
   - ✅ ZIP zstd → XIZ: ogni voce fino a 64 MiB diventa un frame XIZ così com'è. La voce viene decodificata una volta, per lo SHA-256 e per il controllo con il CRC dello ZIP; una voce con più frame zstd viene ricompressa da quella copia;
   - ✅ interop: `7zz t`, bsdtar, GNU/BSD tar, `gzip -t`, `bzip2 -t`, `zstd -t`, `xz -t` passano su tutte le coppie nuove, anche con file da 100 MB. Archive Utility va ancora provato a mano;
   - ✅ ricompressione in streaming verso tar, tar.gz/.bz2/.xz/.zst/.lz4/.br: l'estrattore del formato di partenza scrive ogni voce direttamente nel nuovo tar (`TarStream`, tramite un `ExtractionRedirect` di `ExtractionContext`), senza cartella di lavoro. Lo spazio necessario è solo quello del nuovo archivio. Restano con la cartella di lavoro: le destinazioni ZIP, 7z, XIZ e AAR (i loro writer rileggono i file) e le sorgenti con metadati AppleDouble o hard link;
   - ✅ corretto: i metadati macOS (`__MACOSX/._file`) delle voci ricompresse non venivano estratti con i loro file, quindi tag e xattr si perdevano nel nuovo archivio (difetto della 2.5);
4. **Piccole funzioni attese da chi viene da Windows e Linux:**
   - ✅ **riparazione ZIP senza PAR2** (`Xipper.repairZip`, `xipper repair`, pulsante «Ricostruisci» nell'app):
     - il central directory viene ricostruito dagli header locali, trovati scorrendo il file; con il data descriptor la fine dei dati si accetta solo dove la dimensione del descriptor coincide;
     - le voci si copiano senza ricomprimere; permessi, link e commenti si recuperano dai resti del central directory, quando ci sono;
     - il nuovo ZIP, «nome (riparato).zip», viene verificato prima di prendere il nome, e le voci che non passano il CRC sono scartate; l'originale non si tocca;
     - provato su ZIP troncati, central directory cancellato, dati rovinati, ZIP «stored» dentro uno ZIP, ZIP di ditto con data descriptor e `extra_padding.zip` di libarchive;
   - ✅ **estrazione ricorsiva** (`ExtractOptions.nestedDepth`, `xipper extract -r [N]`, Impostazioni › Generali): gli archivi trovati tra i file estratti vengono estratti accanto a sé, fino a 3 livelli, e tolti se l'estrazione è pulita. La quarantena passa da un livello all'altro. Restano come sono: BGZF e `.gz` genomici, parti di archivi divisi, documenti che sono ZIP (docx, jar). Un archivio interno danneggiato resta al suo posto ed è segnalato;
   - ✅ **strumento di hash** (`xipper hash`, «Calcola/Verifica checksum…» nel menu File, «Esporta checksum…» dopo la verifica di un archivio):
     - algoritmi: SHA-256, SHA-512, SHA3-256 (CryptoKit), BLAKE3, XXH3-64, XXH3-128, SHA-1, MD5, CRC-32, CRC-32C; più algoritmi in una sola lettura;
     - BLAKE3 scritto in C dalla specifica (`CXipShims/blake3.c`), con NEON a 4 chunk e sottoalberi da 1 MiB su tutti i core: 5,6 GB/s su M3 Max (SHA-256 2,5 GB/s). Controllato con i vettori ufficiali e con un'implementazione indipendente in Python fino a 48 MiB. XXH3 dallo `xxhash.h` di zstd, senza l'adattamento che lo spegne;
     - liste nel formato di `sha256sum`/`b3sum` (con l'escape dei nomi), righe BSD (`SHA256 (file) = …`) con più algoritmi, JSON DRS; la verifica capisce tutti e tre e prende l'algoritmo dal nome (`B3SUMS`, `.sha3-256`…);
     - checksum dei file dentro un archivio senza estrarlo (`--contents`), anche per i 7z;
   - ✅ **«Copia come comando»** (menu contestuale dei lavori, pannello di fine compressione): il lavoro diventa il comando `xipper` equivalente, con le stesse impostazioni dell'app, gli argomenti tra apici per la shell e `-p` al posto della password, che non viene mai scritta. Quello che la riga di comando non sa esprimere (conflitti chiesti uno per uno, soglia anti-bomba diversa, gruppi d'accesso XIZ) finisce in commenti `#` sopra il comando. Per arrivarci la CLI ha nuove opzioni: `--flatten`, `--apple-double`, `--recompress-all`, `--no-bgzf`, `--bgzf-index`, `--zipcrypto`.

### 2.7 — pubblicata il 05/11/2026 (v2.7.0): recupero dentro l'archivio, decoder isolati, JPEG più piccoli
- ✅ **recovery record dentro XIZ** (XIZ 1.5, spec §15; 03/11/2026):
  - Reed–Solomon di Cauchy su GF(2^16) (il campo e il kernel NEON di PAR2) a fette fisse di tutto l'archivio, superblock e footer compresi: qualsiasi danno fino a M fette si ricostruisce, senza password. Header e tabella degli hash in due copie più un trailer; il record sta dopo l'ultimo footer, così ogni lettore dalla 1.1 lo salta (come la coda di un append interrotto) e nessun bit di formato cambia;
  - circa 2.000 fette (minimo 4 KiB), 10% predefinito: su 2 GB il record si scrive in 3,2 s e 150 punti danneggiati si riparano in 2,8 s (M3 Max), riparazione in place verificata con gli hash prima di scrivere;
  - `xipper create --recovery N`, `xipper scrub [--repair]`, `xipper recovery add|remove|info`, `xipper repair a.xiz`; le modifiche (append) riscrivono il record;
  - app: «Dati di recupero dopo ogni compressione» mette il record dentro gli XIZ, «Ripara» lo usa, verifica mensile facoltativa in background degli archivi seguiti (Impostazioni › Generali) con riparazione automatica e notifica; un XIZ col superblock rovinato si riconosce dal trailer;
  - libxiz: stesse funzioni in C (`xiz scrub`, `xiz recovery`); i record delle due implementazioni sono identici byte per byte;
  - PAR2 resta per gli altri formati.
- ✅ **decoder RAR isolati** (03/11/2026): i lettori RAR e RAR5 di libarchive girano in `xipper-decoder`, un processo a parte firmato solo con l'App Sandbox (nessun file proprio, nessuna rete, nessuna scrittura):
  - riceve i volumi come descrittori già aperti in sola lettura e la password sullo standard input, e risponde con voci e dati a frame; l'estrazione sicura resta nell'app;
  - se il decoder va in crash, l'archivio risulta danneggiato e l'app resta in piedi; ogni archivio aperto ha il suo processo, che parte in circa 20 ms;
  - vale per l'app, la CLI e il server MCP; le estensioni Quick Look e Finder leggono in process, perché sono già sandboxed e non possono avviare il helper. `XIPPER_IN_PROCESS_DECODERS=1` torna al vecchio percorso;
  - un helper anziché un servizio XPC: i servizi XPC dentro l'app non sono raggiungibili dalla CLI, mentre `sandbox_init` sull'ultimo macOS termina subito il processo;
- ✅ **decoder 7z isolati** (03/11/2026): il parser 7z (Swift di Xipper) resta nell'app; nel helper vanno i codec in C (LZMA/LZMA2 con l'assembly ARM64, PPMd, BZip2, Deflate, zstd, BCJ2 e filtri), compreso l'header compresso o cifrato:
  - ogni richiesta porta una cartella (grafo dei codec, posizione dei flussi compressi, chiavi AES già derivate nell'app: la password non esce dal processo), il helper risponde col contenuto;
  - ogni archivio ha un piccolo gruppo di helper, uno per cartella decodificata in parallelo, riusati a fine cartella; una cartella lasciata a metà si porta via il suo helper;
  - stessa velocità del percorso in process (7z solid da 640 MB: estrazione 1,02 s contro 1,00 s, M3 Max), perché i blocchi passano dalla pipe direttamente nel buffer di chi legge;
  - vale per estrazione, verifica, lettura di una voce, modifica e conversione (che leggono le voci allo stesso modo);
- ✅ **ricompressione JPEG** (XIZ 1.6, spec §16; 03/11/2026): brunsli di Google (MIT, C++, incluso in `Vendor/`), scelto su lepton_jpeg_rust (Rust nella build) e libjxl (troppo grande):
  - un JPEG per frame (codec 4, feature richiesta `jpeg`); in scrittura lo stream viene decodificato di nuovo e confrontato col file, altrimenti il JPEG va in un frame normale (anche sotto il 3% di guadagno);
  - misurato su JPEG di sistema (Keynote, Numbers, sfondi, progressivi e con EXIF): 78–84% della dimensione, tutti identici; zstd -19 arriva al 98,5%. Circa 15–20 MB/s per core in ogni direzione, in parallelo sui file. Su una cartella di 55 MB con 43 JPEG l'archivio XIZ passa da 52,4 a 43,2 MB;
  - codifica e decodifica nel helper `xipper-decoder` (brunsli fa `abort()` sui controlli interni): 300 flussi e JPEG manomessi danno errori, mai un crash di Xipper;
  - facoltativa: `xipper create --jpeg`, «Foto JPEG più piccole» in Impostazioni › Formati; gli archivi si leggono da Xipper 2.7 e da libxiz (dal 09/11/2026, fase A della 3.0);
- ✅ **accessibilità e lingue** (03/11/2026, dall'analisi UI/UX):
  - VoiceOver annuncia inizio, fine e annullamento di ogni lavoro; errori, password richiesta e blocco di sicurezza interrompono la lettura; sui lavori oltre i 5 secondi un annuncio ogni 25%. Barre di avanzamento e lucchetto dei file cifrati hanno un'etichetta;
  - tedesco, francese, spagnolo, giapponese e cinese semplificato oltre a italiano e inglese: app, estensioni Finder e Quick Look, miniature, menu Servizi (`scripts/translations.py` con `scripts/translations/<lingua>.json`, controllo dei segnaposto e dei plurali);
  - corretti testi che non passavano dalla traduzione (conteggi dei file, riepiloghi di estrazione e creazione) e pulsanti che andavano a capo con parole lunghe;
  - da fare: revisione delle traduzioni da madrelingua, frasi Siri delle scorciatoie nelle nuove lingue, prova con VoiceOver acceso.

### 3.0 — pubblicata il 10/11/2026 (v3.0.0): post-quantum, versioni, codec Apple, documenti più piccoli, poco spazio
Piano del 09/11/2026. Ogni fase esce testata e committata da sola, come nella 2.7; il formato cresce per bit di feature (XIZ 1.7, 1.8, 1.9), così gli archivi che non usano le novità restano leggibili dalle versioni precedenti.

**Verifiche fatte prima del piano** (SDK MacOSX27.0, Xcode 27):
- CryptoKit ha `MLKEM768`, `MLKEM1024`, `XWingMLKEM768X25519` e la suite HPKE `XWingMLKEM768X25519_SHA256_AES_GCM_256`, **da macOS 26**: il post-quantum non alza il sistema minimo;
- `COMPRESSION_LZRAVEN` e `COMPRESSION_LZMESH` esistono **solo da macOS 27** (API a buffer);
- la toolchain Rust (`cargo`) è installata: preflate-rs si può compilare, ma porta Rust nella build.

#### Ordine di lavoro

##### A. Misure su dati veri — ✅ fatto (09/11/2026)
- JPEG con brunsli su 650 foto vere (3,8 GB): **84,0%** dell'originale contro 98,3% di zstd -19, 622 ricompressi e tutti identici, 28 rifiutati; circa 16 MB/s per core ([BENCHMARK.md](BENCHMARK.md), «3.0, fase A»);
- stima dei flussi Deflate (`scripts/estimate-recompression.py`), LZMA2 dopo contro LZMA2 oggi: PNG **−33%** (915 MB), PDF **−21,5%**, documenti Office ed EPUB **−15,5%**; nessun audio non compresso tra i file veri;
- **decisione:** la fase E si fa, con PNG e PDF per primi; FLAC solo in fondo;
- brunsli in libxiz: legge gli XIZ 1.6 (decoder in C++17, opzione `XIZ_JPEG`, `xiz_has_jpeg()`); fixture `jpeg.xiz` e `password-jpeg.xiz`, 500 flussi manomessi senza abort con ASan e UBSan; verde su macOS (Debug e Release, `-Werror`), senza brunsli, e su Linux (gcc 14).

##### B. Destinatario post-quantum (XIZ 1.7) — ✅ fatto in Xipper (09/11/2026)
- stanza 6 (destinatario) e 7 (custode di una soglia) con X-Wing, ML-KEM-768 + X25519, di CryptoKit (da macOS 26): KEK = HKDF-SHA-256 del segreto X-Wing; spec [§17](XIZ_SPEC.md);
- **nessun bit di feature:** i lettori saltano i tipi di stanza che non conoscono, quindi un archivio con destinatari post-quantum accanto a password o chiavi X25519 si apre ancora con Xipper 2.2–2.7 e con libxiz usando quelle credenziali (provato con la 2.7.0); solo la parte post-quantum chiede la 3.0. `version_minor = 7`;
- chiavi `xizpq1…` (pubblica, 1216 byte) e `XIZ-SECRET-KEY-PQ-1-…` (seed di 32 byte): `xipper keygen --pq`, Portachiavi come le X25519 (Touch ID, export, import), riconosciute dal foglio «Accesso»;
- app: in Impostazioni › Chiavi «Nuova identità…» crea una chiave post-quantum (decisione 2: predefinita), con «Classica (X25519)» nel menu; le identità post-quantum hanno un'etichetta;
- test: chiavi, destinatari e custodi misti, descrizione pubblica, modifica in append, stanza manomesse;
- **age:** le chiavi `age1pq1…` di age 1.3 usano anch'esse X-Wing, ma con un'altra codifica (Bech32); importarle si può aggiungere quando c'è age per provare la compatibilità;
- ✅ libxiz apre anche le stanze X-Wing dalla 3.4 (mlkem-native, approvato il 15/11/2026);
- le firme restano Ed25519: ML-DSA può aspettare, perché le firme non soffrono del «registra ora».

##### C. Versioni di un XIZ come snapshot — ✅ fatto (10/11/2026)
- ogni segmento aggiunto è una versione, e la versione N è esattamente il file fino al footer di quel segmento: nessun cambio di formato (nota in [§11](XIZ_SPEC.md));
- `xipper versions a.xiz`: dimensione, file, firmatario e data quando è firmato, e con la password cosa è cambiato (+aggiunti ~cambiati −tolti);
- `--version N` per `extract`, `list`, `test` e `mount` (in sola lettura): la versione è un clone APFS del file tagliato a quella dimensione, istantaneo e senza spazio in più (copia dei byte su altri file system), rimosso alla fine;
- `xipper update [--dry-run] a.xiz cartella…`: aggiunge i file nuovi o cambiati (dimensione, ora, destinazione dei link) e toglie quelli spariti, in un'unica modifica; negli XIZ diventa una nuova versione e i contenuti già presenti non si riscrivono. Vale anche per ZIP, 7z e gli altri formati modificabili;
- app: sezione «Versioni» nell'inspector degli XIZ con «Apri» per ogni versione precedente (finestra in sola lettura: sfogliare, estrarre, montare) e «Aggiorna da una cartella…» con conferma dei conteggi;
- `--until DATA` non c'è: i segmenti non firmati non hanno una data; si può aggiungere usando l'ora delle firme.

##### D. Codec Apple LZRAVEN e LZMESH (XIZ 1.8) — ✅ fatto (10/11/2026)
- codec di frame 5 (LZRAVEN) e 6 (LZMESH) con il bit richiesto `apple` (bit 7), `version_minor = 8`: spec [§18](XIZ_SPEC.md);
- `--lzraven` e `--lzmesh` (solo su macOS 27); nell'app «Codec di Apple» in Impostazioni › Formati › XIZ, visibile solo su macOS 27: «Massimo» con LZRAVEN, gli altri livelli con LZMESH;
- misure su gcc (481 MB): LZRAVEN 98,3 MB contro 105,4 di LZMA2, verifica 1,6× più veloce; LZMESH 133 MB, sotto zstd 12 (136 MB) a una velocità vicina a zstd 3 ([BENCHMARK.md](BENCHMARK.md));
- Xipper 2.7 e libxiz fuori da macOS 27 rifiutano gli archivi con un errore chiaro; libxiz su macOS 27 li apre con il framework Compression (`xiz_has_apple_codecs()`);
- test: andata e ritorno per i due codec, cifratura e modifica, 300 flussi manomessi per codec (solo errori), dimensioni sbagliate.

##### E. Documenti, PNG e audio più piccoli (XIZ 1.9) — ✅ fatto per PNG, PDF e documenti (10/11/2026)
- preflate in C++ (Apache-2.0, `Vendor/preflate`, decisione 1) con un'interfaccia C di Xipper; codec di frame 7 con il bit richiesto `deflate` (bit 8), `version_minor = 9`: spec [§19](XIZ_SPEC.md);
- un file per frame: le parti fuori dai flussi, i dati dei flussi decompressi e i dati di ricostruzione, compressi con LZMA2 a «Massimo» e con zstd agli altri livelli. Flussi trovati nei PNG (IDAT), nei PDF (`stream` zlib) e negli ZIP (DOCX, XLSX, PPTX, ODF, EPUB);
- sui file veri: PNG **−31%**, PDF **−16,8%**, Office ed EPUB **−12,9%**, tutti ricostruiti identici, 10–28 MB/s per file ([BENCHMARK.md](BENCHMARK.md)); con meta-blocchi da 1 MiB preflate usa tutti i core ed è anche più efficace;
- scomposizione e ricostruzione nel helper isolato `xipper-decoder`; il writer ricostruisce e confronta ogni file, altrimenti frame normale (anche sotto il 3% di guadagno);
- `xipper create --documents`, «PNG, PDF e documenti più piccoli» in Impostazioni › Formati › XIZ;
- libxiz legge i frame 7 (opzione `XIZ_PREFLATE`, `xiz_has_preflate()`), con il fixture `docs.xiz` e 300 payload manomessi senza abort sotto ASan e UBSan; verde su macOS e Linux;
- **non fatto:** FLAC per WAV e AIFF (nessun audio non compresso tra i file veri: resta in fondo alla lista); i file iWork restano fuori (Snappy).

##### F. «Cambia formato» v2 con poco spazio libero — fatto, tranne il cancello (10/11/2026)
- ✅ **ZIP e 7z → XIZ a blocchi** (`Xipper.convertWithLittleSpace`, `xipper convert --to xiz --little-space`, interruttore «Converti con poco spazio libero» nel foglio «Cambia formato», proposto da solo quando lo spazio non basta per la conversione normale):
  - ogni blocco (fino a 4 GiB estratti, al massimo un terzo dello spazio libero) viene estratto in una cartella di lavoro e aggiunto al nuovo XIZ come segmento (§11), reso durevole con `F_FULLFSYNC`;
  - solo dopo, i byte del blocco nell'originale vengono liberati con `F_PUNCHHOLE` (blocchi interi; mai il blocco 0 né la coda con central directory o header 7z);
  - unità che si liberano insieme: una voce ZIP, una cartella 7z (solida o no), con i loro metadati macOS `._`;
  - alla fine: dati di recupero se richiesti, verifica completa (test, ogni file con dimensione e CRC), nome definitivo, originale eliminato.
- ✅ **registro e ripresa:** `<originale>.xipper-resume` (JSON, scritto con `F_FULLFSYNC` e rinomina) contiene il piano dei blocchi e un'impronta dell'originale (dispositivo, inode, dimensione, SHA-256 della coda). Quali blocchi sono fatti lo dice il nuovo archivio stesso: un segmento c'è tutto o non c'è. Si riprende rilanciando lo stesso comando, o con «Riprendi» nel banner che il browser mostra aprendo l'originale.
- ✅ **ritorno all'originale:** un errore prima che un blocco arrivi nel nuovo archivio cancella il nuovo archivio e il registro, e l'originale resta com'era. «Annulla conversione» (`--abandon`) è possibile solo finché non è stato liberato niente.
- ✅ **cloni e istantanee APFS:** rifiutati prima di iniziare, perché liberare quei blocchi non libererebbe spazio. I cloni si riconoscono dalla dimensione privata del file (`ATTR_CMNEXT_PRIVATESIZE`); le istantanee si leggono da `diskutil apfs listSnapshots`: contano quelle di Time Machine più recenti del file e tutte quelle senza data. Non c'è un ripiego su file numerati: si cancella l'istantanea o si usa la conversione normale.
- ✅ **corretto:** `volumeSpace` restituiva 0 byte liberi sulle immagini disco (Foundation non dà lo spazio «per uso importante»). Ora usa il valore più alto tra Foundation e `statfs`.
- ✅ **prove:**
  - `LowSpaceConversionTests`, 13 casi: ZIP, 7z non solido e solido; ripresa dopo ogni passo (blocco scritto, blocco liberato, verificato, rinominato); errore prima di liberare; archivi cifrati in entrambi i formati; rifiuto di cloni, formati non supportati e destinazioni diverse da XIZ;
  - `scripts/lowspace-crash.sh` su un volume APFS da 300 MB:
    - uno ZIP da 124 MB di dati non comprimibili, con 175 MB liberi: la conversione normale chiede 258 MB e viene rifiutata, quella a blocchi riesce;
    - 60 conversioni uccise con `kill -9` in momenti a caso (116 interruzioni) e rilanciate: tutte complete, con file identici e nessun originale rimasto;
    - trovato e corretto: il file temporaneo del primo segmento, rimasto da un'esecuzione uccisa, occupava spazio e faceva fallire la ripresa: ora viene rimosso quando la conversione riparte.
- **limiti:**
  - solo ZIP e 7z (un solo volume, senza hard link) verso XIZ senza gruppi di accesso né firma;
  - un file grande quanto lo spazio libero non si può convertire, perché ogni blocco viene estratto su disco;
  - la cronologia del nuovo archivio (`xipper versions`) mostra un passo per ogni blocco.
- **cancello, spostato alla 3.1 (decisione del 10/11/2026):** F esce nella 3.0 provata con `kill -9`. `kill -9` non perde ciò che il processo ha già passato al kernel, quindi verifica l'ordine di scritture, registro e rilasci, non un'interruzione di corrente. Per quella serve una VM macOS (Virtualization.framework) da spegnere di colpo molte volte, e serve scaricare l'immagine di macOS (IPSW, circa 18 GB).

##### G. Rilascio — ✅ (10/11/2026)
- ✅ versione 3.0.0, note utente (LEGGIMI, README), DMG self-signed, release su GitHub;
- ✅ 329 test automatici, libxiz verde, 60 conversioni con poco spazio interrotte con `kill -9`;
- da provare a mano dopo l'uscita: quelle rimaste dalla 2.7 (RAR e 7z grandi, JPEG, VoiceOver), più il foglio «Cambia formato» con poco spazio, il banner «Riprendi» e la sezione «Versioni».

#### Decisioni da prendere
1. ~~Rust o C++ per preflate~~: preflate in C++ (10/11/2026).
2. ~~Chiave post-quantum predefinita~~: sì, nell'app (09/11/2026); la CLI la crea con `--pq`.
3. ~~F nella 3.0~~: sì, provata con `kill -9`; la prova di interruzione di corrente in VM passa alla 3.1 (10/11/2026).

#### Fuori dalla 3.0
- **OpenZL** per CSV, Parquet e tabelle genomiche: formato e API ancora dichiarati instabili; si riguarda alla 3.1 (fatto nella 3.1 per CSV, TSV e BED);
- **FSKit** al posto del volume WebDAV: richiede un entitlement riservato e quindi un account Apple (vedi [FSKIT.md](FSKIT.md));
- ML-DSA per le firme, libbsc e kanzi per il testo (licenze da verificare).

### 3.1 — pubblicata il 12/11/2026 (v3.1.0): tabelle con OpenZL, archivi forensi letti da Xipper

Il forense è diventato il prodotto separato xipper-forensic (1.0.0 pubblicata l'11/11/2026, tag `forensic-v1.0.0`). La 3.1 di Xipper riprende quello che ne viene, più OpenZL.

- ✅ **branch `forensic` unito in `main`** (12/11/2026, avanti veloce): XIZ 1.10, firme con certificato (algoritmi 2 e 3), BearSSL in libxiz;
- ✅ **aggiornamenti solo dai tag `v*`** (12/11/2026): i rilasci `forensic-v*` dello stesso repository non vengono mai proposti a Xipper (la 3.0 li scartava già, per caso: «forensic-v1.0.0» risultava una pre-release della versione 0);
- ✅ **archivi forensi in Xipper** (12/11/2026): si aprono, si verificano e si estraggono come gli altri XIZ (provato da CLI: elenco, test, cronologia, estrazione identica); l'inspector ha la sezione in sola lettura **«Reperto forense»** (caso, reperto, SHA-256 della sorgente, settori illeggibili, passaggi di mano) e mostra il titolare del certificato nelle firme; nessuna funzione forense (`XizForensic.summary`);
- ✅ **tabelle con OpenZL, XIZ 1.11** (12/11/2026, [XIZ_SPEC.md §21](XIZ_SPEC.md)): OpenZL 0.3.0 (BSD, Meta) vendorizzato, solo il core C e il profilo CSV; i file CSV, TSV, BED e PSV vanno in pezzi da 16 MiB di righe intere, ognuno un frame OpenZL tenuto solo se più piccolo del codec normale. `xipper create --tables`, «Tabelle CSV più piccole» nelle Impostazioni, «Cambia formato». Su 66,8 MB di tabelle (3 pubbliche, 2 sintetiche): zstd 3 19,9 MB, LZMA2 13,3 MB, zstd 3 con tabelle 12,6 MB (1,4 s contro 2,6 s), LZMA2 con tabelle 11,8 MB (10,4 s); estrazione sotto 0,2 s. Anche in libxiz (`XIZ_OPENZL`, attivo di default) con un vettore di prova. Parquet resta fuori: OpenZL vuole Parquet non compresso e in codifica plain, mentre quasi tutti i file reali sono compressi;
- **prova di corrente per «Cambia formato» a poco spazio** (dalla 3.0, F; fatta nella 3.2, A): VM macOS con Virtualization.framework, spegnimenti improvvisi ripetuti durante `--little-space`; serve scaricare l'IPSW (circa 18 GB);
- da provare a mano: quelle rimaste dalla 3.0 (RAR e 7z grandi, JPEG, VoiceOver, foglio «Cambia formato» con poco spazio, banner «Riprendi», sezione «Versioni»); `xiz` portabile con OpenZL per Linux e Windows (compila con zig, mai eseguito su quei sistemi). Sezione «Reperto forense» e interruttore delle tabelle provati dal proprietario il 12/11/2026: regolari.

### 3.1.1 — pubblicata il 14/11/2026 (v3.1.1): correzione
- ✅ **«Cambia formato» con poco spazio riprende dopo un riavvio** (14/11/2026): la ripresa confrontava il numero di dispositivo del volume, che cambia a ogni riavvio; dopo un'interruzione di corrente l'originale, già in parte liberato, veniva rifiutato. Ora il volume si riconosce dal suo UUID. Trovato dalla prova di corrente in VM (3.2, A).

### Campagna di test completa (13/11/2026)
`scripts/full-test.sh` (`--quick` senza i passi lenti) esegue in fila tutte le suite e scrive `dist/test-campaign-DATA/RESULTS.md`: build release, tutti i test, le suite esaustive (`XIPPER_EXHAUSTIVE=1`: matrice XIZ di 64 combinazioni codec × ricompressione × password/firma × dati di recupero, ognuna creata, verificata, estratta, modificata e con la cronologia firmata controllata, più 24 danni riparati; 18 dialetti CSV/TSV/BED; 3000–6000 frame OpenZL alterati; archivi forensi con 10 passaggi di mano visti da Xipper), il fuzzing dei lettori, libxiz con AddressSanitizer e UBSan, libxiz che rilegge tutti gli archivi della matrice, l'interoperabilità con gli strumenti esterni, «Cambia formato» interrotto con `kill -9`, la validazione forense V01–V13, `xiz` portabile e, con Docker attivo, `xiz` eseguito su Linux. Ha già trovato un difetto: le modifiche di un archivio con tabelle non usavano OpenZL per i CSV aggiunti (corretto).

Prima esecuzione completa (13/11/2026, M3 Max, macOS 27.3): **11 passi su 11 superati**. 375 test; matrice esaustiva 64 + 24 casi, 18 dialetti, frame OpenZL alterati; fuzzing a 2000 mutazioni (30 test); libxiz con sanitizer 3/3; **82 archivi su 82 riletti da libxiz** identici; interop 61/61; 30 conversioni interrotte con `kill -9`; validazione forense 13/13; `xiz` compilato per 4 piattaforme ed **eseguito su Linux arm64** (Alpine in Docker) su un archivio con tabelle OpenZL e uno con tutte le ricompressioni. Resta senza prova `xiz` su Windows.

### 3.2 — pubblicata il 14/11/2026 (v3.2.0): firme post-quantum, modelli di IA, prove di corrente (proposta del 13/11/2026)
Tema: **chiudere le prove aperte e firme post-quantum**. Ordine proposto:

| Fase | Contenuto | Costo | Dipende da |
|---|---|---|---|
| **A. Prove che mancano** | VM macOS (Virtualization.framework) per la prova di corrente di «Cambia formato» a poco spazio, con IPSW da scaricare (circa 18 GB); `xiz` eseguito su Linux (Docker o VM) e su Windows (VM ARM); le prove a mano rimaste dalla 3.0 | medio | consenso al download dell'IPSW |
| **B. Firme ML-DSA (XIZ 1.12)** | firme post-quantum con ML-DSA-65 di CryptoKit (disponibile su macOS 26, niente codice esterno nell'app), da sole o ibride Ed25519 + ML-DSA come X-Wing per la cifratura; chiavi nel Portachiavi; Apple Archive firmati invariati | medio | decisione su libxiz (sotto) |
| **C. OpenZL oltre il CSV** | tabelle con dizionario addestrato per archivio (`zli train`: misurare il guadagno), array numerici binari e file a struttura fissa descritti con SDDL, JSON Lines; Parquet solo se non compresso | medio | misure su file veri |
| ~~**D. Integrazione continua**~~ | non interessa al proprietario (14/11/2026): la campagna si lancia a mano | — | — |
| **E. Rilascio** ✅ | campagna completa (14/11/2026: 11 passi superati, 391 test, 98 archivi riletti da libxiz, `xiz` eseguito su Linux; prova di corrente non ripetuta, VM cancellata, 20/20 il 14/11 sulla stessa versione di «Cambia formato»), note, DMG | basso | tutte |

Decisioni da prendere:
1. **libxiz e ML-DSA**: verificare le firme ML-DSA anche nel lettore indipendente richiede una implementazione in C (per esempio mldsa-native della PQ Code Package, Apache-2.0/MIT), oggi non approvata; senza, libxiz dirà «firma ML-DSA non verificata».
2. **Firma ibrida o solo ML-DSA**: ibrida (Ed25519 + ML-DSA) resta valida anche se ML-DSA si rivelasse debole, al prezzo di firme più grandi (una firma ML-DSA-65 è di 3309 byte, la chiave pubblica di 1952).
3. **Download dell'IPSW** (circa 18 GB) per la VM di prova.

#### A. Prove che mancano — in corso
- ✅ **prova di corrente** (14/11/2026): `scripts/vm/xipper-vm` (Virtualization.framework: scarica l'IPSW di Apple, installa macOS in una VM, la avvia e la spegne di colpo) e `scripts/vm/powercut.sh`. Nella VM (macOS 27.2.1, VM cancellata dopo la prova, il 14/11/2026: per rifarla `scripts/vm/xipper-vm url` e `install`, circa 25 GB da scaricare e il primo avvio da configurare a mano) «Cambia formato» con poco spazio converte uno ZIP di 1,5 GB e viene spenta a caso, un giro su tre due volte (la seconda mentre riprende). **Ha trovato un difetto:** dopo il riavvio il volume aveva un altro `st_dev` e la ripresa rifiutava l'originale («not the original this conversion started from»), lasciandolo a metà; 14 giri su 20 falliti. Corretto: il volume si riconosce dal suo UUID (i journal della 3.0 e 3.1, senza UUID, si affidano a inode, dimensione e impronta della coda), con due test nuovi. Dopo la correzione **20 giri su 20**. Il passo `powercut` è nella campagna completa. Limite: la VM perde ciò che il sistema ospite non aveva scritto, non la cache interna di un disco fisico;
- `xiz` su Windows: in attesa dell'ISO di Windows 11 ARM (la scarica il proprietario);
- prove a mano rimaste dalla 3.0.

#### B. Firme ibride post-quantum (XIZ 1.12) — fatta (14/11/2026)
- ✅ **algoritmo 4** ([XIZ_SPEC.md §22](XIZ_SPEC.md)): ogni segmento firmato insieme con Ed25519 e ML-DSA-65 (FIPS 204, contesto `XIZ112hybrid`), valido solo se lo sono entrambe le metà; il messaggio porta l'algoritmo e la chiave intera, quindi la metà Ed25519 non si può spacciare per una firma classica. Nessun bit obbligatorio, `version_minor = 12`. Scelte del proprietario del 14/11/2026: firma ibrida (non solo ML-DSA), libxiz con mldsa-native;
- ✅ **chiavi** `xizsigpq1…` / `XIZ-SIGNING-KEY-PQ-1-…` (seed Ed25519 e ML-DSA, 64 byte), mostrate come impronta `xizsigpq1:` + 128 bit; `xipper keygen --signing --pq`, Portachiavi, Impostazioni › Chiavi › «Nuova chiave di firma…» con post-quantum come scelta consigliata; inspector con «Post-quantum: Ed25519 + ML-DSA-65»; firma con CryptoKit (`MLDSA65`), niente codice esterno nell'app;
- ✅ **libxiz** verifica con mldsa-native 2.0.0 (Apache-2.0/ISC/MIT, C portabile, solo verifica, versione fissata con SHA-256): le firme di CryptoKit verificano, un bit cambiato in una delle due metà no; tre vettori nuovi (`signed-pq`, `-tampered`, `-unknown`);
- ✅ **algoritmi sconosciuti**: Xipper e libxiz ora mostrano «firmato con un algoritmo sconosciuto, non verificato» invece di «non firmato» (§13.5); corretta anche la verifica delle prove di appartenenza, che prendeva per non valide le firme con certificato;
- matrice esaustiva con il caso «password + firma ibrida» (80 casi), 9 test nuovi; xipper-forensic firma registro e report con la metà Ed25519 (formato della 1.0), i segmenti dell'archivio con la firma ibrida.

#### C. OpenZL oltre il CSV — fatta (14/11/2026)
Misurato prima su file veri (BERT tiny e mini in PyTorch, SmolLM2-135M in safetensors bfloat16, tabelle di Our World in Data e OurAirports, array `.npy` ricavati da esse):
- ✅ **modelli di IA** ([XIZ_SPEC.md §21](XIZ_SPEC.md)): i tensori di `.safetensors` e dei checkpoint PyTorch (`.pt`, `.pth`, `.bin`, `.ckpt`, anche ZIP64) in pezzi di valori interi fino a 16 MiB, ognuno con il grafo float di OpenZL (float32, bfloat16, float16), tenuto solo se più piccolo. Stesso codec 8 e stesso bit delle tabelle: **li legge già Xipper 3.1** e libxiz senza modifiche. Su 331 MB di modelli: zstd 268,6 MB, LZMA2 251,1 MB in 9,6 s, **zstd con modelli 231,9 MB in 0,6 s** (i checkpoint PyTorch veri hanno i data descriptor: i tensori si trovano dalla directory centrale, corretto prima del rilascio). `xipper create --models`, «Modelli di IA più piccoli», «Cambia formato», modifiche; 5 test, un vettore di libxiz, un modello nella matrice esaustiva;
- ✗ addestramento OpenZL dei CSV: −10/−13% ancora, ma 2–10 minuti per un file da 15 MB;
- ✗ array numerici `.npy`: non meglio di xz -9 (e il grafo float su dati tabellari è molto peggio);
- ✗ JSON Lines: OpenZL non ha un parser JSON;
- ✗ Parquet: OpenZL vuole Parquet non compresso, raro nei file veri.

Fuori dalla 3.2, in backlog: ISO 9660/UDF e DMG in lettura, MPEG-G, FSKit (account Apple), libbsc e kanzi (licenze).

### 3.3 — firme con valore legale (piano del 14/11/2026)
Tema scelto dal proprietario il 14/11/2026: Xipper diventa anche lo strumento per i documenti firmati italiani (`.p7m`, PDF firmati), che nessun archiviatore tratta, più le chiavi nel Secure Enclave e le prove rimaste. Base: [Studio firma elettronica qualificata](../reports/Studio%20firma%20elettronica%20qualificata.md), opzioni a, b, c, f. Decisioni del 14/11/2026: **verificare e creare `.p7m`** (non solo verificare); **Secure Enclave come opzione**, non come scelta predefinita (una chiave non esportabile si perde con il Mac).

| Fase | Contenuto | Dipende da | Costo |
|---|---|---|---|
| **A. Verifica** | `.p7m` (CAdES, anche annidati e con contenuto staccato), PDF firmati (PAdES), ASiC-S/E con CAdES: integrità, firmatario, data, catena del certificato al momento della firma, **qualificata o no** secondo l'elenco di fiducia UE (AgID per l'Italia, il codice c'è già in ForensicKit e va portato in XipperKit), marche temporali (CAdES-T). Nell'app un `.p7m` si apre come un archivio con dentro il documento originale; l'inspector mostra la firma; rapporto esportabile. `xipper sig verify` | — | alto |
| **B. Firma `.p7m`** | CAdES-BES con `signing-certificate-v2`, contenuto incluso, con un certificato del Portachiavi o una **smart card** (CNS e token, via CryptoTokenKit: PIN chiesto dal sistema); marca temporale facoltativa (CAdES-T) anche da TSA qualificata con account; controfirme e firme multiple. Nell'app «Firma digitalmente…» su un file, nella CLI `xipper sig sign`. Con una carta qualificata è una firma elettronica qualificata | A | alto |
| **C. Firma degli XIZ con certificato e Secure Enclave** | nell'app la firma XIZ con certificato o smart card (algoritmi 2 e 3, oggi solo in Forensic); chiavi di firma nel Secure Enclave come opzione di «Nuova chiave di firma…» (il formato va deciso: P-256 e ML-DSA-65 del Secure Enclave non sono Ed25519) | — | medio |
| **D. Prove** | interop con OpenSSL, DSS (lo strumento di validazione della Commissione UE) e file firmati veri; una smart card vera; una TSA qualificata con account; `xiz` su Windows; prove a mano rimaste | A, B, C | medio |
| **E. Rilascio** | campagna completa, manuale, note, DMG | tutte | basso |

#### A. Verifica — stato al 14/11/2026
- ✅ lettore ASN.1 BER/DER (lunghezze indefinite, OCTET STRING costruite), certificati X.509 (nomi, codice fiscale da SERIALNUMBER, uso della chiave, QCStatements, OCSP, CRL), CMS SignedData con RSA PKCS#1, RSA-PSS ed ECDSA, `signing-certificate-v2`, firme parallele;
- ✅ `.p7m` anche annidati («matrioska»), in base64 o PEM; PDF firmati (PAdES, con modifiche successive segnalate e marche temporali del documento); ASiC-S e ASiC-E con manifest (XAdES segnalato, non verificato);
- ✅ elenco di fiducia spostato da ForensicKit in XipperKit ed esteso alle autorità CA/QC con i qualificatori (QSCD, QCStatement): letto sull'elenco AgID vero (206 autorità qualificate); livelli QES, certificato qualificato, avanzata, firmatario non verificato, non valida;
- ✅ revoca: CRL nella firma sempre; OCSP e CRL in rete con il consenso; provata con un'autorità OpenSSL vera (CRL e responder OCSP locale);
- ✅ `xipper sig verify` (anche `--json`, `--online`), `xipper sig extract`; nell'app la finestra «Documento firmato» (`.p7m` e ASiC si aprono lì, «Verifica firma…» nel menu per i PDF), consenso ai controlli in rete chiesto la prima volta e in Impostazioni › Sicurezza;
- 11 test nuovi (401 in tutto); provato su un `.p7m` italiano vero (doppia firma ArubaPEC: QES, non revocate via OCSP; due correzioni: controllo della catena nostro quando macOS rifiuta un certificato vecchio, certificati delle autorità dell'elenco usati per la revoca); da fare: traduzioni, il manuale.

#### B. Firma `.p7m` — stato al 14/11/2026
- ✅ CAdES-BES (content-type, signing-time, message-digest, `signing-certificate-v2`, SHA-256, RSA PKCS#1 v1.5 o ECDSA P-256), contenuto incluso; CAdES-T con marca sulla firma (`signatureTimeStampToken`), da URL con utente e password o da una sorgente qualsiasi;
- ✅ firma parallela (un firmatario in più nello stesso `.p7m`, sul posto, certificati e CRL conservati) e a matrioska (`.p7m.p7m`); il file nuovo si scrive solo dopo che il nostro verificatore ha trovato intatte tutte le firme; una TSA che non risponde = nessuna firma;
- ✅ `xipper sig sign --certificate NOME [--parallel | --nested] [--timestamp URL [--tsa-user U]]`, `xipper sig certificates` (solo i certificati, nessuna chiave privata toccata);
- ✅ nell'app «Firma digitalmente…» (menu File) e «Aggiungi firma…» nella finestra «Documento firmato»: scelta del certificato (qualificati e con non ripudio prima), parallela o matrioska, marca temporale (URL e utente ricordati, password mai salvata);
- 3 test nuovi (405 in tutto): OpenSSL verifica i nostri `.p7m` RSA ed ECDSA, paralleli (anche su un `.p7m` di OpenSSL) e con marca; da fare: una smart card vera e una TSA qualificata (fase D).

#### C. Firma degli XIZ con certificato e Secure Enclave — stato al 14/11/2026
- ✅ **decisione del 14/11/2026**: chiave nel Secure Enclave **ibrida P-256 + ML-DSA-65**, entrambe fatte e tenute dal Secure Enclave: algoritmo 5, **XIZ 1.13** ([XIZ_SPEC.md §23](XIZ_SPEC.md)), contesto ML-DSA `XIZ113enclave`, chiave `xizsigse1…`; il Portachiavi tiene solo i blob utili a quel Secure Enclave (non si copia, si perde con il Mac);
- ✅ XipperKit: `XizEnclaveSigningKey`, `XizSigner(enclave:)`, `XizSigner(secretText:)` (qualsiasi chiave salvata), `XizKeychain.generateEnclaveSigningKey`; rifiutata per Apple Archive e per messaggi diversi dai segmenti; CryptoKit (macOS 27 beta) dà una firma ML-DSA vuota del Secure Enclave se il messaggio è `[UInt8]`: si passa `Data` e si controllano le lunghezze;
- ✅ libxiz verifica l'algoritmo 5 (BearSSL `br_ecdsa_i31_vrfy_raw` + mldsa-native), vettori `signed-se.xiz` e `signed-se-tampered.xiz`, `xiz history` lo mostra;
- ✅ CLI `xipper keygen --signing --secure-enclave (-o FILE | --keychain NOME)`, `--sign` accetta anche queste chiavi, `history` le indica;
- ✅ app: «Nuova chiave di firma…» › «Nel Secure Enclave (non copiabile)…» con avviso, etichetta «Secure Enclave», niente «Esporta»; i certificati di firma (Portachiavi e smart card, con non ripudio, validi) scelti come chiave predefinita o nel foglio XIZ firmano gli archivi (algoritmi 2 e 3); lo storico dice «Secure Enclave di un Mac»;
- 7 test nuovi (412 in tutto); da fare: provare in app la firma con un certificato vero (fase D).

#### E. Rilascio — avanzamento al 14/11/2026
- ✅ traduzioni delle stringhe nuove in 6 lingue (89 voci: documento firmato, firma, impostazioni, tooltip, chiavi nel Secure Enclave);
- ✅ manuale: capitolo 14 «Signed documents», chiavi nel Secure Enclave e certificati (capitolo 7), tabelle di firma e compatibilità (6), comandi `sig` e `keygen --secure-enclave` (10), impostazioni (12), novità della 3.3 nel README;
- ✅ **3.3.0 rilasciata il 14/11/2026** (decisione del proprietario: fase D saltata, resta da fare dopo il rilascio: smart card vera, TSA qualificata con account, DSS, `xiz` su Windows); campagna completa verde (412 test, matrice esaustiva, fuzzing, libxiz con 98 archivi riletti, 61 controlli di interop, 30 giri con 57 kill, validazione forense, `xiz` su Linux; prova di corrente saltata, VM eliminata).

#### D. Prove dopo il rilascio — avanzamento al 15/11/2026
Il proprietario non ha smart card, account TSA qualificato né DSS installato: fatte le prove gratuite che li sostituiscono.
- ✅ **FreeTSA** (RFC 3161 gratuita, non qualificata) da CLI: `.p7m` RSA ed ECDSA con marca, firma parallela con due marche, matrioska; OpenSSL verifica il CMS (`cms -verify`) e la marca sulla firma (`ts -verify` con la CA di FreeTSA);
- ✅ **app**: «Firma digitalmente…» con un certificato software del Portachiavi (CA di prova, non ripudio) e marca FreeTSA; il `.p7m` verifica con Xipper e OpenSSL;
- ✅ **DSS 6.5.1** (bundle demo della Commissione UE, Tomcat in locale su 127.0.0.1, servizio REST `validateSignature`): tutti i nostri `.p7m` riconosciuti come **CAdES-BASELINE-T** (matrioska: BASELINE-B, DSS valida il livello esterno), firma integra e valida (RSA e ECDSA, SHA-256), message-digest trovato e intatto, signing-certificate trovato, marca integra con impronta corretta; esito INDETERMINATE / NO_CERTIFICATE_CHAIN_FOUND solo perché la CA di prova non è nella lista UE (atteso);
- nota: con la chiave ECDSA importata il Portachiavi ha chiesto la password del login alla prima firma (con la RSA no, entrambe importate con `-A`); con una carta vera il sistema chiede comunque il PIN;
- resta: una smart card vera, una TSA qualificata con account, la firma XIZ con certificato provata a mano nell'app (la libreria è coperta dai test), `xiz` su Windows (serve l'ISO di Windows 11 ARM).

Limiti da dire chiaramente nell'app e nel manuale: Xipper verifica e firma tecnicamente, il valore legale di un caso concreto va valutato da un esperto; l'XML (XAdES) resta fuori salvo richiesta; revoca dei certificati: **in rete con il consenso** (decisione del 14/11/2026): Xipper chiede la prima volta (e nelle Impostazioni) se può contattare le autorità di certificazione per OCSP e CRL; senza consenso il rapporto dice «revoca non controllata»; i dati di revoca dentro il file (CAdES-XL, PAdES-LT) si usano sempre.

### 3.4 — interoperabilità e lacune aperte (piano del 15/11/2026)
Nessun codec nuovo. Ordine: A → B → C, poi D ed E quando ci sono VM e ISO. XIG resta fuori (versione a sé), come FLAC (niente audio non compresso tra i file veri) e MPEG-G.

| Fase | Contenuto | Serve | Stato |
|---|---|---|---|
| **A. libxiz e X-Wing** | il lettore indipendente apre le stanze 6 e 7 (destinatari e custodi post-quantum, §17) | mlkem-native (approvato il 15/11/2026) | ✅ |
| **B. Rifinire le firme 3.3** | firma XIZ con certificato provata a mano nell'app; firma di prova (in locale) su un `.p7m` vero; importazione delle chiavi `age1pq1…` di age 1.3 | — | ✅ |
| **C. ISO 9660/UDF e DMG in sola lettura** | dal backlog: ISO 9660 con libarchive, UDF e DMG con hdiutil (scelta del proprietario: ibrido) | — | ✅ |
| **D. «Cambia formato» v2** | journal, ripresa, rollback e `F_PUNCHHOLE` c'erano già dalla 3.0: resta togliere i limiti (tar come sorgente) | — (decisione del 16/11/2026: niente VM, solo `kill -9`) | ✅ |
| **E. `xiz` per Windows** | prova sotto Wine invece che su Windows 11 ARM | — (decisione del 16/11/2026: niente VM) | ✅ |

- ✅ **3.4.1 rilasciata il 16/11/2026** con le fasi D ed E (senza VM); campagna completa verde: 420 test, matrice esaustiva, fuzzing, libxiz, cross-read, interop, poco spazio (30 giri ZIP + 15 tar, 74 kill), validazione forense, `xiz` su Linux e su Windows sotto Wine; prova di corrente saltata.
- ✅ **3.4.0 rilasciata il 16/11/2026** con le fasi A, B e C (D ed E restano: servono la VM per la prova di corrente e l'ISO di Windows 11 ARM); campagna completa verde (418 test, matrice esaustiva, fuzzing, libxiz con 98 archivi riletti, interop, 30 giri con 52 kill, validazione forense, `xiz` su Linux; prova di corrente saltata, nessuna VM).

#### A. libxiz e X-Wing — ✅ fatto (15/11/2026)
- mlkem-native 2.0.0 (commit `d1b2fe7`, Apache-2.0/ISC/MIT) in `libxiz/third_party/mlkem-native`: solo `mlkem/` in C portabile, senza `native/` né assembly, senza incapsulamento né API casuali; SHA3-256 e SHAKE-256 dalla stessa libreria;
- X-Wing nel lettore: il seed si espande con SHAKE-256 (d ‖ z ‖ chiave X25519), decapsulazione ML-KEM-768 + X25519, combinatore SHA3-256 con l'etichetta in coda; confrontato byte per byte con `XWingMLKEM768X25519` di CryptoKit;
- API: `xiz_open_options.pq_identities` / `pq_identity_count` (in coda alla struttura); `xiz --identity` accetta `XIZ-SECRET-KEY-PQ-1-…`; `xiz info` nomina le stanze 6 e 7;
- corretto un controllo di `reader.c` che rifiutava l'archivio («serve una password») prima di guardare le stanze quando c'erano solo chiavi post-quantum;
- fixture `access-pq.xiz` (destinatario X-Wing e soglia 2 di 2 con un custode X-Wing e una password), chiavi di prova `identity-pq.key` e `custodian-pq.key`; 6 controlli nuovi in `run_fixtures.sh` (102 in tutto); test di sicurezza: nessun byte alterato del ciphertext o dell'id chiave, con il CRC del blocco ricalcolato, apre la stanza;
- verde con ASan e UBSan, con `-Werror` (corretto anche un valore di ritorno di OpenZL ignorato in `codec.c`), e su Linux arm64 (Alpine, build zig); la campagna prova ora le chiavi X-Wing anche su Linux.

#### B. Rifinire le firme 3.3 e chiavi age — ✅ fatto (15/11/2026)
- **firma XIZ con certificato nell'app** (certificato software di prova nel Portachiavi, scelto in Impostazioni › Chiavi): l'archivio creato dalla finestra Home è firmato con l'algoritmo del certificato; Xipper «OK», libxiz «signature valid» (RSA, 2 certificati); nota: lo storico mostra come nome quello di «Nome nelle firme», non il CN del certificato;
- **`.p7m` vero** (copia locale, poi cancellata, di un documento con firma qualificata annidata): firma parallela con marca FreeTSA e firma a matrioska; la firma qualificata originale resta integra e «QES» per Xipper, OpenSSL verifica il CMS, DSS dà alla firma originale lo stesso esito di prima (OUT_OF_BOUNDS_NOT_REVOKED, certificato scaduto) e riconosce la nostra come CAdES-BASELINE-T;
- **chiavi age** (studio sul codice di age 1.3.2 e su C2SP age.md): `age1pq1…` / `AGE-SECRET-KEY-PQ-1…` sono Bech32 della stessa chiave pubblica X-Wing (1216 byte) e dello stesso seed di 32 byte di CryptoKit; `age1…` / `AGE-SECRET-KEY-1…` sono X25519. Xipper le accetta come destinatari (`--to`, «Accesso») e come identità (`--identity`, «Importa…»), salvate poi in forma XIZ; anche `xiz` di libxiz legge le identità age. Solo le chiavi: gli archivi restano XIZ, i file `.age` non si aprono;
- test: vettori ufficiali (C2SP e testdata di age: una coppia post-quantum, due classiche), checksum alterato, maiuscole e minuscole miste, HRP sbagliato; fixture libxiz `age-pq.xiz` con la chiave di prova di age.

#### C. Immagini disco in sola lettura — ✅ fatto (16/11/2026)
Scelta del proprietario (16/11/2026): **ibrido**. libarchive non legge né UDF né i file system dei DMG (HFS+, APFS).
- **ISO 9660** (Joliet, Rock Ridge, zisofs) senza UDF: `archive_read_support_format_iso9660.c` dallo stesso libarchive 3.8.11 (stesso file del tag, SHA-256 nel manifest), letto dal lettore libarchive già usato per RAR, quindi **nel decoder isolato**;
- **UDF** (anche con il ponte ISO 9660, come le immagini di Windows e i DVD) e **immagini Apple** (`.dmg` UDIF, `.sparseimage`, `.cdr` grezzi con GPT/APM/HFS+/APFS): `MountedImageReader` le monta con `hdiutil attach -readonly -nobrowse -noautoopen -noautofsck -mountrandom` in una cartella temporanea, le legge come una cartella senza seguire i collegamenti, e le smonta (forzando se serve) togliendo le cartelle con `rmdir` soltanto; il file system lo analizza macOS, come al doppio clic;
- DMG cifrati: password con `-stdinpass`; senza password «password richiesta», password sbagliata riconosciuta dal messaggio di hdiutil (tradotto nella lingua del sistema: le 7 lingue dell'app);
- rilevamento dal contenuto (sequenza di riconoscimento dal settore 16, `koly`, `sprs`, `encrcdsa`/`cdsaencr`, firme dei dischi grezzi); formati `iso` e `dmg` in sola lettura; nomi delle cartelle di estrazione senza estensione; i DMG dentro altri archivi non vengono montati dall'estrazione ricorsiva;
- app: tipo documento «Disk image» (Viewer, rango Alternate: il doppio clic resta a macOS), «Estrai con Xipper» nei Servizi; le estensioni Quick Look e miniature non li gestiscono (sono sandboxed);
- trovato e aggirato: `FileManager.destinationOfSymbolicLink` va in errore fatale («Invalid posix errno 10000») su un collegamento di un volume UDF: si usa `readlink(2)`;
- 5 test (ISO 9660, UDF e ponte, DMG compresso e `.cdr`, DMG cifrato, file che non sono immagini) e prova nell'app; nessuna immagine resta montata;
- limite: ogni elenco o estrazione monta e smonta l'immagine (circa un secondo); un'immagine che macOS non sa montare non si apre.

#### D. «Cambia formato» con poco spazio dai tar — ✅ fatto (16/11/2026)
Journal, ripresa, ritorno all'originale e `F_PUNCHHOLE` c'erano già dalla 3.0 (2.x F, sopra); la v2 toglie il limite più frequente: **anche i tar non compressi** si convertono in XIZ con poco spazio. Decisione del proprietario: niente VM, solo prove con `kill -9`.
- un membro tar (header pax/GNU e dati) è un intervallo di byte che si libera da solo; un tar liberato in parte non si legge più dall'inizio (i blocchi liberati si leggono come zeri, cioè come la fine dell'archivio), quindi **il piano sta nel journal** (`sourceFormat`, `units`, `entries`: intervalli, nomi, dimensioni) e ogni blocco si legge membro per membro al suo offset (`TarRangesReader`), attraverso la stessa estrazione sicura;
- collegamenti simbolici, file vuoti e `._nome` viaggiano nel blocco di ciò che descrivono; cartelle create nel primo blocco; hard link e file speciali: conversione normale;
- **trovato e corretto:** i tar fatti con `tar -cf a.tar .` hanno nomi `./…`, il nuovo archivio no: la verifica finale non trovava i file e la cartella vuota non veniva creata. Ora il confronto toglie `./` (anche nei journal già scritti);
- test: `LowSpaceConversionTests` con il tar fra le sorgenti (conversione, ripresa dopo il rilascio), ripresa dopo ogni passo con nomi pax lunghi, e un tar di `/usr/bin/tar` con nomi `./`; `FORMAT=tar scripts/lowspace-crash.sh`: 30 giri su 30 con 40 `kill -9`, e i 10 giri ZIP di controllo;
- restano fuori: tar compressi (`.tar.gz`, `.tar.zst`…: uno stream si legge solo dall'inizio), volumi ZIP e 7z, gruppi di accesso e firma sul nuovo archivio; la prova di corrente in VM non è stata rifatta per i tar.

#### E. `xiz` per Windows sotto Wine — ✅ fatto (16/11/2026)
Decisione del proprietario: niente VM Windows. `xiz.exe` x86_64 (zig) gira sotto **Wine 10.0** in un container `debian:trixie` amd64 (emulato), con Wine dai repository Debian; solo `libxiz/tests` montato in sola lettura. `scripts/windows-wine.sh` e passo `windows` della campagna (dopo `linux`).
- **114 controlli su 114**: le 103 fixture di `run_fixtures.sh` (con `XIZ_WINDOWS=1`: alberi confrontati su percorso, tipo, mtime, SHA-256 e sola lettura, link simbolici saltati) e 11 propri di Windows (nomi e password non ASCII, cartelle non ASCII in `create`, archivi di `xiz.exe` riletti dal `xiz` di Linux, sola lettura e mtime registrati, `--add Z:\…`, file di chiavi con CRLF, stdout di testo e `cat` binario);
- **4 difetti veri corretti** (prima esecuzione: 87 ok, 16 falliti):
  - `append` e `scrub --repair` fallivano sempre («cannot open … for writing»): il lettore apriva l'archivio senza `FILE_SHARE_WRITE` (`io.c`);
  - `create` registrava mtime 0 (1970), perdeva la sola lettura e seguiva l'ordine della cartella: ora metadati da `GetFileAttributesExW` e nomi ordinati come su POSIX (`writer.c`);
  - argomenti, password da variabile d'ambiente e percorsi dei file di chiavi non ASCII rovinati dalla code page ANSI: ora `CommandLineToArgvW` → UTF-8, `_wgetenv`, `_wfopen`, console in UTF-8 (`xiz.c`); una password «pässwörd» scritta da `xiz.exe` si apre con il `xiz` di macOS;
  - `append --add C:\dir\file`: i due punti dell'unità presi per il separatore FILE:PATH (`xiz.c`);
- macOS: `ctest` 3/3, `-Werror` pulito anche nella build incrociata;
- limiti: Wine non è Windows (niente NTFS, ACL, flussi alternativi, nomi riservati e maiuscole/minuscole; i link simbolici Wine finge di crearli; output su pipe, non console); `--password-stdin` legge ancora nella code page ANSI; la build aarch64 compila ma sotto Wine arm64 non parte.

### 3.5 — password più robuste e XIZ 1.14 (piano del 16/11/2026)
- ✅ **3.5.1 rilasciata il 16/11/2026** con la fase B ridotta; campagna verde: 430 test (dopo la correzione di una corsa nei test: le suite che cambiano `XizCredentials.shared` ora girano una alla volta, tratto `.sharedCredentials`), matrice esaustiva, fuzzing, libxiz, interop, poco spazio, forense, `xiz` su Linux e Windows sotto Wine; prova di corrente saltata.
- ✅ **3.5.0 rilasciata il 16/11/2026** con le fasi A e C; campagna completa verde: 427 test, matrice esaustiva, fuzzing, libxiz con 98 archivi riletti (anche i 1.14 cifrati), interop, 45 giri di poco spazio con 70 kill, validazione forense, `xiz` su Linux e su Windows sotto Wine (127 controlli); prova di corrente saltata.

Dallo studio [STUDIO_XIZ_ATTACCHI.md](STUDIO_XIZ_ATTACCHI.md): chi ha l'archivio attacca offline, quindi conta l'entropia del segreto più del costo di Argon2id. Il proprietario ha scelto le fasi A e C.

| Fase | Contenuto | Stato |
|---|---|---|
| **A. Password migliori** | stima con zxcvbn, frasi Diceware, conferma sotto 45 bit | ✅ |
| **C. XIZ 1.14** | key commitment, password in NFC, password con file chiave | ✅ |
| **B. Profili KDF (ridotta)** | profilo Forte, avviso sui parametri deboli, «Cifra di nuovo» / `xipper rekey` | ✅ 3.5.1 |
| D, E dello studio | destinatario Secure Enclave, avviso di rollback | non scelte (D: meglio il file chiave nel Portachiavi) |

#### A. Password migliori — ✅ (16/11/2026)
- **zxcvbn-c 2.7** (MIT, approvato il 16/11/2026) compilato nell'app con il suo dizionario (inglese: Wikipedia, password comuni, nomi, cognomi, film; rigenerabile con `scripts/make-zxcvbn-dict.sh`). `PasswordStrength` stima i bit della forma NFC e di quella senza accenti e tiene la più debole («pässwörd» non conta come forte). Tempo mostrato: contro 1000 GPU a 500 tentativi al secondo ciascuna, su un XIZ con Argon2id standard;
- **frasi Diceware** (`Passphrase`): lista grande dell'EFF (CC BY 3.0 US) e lista italiana di Tarin Gamberini v4 (GPL-3.0+, file di dati separato, mai compilato: decisione del 16/11/2026), 7776 parole ciascuna, 6 parole = 77 bit, generatore sicuro del sistema;
- **app:** «Robustezza» con zxcvbn e il tempo stimato; «Genera password sicura» propone frase italiana, inglese o caratteri casuali; sotto 45 bit, «Password debole» chiede conferma (non con il file chiave);
- **CLI:** una nuova password debole viene rifiutata senza `--weak-password-ok`; `xipper passphrase [--words N] [--lang it|en]`, `xipper passphrase --strength`.

#### C. XIZ 1.14 — ✅ (16/11/2026)
Spec in [XIZ_SPEC.md §24](XIZ_SPEC.md).
- **key commitment** (stanza 9): HKDF della chiave del file o di ogni chiave di gruppo; ogni archivio cifrato è 1.14. Un lettore 1.14 rifiuta chiavi che non corrispondono (archivio costruito per mostrare contenuti diversi a destinatari diversi) e gli archivi 1.14 senza stanza; i lettori fino alla 3.4 aprono gli archivi nuovi come prima;
- **password in NFC** prima di Argon2id; in lettura si prova anche la forma NFC. **Trovato e corretto:** la cache di Argon2id in lettura usava la password come chiave di un dizionario Swift, che considera uguali NFC e NFD, quindi la seconda forma riusava la chiave della prima;
- **password con file chiave** (stanza 8): KEK = HKDF(Argon2id(password) ‖ fattore); `XizFactor` (`XIZ-FACTOR-1-…`, file `.xizfactor` 0600); `xipper factor -o`, `--factor`; nell'app «Richiedi anche un file chiave» (salvataggio del file dove sceglie l'utente) e «Scegli il file chiave…» in apertura; senza il file l'errore dice che manca il file, non «password errata»;
- test: `XizKeyHardeningTests` (commitment alterato o tolto, due destinatari con chiavi diverse, NFC/NFD anche nei gruppi, fattore giusto/sbagliato/mancante, stime, frasi, liste uguali a quelle dell'app);
- **libxiz**: controlla il commitment (anche su ogni chiave di ogni bundle, in tempo costante), apre la stanza 8 con `--factor` (errore `XIZ_E_FACTOR_REQUIRED`, codice 3), `xiz info` nomina le stanze 8 e 9; fixture `password-114.xiz`, `factor.xiz` (116 controlli), `security.c` con commitment alterato, spostato, contato male e tolto (109 controlli); verde con ASan/UBSan, `-Werror`, su Linux e su Windows sotto Wine. Niente normalizzazione Unicode in C: libxiz usa i byte della password così come arrivano. Lo scrittore di libxiz non scrive ancora il commitment (i suoi archivi restano 1.0, validi).

#### B. Profili KDF, versione ridotta — ✅ (16/11/2026, 3.5.1)
Scelta del proprietario: solo le parti utili, senza calibrazione automatica né profilo «lungo termine» (2–3 bit in più non valgono la complessità).
- **profilo Forte** (Argon2id 1 GiB, t=4, p=4; circa 1 s per tentativo, ~2,5 bit in più): `CreateOptions.xizKDFProfile`, `xipper create --kdf strong`, nell'app «Protezione più lenta da forzare» nel foglio della password XIZ; offerto solo su Mac con almeno 8 GB. Il predefinito resta Standard (256 MiB, t=3). Tutte le stanze password di un archivio usano gli stessi parametri (era già così);
- **parametri deboli**: sotto 64 MiB o sotto 64 MiB × 3 passaggi (altri writer, vecchie impostazioni di test). `XizArchiveInfo.passwordKDFs` / `weakKDF` dalle parti pubbliche; `xipper test` avvisa su stderr, l'app mostra un avviso arancione nel browser;
- **rekey sul posto** (`Xipper.xizRekey`, `xipper rekey [--new-password] [--kdf strong]`, pulsante «Cifra di nuovo»): riscrive solo le stanze password (tipi 1, 2, 5 con password, 8 con il file chiave) che la password apre, con nuovo sale, nuovi parametri e volendo una nuova password. Stessa lunghezza, quindi blocco chiavi e resto dell'archivio invariati; le firme non coprono il blocco chiavi; il recovery record viene ricostruito. Prima di scrivere: verifica che il nuovo blocco apra le stesse chiavi. Durante la scrittura una copia del blocco vecchio sta in `archivio.xiz.keys-backup`; se il processo si interrompe, il rekey successivo la rimette a posto quando il blocco su disco non torna;
- test: `rekeyInPlace`, `rekeyAccessArchives`, `interruptedRekeyIsRecovered`; un archivio di libxiz con Argon2id minimo, dopo il rekey, si rilegge con libxiz.

### 3.6 — post-quantum, fase 0 (piano dell'11/12/2026, studio [STUDIO_XIZ_POSTQUANTUM.md](STUDIO_XIZ_POSTQUANTUM.md))
Nessun cambio di formato; spec §25 (informativa).
- ✅ **stato post-quantum** (anello debole: chiavi X25519, gruppi k-di-n con k custodi X25519; firme classiche e post-quantum; firme Ed25519 con la metà classica di una chiave ibrida) in XipperKit (`XizPQReport`) e libxiz (`xiz_pq_status`); si vede nell'inspector, in `xipper info [--json]`, `xiz info`, `xipper history`, nelle proprietà dell'app Windows;
- ✅ **avvisi del writer**: foglio Accesso e `xipper create` avvisano delle chiavi X25519; «Solo post-quantum» / `--require-pq` le rifiuta;
- ✅ **Xipper Forensic**: nuove chiavi ibride; avviso quando si firma con Ed25519 o con un certificato da solo;
- ✅ **Xipper Forensic 1.1** (11/12/2026): chiavi di livello alto (Ed25519 + ML-DSA-87) e nel Secure Enclave (P-256 + ML-DSA-65/87) nelle impostazioni e con `--sign`; registro del caso, report e ricevute firmati con la chiave intera (`xizsigpq1…`, `xizsigc1…`, `xizsigse1…`; prima solo la metà Ed25519), i registri 1.0 si verificano ancora; test `postQuantumKeysSignTheLogWhole`, `forensicHighLevelAndEnclave`;
- ✅ app Windows: «Nuova identità» era già X-Wing per impostazione predefinita;
- poi: 3.7 = XIZ 1.15 (fasi 1 e 2: ML-KEM-1024 + X25519, firma composita), 3.8 = rinnovo delle marche temporali.

### 3.7 — post-quantum, fasi 1 e 2: XIZ 1.15 (11/12/2026, spec §26)
- ✅ **destinatari e custodi KEM** (stanze 10 e 11, registro dei kem): kem 2 = ML-KEM-1024 + X25519, livello NIST 5. Chiavi `xizkem1…` / `XIZ-SECRET-KEY-KEM-1-…`; `xipper keygen --pq --level 5`, Impostazioni › Chiavi «Post-quantum, livello alto»; kem sconosciuto saltato e indicato («aggiorna Xipper»), `ct_length` sbagliato rifiuta la sola stanza;
- ✅ **firma composita** (algoritmo 6, registro dei componenti): Ed25519 + ML-DSA-87 (`xizsigc1…`), valida solo se tutti i componenti lo sono e almeno uno è post-quantum; la metà Ed25519 usata da sola è segnalata come per le chiavi ibride;
- ✅ **libxiz**: legge e scrive kem 2 (mlkem-native a 1024), verifica l'algoritmo 6 (mldsa-native a 87, solo verifica), `xiz info` / `xiz history` nominano stanze e componenti;
- ✅ **Windows**: «Livello alto» in «Nuova chiave», `/keygen NOME /pq-high`, destinatari, custodi e credenziali kem 2, componenti delle firme;
- ✅ firma composita con chiavi che non escono dal dispositivo (11/12/2026): certificato o smart card + ML-DSA-65/87 (componenti 2/3 + 16/17: `xipper create --certificate NOME --sign CHIAVE`, nell'app «Insieme al certificato firma anche», xipper-forensic `--certificate` + `--sign`) e Secure Enclave di livello alto, P-256 + ML-DSA-87 (componenti 4 + 17, `keygen --signing --secure-enclave --level 5`, nell'app «Nel Secure Enclave, livello alto»); libxiz riporta il certificato del componente, Windows ne mostra l'impronta; vettori `signed-cert-c`, `signed-cert-c-tampered`, `signed-se-c`;
- decisione (11/12/2026): libxiz e l'app Windows **non firmano**, verificano soltanto; si firma con Xipper su Mac (anche con smart card, Secure Enclave e chiavi post-quantum);
- ✅ traduzioni: una stringa non ancora tradotta in una lingua mostra l'inglese (stato «needs_review»), mai l'italiano; `translations.py` scrive comunque la lingua e segnala le voci in inglese; tedesco, giapponese e cinese completi;
- ✅ francese e spagnolo completi (88 stringhe dei documenti firmati e delle chiavi mancavano, per cui `translations.py` non scriveva le due lingue); poi completati anche tedesco, giapponese e cinese (nessuna voce in italiano o da rivedere, verificato il 12/12/2026);
- ✅ **kem 3** (11/12/2026): identità nel Secure Enclave, ML-KEM-1024 + ECDH P-256, entrambe le chiavi segrete nel Secure Enclave (X25519 non c'è, P-256 sì); combinatore come il kem 2 con etichetta `XIZ115-1024-P256`; chi scrive può essere chiunque (Xipper, libxiz con mlkem-native e BearSSL, app Windows), apre solo quel Mac. `xipper keygen --secure-enclave`, nell'app «Nel Secure Enclave, livello alto»; `xiz create --to CHIAVE` (destinatari a chiave pubblica anche da libxiz: chiude il buco del test libxiz → Xipper); test `XizKEM3Tests`, `test_kem3_writer`, fixture `kem3.pub`, Wine `kem3-create`;
- da fare: prova a mano con una smart card vera; revisione esterna umana dei combinatori del kem 2 e del kem 3 prima di congelare la 1.15. Pronto il dossier per i revisori ([KEM_REVIEW.md](KEM_REVIEW.md), 12/12/2026): costruzioni, scostamenti dalle bozze CFRG, domande, vettori di prova fissi (`libxiz/tests/fixtures/kem-vectors.json`, verificati da libxiz e da CryptoKit); manca la scelta del revisore e l'invio.
- ✅ **revisione indipendente del kem 2** (11/12/2026, [REVISIONE_KEM2.md](REVISIONE_KEM2.md)): combinatore, seme, KEK, AAD e interoperabilità a posto. Corretti: X25519 con risultato tutto zero (ora rifiutato anche da libxiz, come da CryptoKit), KEK non azzerate, testi chiave non canonici; spec §26.1 precisata, vettore di prova fisso. Poi chiusi anche i punti aperti: stesso controllo per X-Wing, `public_key_length` nella API di libxiz, segreti temporanei azzerati in Swift, fuzzer con identità KEM.

### 3.8 — pubblicata il 12/12/2026 (v3.8.0): rinnovo delle marche temporali, ZIP rigoroso (ZipDiff)
Decisione del proprietario (12/12/2026): **solo il file accanto** all'archivio, nessuna modifica al formato XIZ (fase A dello [studio post-quantum §5.3](STUDIO_XIZ_POSTQUANTUM.md); la fase B nei segmenti di custodia forensi non si fa).
- ✅ **evidence record RFC 4998** in `nome.xiz.ers` (spec §27, informativa): marca iniziale, rinnovo della marca (stesso hash) e rinnovo dell'albero con un hash più forte (SHA-384/512, nuova catena); scelte dei byte come Bouncy Castle dove la RFC non le fissa; per un XIZ il registro copre l'archivio fino a un segmento, quindi resta valido dopo le modifiche e dice quante versioni copre; funziona anche con qualsiasi altro file;
- ✅ verifica: catene, legame tra catene, certificato di ogni autorità valido alla marca successiva e l'ultimo adesso; data entro cui rinnovare;
- ✅ `xipper ers stamp | renew | verify [--json]` (`--timestamp`, `--tsa-user`, `--digest`); richieste RFC 3161 anche con SHA-384 e SHA-512;
- ✅ app: sezione **«Prova d'esistenza»** nell'inspector («Marca ora», «Rinnova», scadenza), con l'autorità di Impostazioni › Chiavi; tradotta in tutte le lingue;
- ✅ test: `EvidenceRecordTests` (autorità locale con OpenSSL: marca, manomissione dell'archivio e del token, append, rinnovi SHA-256 e SHA-512, scadenza, file qualsiasi, DER, CLI);
- da fare: verifica incrociata con Bouncy Castle (`bcpkix`, da scaricare: serve l'approvazione); libxiz e l'app Windows non leggono i `.ers` (fuori dal formato); prova in app con un'autorità vera.

### xipper-forensic (prodotto separato, dalla 3.1 prevista in origine)

**Decisione del 10/11/2026:** il forense è un **prodotto derivato e separato, `xipper-forensic`**, che fa parte della famiglia Xipper. Ha una sua app con un'interfaccia pensata solo per questo lavoro: caso, dispositivo, acquisizione, verifica e catena di custodia, non il browser di archivi. Condivide con Xipper XipperKit e il formato XIZ; l'app Xipper resta un archiviatore e non mostra funzioni forensi.

Studio del prodotto, dell'interfaccia e delle funzioni in [XIPPER_FORENSIC.md](XIPPER_FORENSIC.md) (branch `forensic`): decisioni D1–D8 prese, prova dell'helper root riuscita, **P1 fatta** (XIZ 1.10, profilo forense, [XIZ_SPEC.md §20](XIZ_SPEC.md), con `xipper-forensic` e libxiz), **P2 fatta** (ForensicKit: cartella del caso con registro firmato, acquisizione logica con inventario firmato, report JSON firmato), **P3 fatta** (app «Xipper Forensic» con procedura guidata e report PDF firmato), **P4 fatta** (dischi e partizioni con l'helper, settori illeggibili, blocco del montaggio), **P5 fatta** (firma con certificato, marche qualificate, E01, consegna), **P6** (rilascio 1.0 con `xiz` per Linux, Windows e macOS e documento di validazione). Analisi e progetto in [FORENSE_3.1.md](FORENSE_3.1.md): acquisizione di dischi e volumi da `/dev/rdiskN` in un XIZ verificabile, firmato e datato, con catena di custodia come segmenti firmati in coda. Lacune principali da colmare:
- metadati forensi: record del caso e del dispositivo, log di acquisizione, mappa dei settori illeggibili, hash della sorgente (MD5, SHA-1, SHA-256) firmati;
- identità di chi firma: oggi Ed25519 con un'etichetta libera; servono certificati X.509 o smart card e una TSA qualificata;
- verifica crittografica delle letture a offset casuali: tabella SHA-256 dei frame con radice Merkle.

Gli aspetti legali vanno fatti verificare a un esperto prima di qualsiasi uso.

### Aperti, senza versione
- licenze da verificare prima di qualsiasi uso: lzav, kanzi, libbsc, lzham, bzip3 (forse LGPL), packJPG (forse LGPL), libjxl, libFLAC, WavPack.

### Da non fare
Creare RAR, ZPAQ, ARC o PEA; autoestraenti (SFX); recupero password a forza bruta; cancellazione sicura su SSD; codec neurali, troppo lenti (pochi KB/s). Le ragioni sono nello studio.

---

## XIG: profilo genomico nativo di XIZ

- ✅ **decisione** (23/10/2026): opzione (b) dello studio genomico, con il rischio brevettuale accettato dal proprietario; disegno in [XIG_DESIGN.md](XIG_DESIGN.md);
- X1 prototipo Swift e benchmark B3 (soglia: ≥5% meno di CRAM 3.1 normal); X2 spec XIZ 1.3; X3 Xipper completo; X4 libxiz in C con plugin htslib; X5 lettori Java e Python;
- ✅ **decisioni** (23/10/2026, [XIG_DESIGN.md §11](XIG_DESIGN.md)): estensione `.xig` per gli archivi genomici e `.xiz` per gli altri; Java puro (codec di htsjdk), Python puro con binding nativo solo per i codec; FASTQ in backlog; slice 10k e span 10 provvisori; mate collegati se cadono nella stessa slice, come CRAM 3.0;
- primo benchmark sul BAM reale (chr20, 6,6 M letture, senza riferimento): XIG 106,6 MB contro CRAM 3.1 normal 106,7 MB e archive 91,7 MB, con lo scrittore di prova in Java; mancano le misure con riferimento e i mate collegati;
- lettore XIG per IGV, in una sessione separata (branch `xig` di un fork locale, non pubblicato): **fermo** su richiesta del proprietario.
- **tutta la parte genomica è ferma** (decisione del 12/12/2026): prima di riprenderla serve uno studio approfondito.

---

## Formati in sola lettura

- ✅ **RAR/RAR5** in sola lettura (23/10/2026, anticipato dalla 3.0), con i lettori di libarchive (BSD-2) e l'estrazione sicura di Xipper, volumi multipli compresi; RAR5 cifrati dalla 2.1.

## Backlog (senza data)

Decisione del 23/10/2026: questi formati escono dalla 3.0 e restano in backlog, senza versione né data.

- ~~**ISO 9660/UDF** e **DMG** non cifrati~~: fatti nella 3.4 (fase C), anche i DMG cifrati;
- **MPEG-G** in sola lettura, fase 1 (rischio brevettuale accettato dal titolare il 23/10/2026): riconoscimento, info, verifica ed esportazione in SAM/BAM/FASTQ/CRAM estendendo Genie. Studio tecnico in [MPEGG_STUDY.md](MPEGG_STUDY.md), stima 35–50 giorni-persona; decisioni aperte nella §7 dello studio.

---

## Principi che valgono per ogni versione

- Nessuna dipendenza esterna a runtime: i codec restano compilati dentro l'app.
- L'estrazione sicura è condivisa da tutti i formati e da FSKit; ogni nuovo lettore entra nel fuzzing.
- Ogni funzione arriva con test automatici; quello che si può provare solo a mano viene annotato in FASE2.md.
