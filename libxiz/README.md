# libxiz

Implementazione indipendente in C99 del formato **XIZ** di Xipper (lettura fino alla 1.15; scrittura 1.0, 1.14 per gli archivi cifrati, 1.15 con destinatari KEM, 1.3 con gruppi e destinatari), scritta a partire dalla
specifica pubblica [`docs/XIZ_SPEC.md`](../docs/XIZ_SPEC.md) e non dal codice Swift. Serve a
leggere, verificare ed estrarre archivi XIZ su macOS, Linux e Windows, e come seconda
implementazione per la riproducibilità forense (`docs/FORENSE_3.1.md`). Licenza MIT, come Xipper.

Dove spec e riferimento Swift non coincidono, o la spec è ambigua, è annotato in
[`SPEC_NOTES.md`](SPEC_NOTES.md).

## Stato

| Area | Stato |
|---|---|
| Superblock, footer, catalogo TLV, campi critici/non critici (§3–§7) | completo |
| Segmenti aggiunti e recupero da append interrotto (§11) | completo |
| Frame store / zstd / dizionari zstd (§4, §12) | completo |
| LZMA2 e ARM64 + LZMA2 (§14) | completo |
| Cifratura con password: Argon2id, AES-256-GCM, HKDF, catalogo STREAM (§6) | completo |
| Limiti e controlli anti-bomba (§5, §7, §8) | completo |
| Verifica (CRC-32C, SHA-256 / HMAC), lettura di una voce, estrazione sicura | completo |
| 1.3: directory, gruppi di accesso, destinatari password e X25519, soglie k-di-n (Shamir) | completo (lettura) |
| 1.3: voci cancellabili e slot azzerati (§13.7) | completo (lettura) |
| 1.3: firme Ed25519 dei segmenti e catena (§13.5) | verifica completa |
| 1.3: alberi Merkle, prove `xiz-proof-1` (§13.6) | verifica completa |
| Marca temporale RFC 3161 | rilevata, **non** verificata |
| Beta 0.1 (§9) | dietro `XIZ_OPEN_ALLOW_BETA`, senza fixture |
| Scrittura: zstd, frame da 4 MiB compressi in parallelo (`threads`), deduplica per file, password con commitment delle chiavi (XIZ 1.14, stanza 9), avanzamento e annullamento (`progress`) | completo |
| Scrittura: segmenti aggiunti (aggiunte, rimozioni, cartelle) su archivi 1.0–1.2/1.4 | completo |
| Scrittura 1.3: gruppi di accesso, destinatari password / X25519 / X-Wing / password con fattore, custodi k-di-n (stanza 2–9), cataloghi di gruppo, foglie di Merkle e directory (§13, §17, §24); chiavi pubbliche (`xiz_parse_public_key`), nuove identità e fattori (`xiz_generate_identity`, `xiz_generate_factor`) | completo (archivi nuovi; letti da Xipper per Mac) |
| Append su archivi 1.3 con le chiavi di tutti i gruppi (§13.4): cataloghi e foglie riscritti, prove delle voci esistenti conservate | completo (non firmati, cancellabili né forensi) |
| Scrittura di firme, slot cancellabili, dizionari, LZMA2 | non prevista |
| 1.5: recovery record (§15): verifica, riparazione in place, aggiunta e rimozione, senza password | completo (un thread, NEON su AArch64) |
| 1.6: frame JPEG ricompressi con brunsli (§16) | lettura completa (decoder in C++, opzione `XIZ_JPEG`) |
| 1.7: destinatari e custodi post-quantum X-Wing (§17) | lettura completa: ML-KEM-768 di mlkem-native + X25519, `--identity` con `XIZ-SECRET-KEY-PQ-1-…` |
| 1.8: frame LZRAVEN e LZMESH (§18) | lettura su macOS 27 (framework Compression), rifiutati altrove |
| 1.9: documenti con i flussi Deflate ricompressi (§19) | lettura completa (preflate in C++, opzione `XIZ_PREFLATE`) |
| 1.11: tabelle delimitate e pesi di modelli in frame OpenZL (§21) | lettura completa (opzione `XIZ_OPENZL`) |
| 1.12: firme ibride Ed25519 + ML-DSA-65 (§22) | verifica completa |
| 1.13: firme Secure Enclave, P-256 + ML-DSA-65 (§23) | verifica completa (algoritmo 5) |
| 1.14: commitment delle chiavi (stanza 9), password con secondo fattore (stanza 8) (§24) | lettura completa: ogni chiave aperta è confrontata col commitment, un archivio ≥ 1.14 senza commitment è rifiutato; `--factor` con `XIZ-FACTOR-1-…`. Password NFC: vedi Limiti noti |
| 1.15: destinatari e custodi KEM (stanze 10 e 11, kem 2 = ML-KEM-1024 + X25519, kem 3 = ML-KEM-1024 + P-256 nel Secure Enclave di un Mac), firme composite (algoritmo 6) (§26) | lettura e scrittura KEM: `--identity` con `XIZ-SECRET-KEY-KEM-1-…`, `XIZ_RECIPIENT_KEM` (con `public_key_length`, che il writer controlla per ogni tipo di chiave), `xiz_generate_identity(2, …)`; scrittura verso chiavi kem 3 (1634 byte; ECDH P-256 con BearSSL), che solo quel Mac apre; `xiz create --to CHIAVE` (testo o file chiave) per destinatari a chiave pubblica; kem sconosciuto saltato e indicato, `ct_length` sbagliato rifiuta la stanza. Firme composite: verifica di Ed25519, ECDSA/RSA + X.509, P-256, ML-DSA-65, ML-DSA-87; componenti sconosciuti riportati (`unknown_components`) |
| 1.10: profilo forense (§20): directory v3, blocchi forensi, segmenti di custodia, immagini | lettura e verifica (`xiz forensic`): hash firmati di ogni frame, Merkle, custodia, immagine contro lo SHA-256 della sorgente, acquisizioni logiche contro l'inventario firmato; MD5 e SHA-1 non verificati |

## Build

Eseguibili pronti di `xiz` per Linux (x86_64, arm64, statici), Windows (x86_64) e macOS (arm64) sono nei rilasci di Xipper Forensic; si costruiscono con `scripts/build-xiz-portable.sh` (compilazione incrociata con zig).

Serve CMake ≥ 3.16, un compilatore C99 e, per i frame JPEG, un compilatore C++17. Le dipendenze
vengono compilate dai sorgenti già in `../Vendor` (zstd, liblzma, Argon2, brunsli e il decoder
Brotli) e da `third_party/` (crittografia).

```bash
cmake -S libxiz -B libxiz/build -DCMAKE_BUILD_TYPE=Release
```

```bash
cmake --build libxiz/build -j
```

```bash
cd libxiz/build && ctest --output-on-failure
```

Opzioni: `-DCMAKE_BUILD_TYPE=Debug` attiva AddressSanitizer e UBSan (`XIZ_SANITIZE`, default ON);
`-DXIZ_WERROR=ON` rende errori i warning (`-Wall -Wextra -Wpedantic -Wshadow -Wformat=2 …`);
`-DXIZ_FUZZ=ON` costruisce i fuzzer (serve un clang con libFuzzer: su macOS quello di Homebrew,
`-DCMAKE_C_COMPILER=$(brew --prefix llvm)/bin/clang`); `XIZ_VENDOR_DIR` indica un'altra copia di
`Vendor/`; `-DXIZ_JPEG=OFF` toglie brunsli: gli archivi con la feature `jpeg` vengono
rifiutati con un errore chiaro e `xiz_has_jpeg()` restituisce 0. Allo stesso modo
`-DXIZ_PREFLATE=OFF` (feature `deflate`) e `-DXIZ_OPENZL=OFF` (feature `tables`); senza brunsli e
preflate la libreria è solo C.

Piattaforme provate:

- **macOS 27, Apple clang, arm64**: build senza warning, `ctest` verde (Debug con sanitizer e Release).
- **Linux arm64** (container Debian stable): gcc 14 Debug con ASan/UBSan e clang 19 Release,
  build con `-Werror`, `ctest` verde.
- **Linux x86_64** (stesso container, emulato): gcc 14 Release e Debug con ASan/UBSan, `ctest`
  verde (copre anche il CRC-32C a tabelle, senza istruzioni ARM).
- **Windows**: cross-compilazione con MinGW-w64 e zig senza warning (`-Werror`). Dalla 3.4
  `xiz.exe` (x86_64) **gira sotto Wine 10** in un container Debian (`scripts/windows-wine.sh`):
  tutte le fixture di `run_fixtures.sh` (`XIZ_WINDOWS=1`: alberi confrontati su percorso, tipo,
  mtime, SHA-256 e sola lettura) più 11 controlli propri di Windows (nomi e password non ASCII,
  percorsi con lettera di unità, file di chiavi con CRLF, archivi scritti da `xiz.exe` riletti
  dal `xiz` di Linux), 114 su 114. Wine non è Windows: niente NTFS, ACL, link simbolici (Wine
  finge di crearli), console vera; aarch64 compila ma sotto Wine arm64 non parte.

## CLI `xiz`

```
xiz list    [-l] <archive>
xiz info    <archive>
xiz test    [--frames] <archive>
xiz extract [-d DIR] [--overwrite] [--allow-external-symlinks] [--no-symlinks]
            [--no-permissions] [--no-times] [--continue] [--keep-both] [--fold-case]
            <archive> [entry...]
xiz cat     <archive> <entry>
xiz history <archive>                    firme dei segmenti (non servono chiavi)
xiz forensic [--records] <archive>       profilo forense (XIZ 1.10): segmenti, hash dei frame, custodia
xiz verify-proof <proof.json> <file>
xiz create  [-l LEVEL] [--frame-size MiB] [--threads N] [--overwrite] [--to KEY]... <archive> <file|folder>...
                                         --to: chiave pubblica di un destinatario (xizpk1…, xizpq1…, xizkem1…, age1…)
xiz append  <archive> [--add FILE[:PATH]]... [--delete PATH]... [--mkdir PATH]...
xiz scrub   [--repair] <archive>         ogni byte contro il recovery record; --repair ripara in place
xiz recovery add [--redundancy N] | remove | info <archive>
```

I record scritti da libxiz e da Xipper sono identici byte per byte e ciascuno ripara quelli
dell'altro. `append` toglie il record (§15.4): va riaggiunto dopo.

Credenziali: `--password-env VAR`, `--password-stdin` (una password per riga: più custodi di una
soglia), `--identity FILE` (chiave segreta X25519 `XIZ-SECRET-KEY-1-…` o post-quantum X-Wing
`XIZ-SECRET-KEY-PQ-1-…`, o KEM di livello alto `XIZ-SECRET-KEY-KEM-1-…` (XIZ 1.15), oppure un'identità di age `AGE-SECRET-KEY-1…` / `AGE-SECRET-KEY-PQ-1…`,
ripetibile), `--factor FILE` (file del secondo fattore di una password, `XIZ-FACTOR-1-…` come lo
scrive `xipper factor`, ripetibile; XIZ 1.14). Codici di
uscita: 0 ok, 1 errore o archivio danneggiato, 2 uso, 3 password o fattore mancante o sbagliato,
4 voci saltate durante l'estrazione.

## API

Header unico: [`include/xiz.h`](include/xiz.h). Prefisso `xiz_`, handle opachi, ogni funzione
restituisce `XIZ_OK` (0) o un codice negativo `xiz_status` e riempie un `xiz_error` opzionale
(codice e messaggio). L'I/O passa da una callback di lettura a offset (`xiz_source`); ci sono
helper per file (`xiz_source_file`, API wide su Windows) e memoria (`xiz_source_memory`).

```c
#include "xiz.h"

xiz_open_options o = {0};
o.password = "…";                       /* facoltativa */
o.identities = x25519;  o.identity_count = 1;        /* chiavi X25519 da 32 byte, facoltative */
o.pq_identities = seeds; o.pq_identity_count = 1;  /* seed X-Wing da 32 byte (§17), facoltativi */
o.kem_identities = kems; o.kem_identity_count = 1;  /* seed kem 2 da 32 byte (§26.1), facoltativi */
o.factors = factors; o.factor_count = 1;  /* fattori da 32 byte (§24.3); manca → XIZ_E_FACTOR_REQUIRED */
xiz_archive *a;
xiz_error err;
if (xiz_open_file(&a, "dati.xiz", &o, &err) != XIZ_OK) { fprintf(stderr, "%s\n", err.message); return 1; }

for (size_t i = 0; i < xiz_entry_count(a); i++) {
    xiz_entry e;
    xiz_get_entry(a, i, &e);
    printf("%s %llu\n", e.path, (unsigned long long)e.size);
}
xiz_test(a, 0, NULL, NULL, NULL, &err);                 /* frame e digest */
xiz_extract(a, "destinazione", NULL, NULL, &err);       /* estrazione sicura */
xiz_close(a);
```

Funzioni principali:

- apertura: `xiz_open`, `xiz_open_file`, `xiz_close`, `xiz_get_info`;
- voci: `xiz_entry_count`, `xiz_get_entry`, `xiz_get_xattr`, `xiz_find`, `xiz_read_entry`
  (streaming, digest verificato alla fine), `xiz_read_entry_alloc`;
- verifica: `xiz_test` (callback per ogni problema, rapporto finale), `xiz_test_progress` (anche
  avanzamento in byte e annullamento);
- estrazione: `xiz_extract` con `xiz_extract_options`: flag, selezione, limite di byte e callback
  `skipped`, `progress` (per voce), `bytes` (avanzamento in byte su tutta la selezione; un valore
  diverso da 0 annulla, il file a metà viene tolto e la funzione restituisce `XIZ_E_CALLBACK`),
  `written` (il nome reale su disco, dopo `xiz_windows_name` o una rinomina: serve per esempio a
  copiare il Mark of the Web), `conflict` (destinazione esistente: `XIZ_CONFLICT_SKIP`,
  `_OVERWRITE`, `_RENAME` → «nome (2).ext», `_CANCEL`);
- file di chiave: `xiz_parse_secret` (identità X25519 e X-Wing di Xipper o di age, kem 2
  `XIZ-SECRET-KEY-KEM-1-…`, fattori `XIZ-FACTOR-1-…`), lo stesso codice della CLI;
- 1.3: `xiz_group_count`/`xiz_get_group`/`xiz_group_prefix`, `xiz_stanza_count`/`xiz_get_stanza`,
  `xiz_signature_count`/`xiz_get_signature`, `xiz_check_tree`, `xiz_check_inclusion`,
  `xiz_verify_proof`; `XIZ_OPEN_NO_KEYS` apre un archivio 1.3 cifrato senza credenziali, per
  leggerne struttura e firme;
- post-quantum (spec §25, informativa): `xiz_stanza.quantum_safe` (0 per le chiavi X25519, tipo 3
  e custodi tipo 5 di tipo 2, e per i gruppi k-di-n con almeno k custodi X25519) e
  `xiz_pq_status`: cifratura completa / parziale / classica con il numero di accessi esposti, firme
  post-quantum e classiche, firme Ed25519 fatte con la metà classica di una chiave ibrida
  dell'archivio o la componente Ed25519 di una chiave composita (`downgraded_signatures`). `xiz info`
  lo stampa; le stanze KEM (10, 11) hanno `xiz_stanza.kem`, le firme composite `components`;
- scrittura: `xiz_writer_create`, `xiz_writer_append`, `xiz_writer_add_data` / `_add_file` /
  `_add_directory` / `_add_symlink` / `_add_tree`, `xiz_writer_remove`, `xiz_writer_finish`,
  `xiz_writer_abort`.

Un `xiz_archive` non è thread-safe (ha una cache di frame); per leggere in parallelo si apre una
volta per thread.

## Sicurezza dell'estrazione

- Percorsi: `..`, NUL e componenti oltre 255 byte scartano la voce (riportata); `/` iniziale,
  componenti vuote e `.` sono ignorate (§5.3).
- POSIX: ogni percorso è percorso con `openat(O_NOFOLLOW | O_DIRECTORY)` dal descrittore della
  destinazione e i file sono creati con `O_CREAT | O_EXCL | O_NOFOLLOW`: niente scrive attraverso
  un link simbolico, nemmeno uno già presente nella destinazione. Con `--overwrite` un link
  esistente viene sostituito, non seguito.
- I link simbolici sono creati per ultimi e solo se restano dentro la destinazione: relativi, con
  i `..` iniziali entro la profondità del link e nessun `..` dopo un nome (che potrebbe
  attraversare un altro link dell'archivio). `--allow-external-symlinks` toglie il controllo.
- setuid, setgid e sticky sono azzerati; permessi e mtime ripristinati (cartelle alla fine, dalle
  più profonde); proprietario solo con `XIZ_EXTRACT_OWNER`.
- La dimensione dichiarata della selezione è confrontata con il limite del chiamante e con lo
  spazio libero **prima** di scrivere.
- Windows: API Unicode e prefisso `\\?\`; ogni componente esistente deve essere una cartella vera
  (niente reparse point); nomi con `<>:"|?*\`, controlli, punti o spazi finali e nomi di
  dispositivo (`CON`, `COM1`…) sono resi validi (`xiz_windows_name`). I controlli Windows non sono
  atomici come `openat` (TOCTOU possibile se un altro processo modifica la destinazione durante
  l'estrazione).
- Nomi uguali a meno di maiuscole (o resi uguali da `xiz_windows_name`): su Windows, su una
  destinazione macOS che non distingue le maiuscole e con `XIZ_EXTRACT_FOLD_CASE` (`--fold-case`)
  una cartella vince su un file con lo stesso nome, poi vince la prima voce del catalogo; le altre
  diventano «nome (2).ext» con un numero che nessun'altra voce usa, contate in `renamed`. Su Windows
  il confronto è Unicode (`LCMapStringEx`), altrove solo ASCII.

Limiti del decodificatore: frame ≤ 64 MiB, catalogo ≤ 1 GiB (configurabile più basso con
`max_catalog`, e comunque allocato man mano che si decomprime), keys block ≤ 64 KiB, parametri
Argon2id entro i limiti di §6.2, dizionari ≤ 1 MiB, esattamente un frame zstd per payload,
lunghezze di output esatte per zstd e LZMA2, finestra LZMA2 ≤ 64 MiB e mai più grande del frame.

## Crittografia: scelta e licenze

Né CryptoKit né CommonCrypto: tutto è portabile e compilato dai sorgenti.

| Primitiva | Implementazione | Licenza |
|---|---|---|
| SHA-256, HMAC-SHA-256, HKDF | [BearSSL](https://bearssl.org) 0.6, `sha2small.c`, `hmac.c`, `hkdf.c` | MIT |
| AES-256-GCM | BearSSL 0.6, `aes_ct64*` (AES bitsliced a tempo costante) + `ghash_ctmul64` + `gcm.c` | MIT |
| ECDSA P-256, RSA PKCS#1 v1.5 (verifica), certificato X.509 (chiave pubblica) | BearSSL 0.6, `ec_p256_m31`, `ecdsa_i31_vrfy_*`, `rsa_i31_pkcs1_vrfy`, `rsa_i31_pub`, `x509_decoder` e gli `i31_*` che servono | MIT |
| X25519, Ed25519 (SHA-512) | [Monocypher](https://monocypher.org) 4.0.2, `monocypher.c` e `optional/monocypher-ed25519.c` | BSD-2-Clause o CC0 |
| ML-KEM-768 (incapsulamento e decapsulazione, destinatari X-Wing §17), SHA3-256, SHAKE-256 | [mlkem-native](https://github.com/pq-code-package/mlkem-native) 2.0.0 (PQ Code Package), `mlkem/` in C portabile, senza `native/` né assembly | Apache-2.0, ISC o MIT |
| ML-KEM-1024 (destinatari kem 2, §26.1) e ML-DSA-87 (verifica, firme composite §26.2) | le stesse mlkem-native e mldsa-native, ricompilate con l'altro insieme di parametri e un prefisso proprio (`src/mlkem1024.c`, `src/mldsa87.c`) | come sopra |
| ML-DSA-65 (verifica, firme ibride §22) | [mldsa-native](https://github.com/pq-code-package/mldsa-native) 2.0.0 (PQ Code Package), `mldsa/` in C portabile, senza `native/` né generazione di chiavi | Apache-2.0, ISC o MIT |
| Argon2id | PHC reference (`../Vendor/argon2`, già usata da Xipper) | CC0 o Apache-2.0 |
| CRC-32C | proprio (tabelle slice-by-8; istruzioni CRC su ARMv8) | MIT |
| Shamir GF(2⁸) | proprio, senza tabelle indicizzate dal segreto | MIT |

BearSSL è stata scelta perché le sue versioni "ct" sono a tempo costante senza istruzioni
specifiche della CPU e il sottoinsieme necessario è piccolo (16 file all'inizio, oggi 44 con le firme a certificato
del §13.5, aggiunte l'11/11/2026, e l'ECDH P-256 del kem 3, tutti dallo stesso archivio); Monocypher perché è un solo
file per X25519/Ed25519, verificato e senza dipendenze. Archivi scaricati da bearssl.org e
monocypher.org il 02/11/2026; SHA-256 degli archivi:

- `bearssl-0.6.tar.gz` `6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14`
- mldsa-native v2.0.0 (commit `834a90d5e846ffa1e1611bd24e160bb2e9b86d35`), tarball di GitHub scaricato il 14/11/2026: `d3093f0a358fa9fda1fd4fd203aeb73466419cb26012bbaa79c34d546cf81018`; configurata in `src/mldsa.h` (ML-DSA-65, solo verifica, prefisso `xiz_mldsa65`)
- mlkem-native v2.0.0 (commit `d1b2fe782888bdb761a50336012923180be7f502`), tarball di GitHub scaricato il 15/11/2026: `76bf71771f09a25f30463218974ae10752d72bca34bbc470c7f6f8655f51d622`; configurata in `src/mlkem.h` (ML-KEM-768, espansione deterministica e decapsulazione, prefisso `xiz_mlkem768`)
- `monocypher-4.0.2.tar.gz` `38d07179738c0c90677dba3ceb7a7b8496bcfea758ba1a53e803fed30ae0879c`

Modifiche locali: nessuna ai sorgenti. Di BearSSL sono tenuti solo i file elencati in
`third_party/bearssl/src` (con `inner.h` e `config.h`) e tutti gli header pubblici; le licenze
sono in `third_party/*/LICEN*`. Le librerie vanno aggiunte ai riconoscimenti dell'app se libxiz
ci entra.

Codec: zstd 1.5.7 (BSD), liblzma 5.8.4 (0BSD, solo decoder LZMA2 e filtro ARM64, a thread
singolo), brunsli `c18b962` (MIT, solo decoder) con il decoder di Brotli 1.2.1 (MIT), da
`../Vendor` senza modifiche. Con brunsli la libreria statica contiene codice C++: chi la collega
usa il linker C++ (CMake lo fa da solo).

## Test

- `tests/unit.c`: vettori pubblicati (CRC-32C, SHA-256, HMAC, HKDF RFC 5869, AES-GCM NIST),
  Merkle, nomi Windows.
- `tests/run_fixtures.sh`: 100+ controlli end-to-end sulle fixture scritte da Xipper — estrazione
  confrontata con l'albero originale (contenuto, permessi, mtime, link), zstd, livello 19,
  dizionari, LZMA2, ARM64 + LZMA2, password, segmenti aggiunti, append interrotto, gruppi di
  accesso (tutto / solo gruppo 0 / identità X25519 / 2 custodi su 3 / un custode solo), firme e
  catena, prova valida e manomessa, archivi cancellabili, danni; poi il writer: creazione,
  deduplica, cifratura, append, rifiuto degli archivi 1.3. Con `XIPPER=…/xipper` controlla anche
  che Xipper legga gli archivi di libxiz e viceversa.
- `tests/security.c`: archivi forgiati byte per byte per violare ogni regola (bit richiesti
  sconosciuti, campi critici, totali, extent, gap, cataloghi con dati in coda, bombe zstd, frame
  oltre 64 MiB, `catalog_usize` falso, LZMA2 senza feature, con dati dopo l'end marker o senza);
  **ogni singolo byte alterato** di un archivio viene rilevato e ogni troncamento rifiutato;
  path traversal, link simbolici verso l'esterno, catene di link, link preesistenti nella
  destinazione, bit setuid; slot di chiave alterato o azzerato; commitment delle chiavi (1.14)
  alterato, spostato su un altro gruppo, con conteggio sbagliato o tolto (CRC ricalcolato),
  fattore mancante, diverso o con id alterato; stato post-quantum (`xiz_pq_status`) di archivi con
  destinatari e custodi misti.
- `fuzz/fuzz_open.c` (tutto il percorso di lettura su un archivio in memoria, senza chiavi e con
  identità X25519, X-Wing e kem 2: `XIZ_FUZZ_IDENTITIES=tests/fixtures/identity-kem2.key:…` con le
  fixture come corpus fa aprire davvero le stanze) e
  `fuzz/fuzz_catalog.c` (parser e decodificatori singoli, prove JSON), con `fuzz/xiz.dict`.
  Prima campagna (02/11/2026, macOS, 4 worker, ASan+UBSan): 4 minuti di `fuzz_open` a partire
  dalle fixture e 3 di `fuzz_catalog` (circa 8 milioni di esecuzioni): nessun crash. È poco:
  va ripetuta più a lungo, idealmente in CI.

```bash
cmake -S libxiz -B libxiz/build-fuzz -DCMAKE_C_COMPILER=$(brew --prefix llvm)/bin/clang -DXIZ_FUZZ=ON -DXIZ_TESTS=OFF
```

```bash
libxiz/build-fuzz/fuzz_open -dict=libxiz/fuzz/xiz.dict -max_len=150000 CORPUS_DIR
```

Le fixture (`tests/fixtures`, ~550 KB, contenuto sintetico) si rigenerano con
`tests/make_fixtures.sh` (serve la CLI Swift: `swift build -c release --product xipper`). Le chiavi
`identity.key`, `identity-pq.key`, `custodian-pq.key`, `identity-kem2.key`, `custodian-kem2.key`, `signing.key`, `signing-composite.key` e `factor.xizfactor` lì dentro sono chiavi di prova, generate per le fixture; `kem3.pub` è la sola chiave pubblica di una chiave kem 3 (ML-KEM-1024 + P-256) di cui il segreto non è stato tenuto.
Le sole fixture 1.14 (`password-114.xiz`, `factor.xiz`, `factor.xizfactor`) corrispondono alla
funzione `make_114_fixtures` dello script, le 1.15 (`kem2.xiz` e le sue chiavi) a `make_115_fixtures`.

## Limiti noti

- Niente verifica CMS delle marche temporali RFC 3161 (presenza riportata).
- Il writer non firma, per scelta (decisione dell'11/12/2026: libxiz e l'app Windows verificano soltanto; si firma con Xipper su Mac), non scrive slot cancellabili, dizionari o LZMA2; l'append su archivi 1.3 firmati, cancellabili o forensi, o senza le chiavi di tutti i gruppi, è rifiutato (un segmento aggiunto da libxiz non sarebbe firmato).
- Il writer deduplica per file intero (SHA-256), non per chunk a contenuto variabile.
- La decompressione è a thread singolo (un archivio per thread); niente prefetch parallelo dei frame.
- In scrittura gli hash di ogni file (SHA-256, e HMAC se cifrato) restano su un thread: con i livelli bassi sono loro il limite, non la compressione.
- Su Windows il writer salta link, giunzioni, `desktop.ini` e `Thumbs.db`; i permessi diventano 0644/0755 (0444 i file in sola lettura).
- Su Windows: provato sotto Wine, non su una macchina reale; `--password-stdin` legge ancora nella
  code page ANSI; link simbolici solo con privilegio o Developer
  Mode; i permessi POSIX diventano al più l'attributo sola lettura.
- Password e Unicode: libxiz usa i byte della password così come arrivano, senza normalizzazione
  (nessuna libreria Unicode). XIZ 1.14 (Xipper 3.5) scrive le password in NFC (§24.2) e da lettore prova anche
  la forma NFC; libxiz no: la password va data in NFC, che è la norma delle tastiere macOS e Linux.
  Una password con caratteri composti diversamente (per esempio copiata da un nome di file NFD)
  risulta sbagliata.
- Gli xattr sono letti ed esposti (`xiz_get_xattr`) ma non applicati in estrazione.
