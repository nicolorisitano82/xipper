# Revisione del kem 2 (ML-KEM-1024 + X25519, XIZ 1.15)

11/12/2026. Revisione indipendente: un agente separato, che non conosceva le conclusioni di chi ha scritto il codice, ha letto la spec (§26.1, §17, §13.3, §24.1), `XizKEM.swift`, `XizAccess.swift` e libxiz (`keys.c`, `writer.c`, `keyfile.c`, `crypto.c`, `mlkem1024.c`). Le fonti esterne erano draft-connolly-cfrg-xwing-kem-11 e draft-irtf-cfrg-hybrid-kems-12. Le prove sono state fatte con programmi C e Swift su primitive e archivi.

**Non sostituisce una revisione esterna umana**, che resta da fare prima di congelare la 1.15.

## Esito

| # | Rilievo | Severità | Stato |
|---|---|---|---|
| 1 | X25519 con risultato tutto zero (ct_X di ordine basso): Swift (CryptoKit) rifiutava, libxiz apriva con ss_X = 0. Una stanza costruita apposta si sarebbe aperta con un lettore e non con l'altro | concern (interop) | **corretto**: libxiz rifiuta in `kem2_decap`; spec §26.1 |
| 2 | Il writer di libxiz accettava una chiave con pk_X di ordine basso, cioè protetta solo da ML-KEM | concern | **corretto**: `kem2_encap` fallisce; test in `security.c` e `XizKEMTests` |
| 3 | La spec non diceva nulla sul controllo all-zero | concern (spec) | **corretto**: §26.1 |
| 4 | Con un ct_length incoerente con la lunghezza della stanza, l'archivio può essere rifiutato, mentre la spec prometteva il rifiuto della sola stanza. C e Swift si comportano allo stesso modo | concern (spec) | **spec precisata**: la promessa vale solo per un ct_length coerente; altrimenti la stanza è malformata (§6.2) |
| 5 | Le KEK in `kk.keks` venivano liberate senza azzerarle | hardening | **corretto** (`keys.c`) |
| 6 | Swift: seed, output SHAKE e segreti intermedi in `[UInt8]` non azzerati | hardening | **corretto** (`memset_s` su stato Keccak, espansione, seed generato, digest del combinatore). Le copie interne di CryptoKit e il seed conservato nella chiave restano fuori dal nostro controllo |
| 7 | Testi chiave non canonici: bit di coda e `+` `/` accettati; il C accettava un segreto KEM con un carattere in più | hardening | **corretto**: solo base64url canonico, in C (`b64_canonical`) e in Swift (`Base64URL.decode`, per tutti i testi) |
| 8 | `xiz_recipient.public_key` non ha un campo lunghezza (con un tipo sbagliato si leggono byte oltre il buffer) | hardening (API) | **corretto**: `public_key_length` in `xiz_recipient` e `xiz_custodian` (in coda; 0 = non controllato, per i chiamanti esistenti); il writer rifiuta una lunghezza diversa da quella del tipo; l'app Windows lo imposta |
| 9 | Mancavano un vettore di prova fisso, un test sui punti di ordine basso e il fuzzer con identità KEM | test | **corretto**: vettore e ordine basso in Swift e C; `fuzz_open` apre anche con identità X25519, X-Wing e kem 2 (`XIZ_FUZZ_IDENTITIES`), 5 minuti puliti sul corpus delle fixture. I falsi positivi `-fsanitize=function` sulle vtable di BearSSL sono esclusi |
| 10 | Il commento "same 32-byte seed" in un test non corrispondeva al codice | test | **corretto** |
| 11 | `xipper info` diceva "X-Wing" anche per kem 2; il commento di `xiz_parse_secret` non citava KEM-1 | minore | **corretto** |

## Risultati positivi (verificati)

- **Combiner**: SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ `XIZ115-1024`) è il C2PRI combiner di hybrid-kems.
  - ML-KEM è C2PRI per la struttura FO, che non dipende dal parameter set.
  - La label è distinta da quella di X-Wing, e anche la lunghezza dell'input è diversa: 139 contro 134 byte.
- **Espansione del seed**: identica a X-Wing. Il codice non usa mai lo stesso seed per due kem; ora lo vieta anche la spec.
- **ML-KEM**:
  - controllo della chiave di encapsulation presente;
  - implicit rejection identica in C e Swift;
  - nessun fallimento distinguibile.
- **KEK e associated data**:
  - KEK identica in C e Swift;
  - l'AAD copre kem, ct_length, ciphertext, key id e label, più tid e x per il tipo 11.
- **Key id**: SHA-256 dei 1601 byte, kem byte compreso, uguale nei tre punti (writer C, reader C, Swift). Collega l'archivio al destinatario, come per i tipi 3 e 6; ora la spec lo dice.
- **Interoperabilità**:
  - stessa pk dallo stesso seed;
  - encap in C → decap in Swift e viceversa;
  - un archivio di libxiz si apre con `xipper`.

## Seguito (11/12/2026)

- **X-Wing (tipi 6 e 7)**: verificato che anche CryptoKit (`XWingMLKEM768X25519`) rifiuta un ct_X o un pk_X di ordine basso (errore -7). Ora libxiz fa lo stesso in `xwing_decap` e `xwing_encap`; test in `security.c` e regola in spec §17.

## Non verificato

- La prova formale del combiner con ML-KEM-1024.
- I vettori NIST di mlkem-native a 1024.
- Il constant-time di CryptoKit.
- L'app Windows, se non attraverso libxiz.
