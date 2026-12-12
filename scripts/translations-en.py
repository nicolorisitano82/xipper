#!/usr/bin/env python3
"""English translations for the String Catalogs (source language: Italian).

Run after scripts/sync-strings.sh: fills `en` (and the Italian plural forms) in every
App/*/Localizable.xcstrings. Strings missing here are reported, so new UI text is not forgotten.
Usage: python3 scripts/translations-en.py
"""
import json, pathlib, sys

# Keys whose English text is the same as the Italian one (names, formats, symbols).
SAME = {"", "5%", "10%", "20%", "PAR2", "7z", "CRC-32", "SHA-256", "No", "%@", "%lld", "%lld MB/s", "%lld%%", "%lld%% · ", "1 : %@", "1 GB", "10 GB", "50 GB", "MB/s", "Xipper",
        "ZIP", "ZIP · zstd", "tar.gz", "tar.xz", "tar.zst", "—", "BGZF (genomica)", "Password", "Preset", "Report", "Info"}

EN = {
    "Modelli di IA più piccoli": "Smaller AI Models",
    "Pesi dei modelli (.safetensors e PyTorch .pt, .pth, .bin, .ckpt) compressi tensore per tensore con OpenZL: dal 5 al 9% più piccoli di «Massimo» e molto più veloci da comprimere e aprire. All'estrazione ogni file torna identico byte per byte. Si leggono con Xipper 3.1 o successivo.": "Model weights (.safetensors and PyTorch .pt, .pth, .bin, .ckpt) compressed tensor by tensor with OpenZL: 5 to 9% smaller than with “Maximum”, and much faster to compress and open. Every file is extracted identical, byte for byte. Readable with Xipper 3.1 or later.",
    "Classica (Ed25519)": "Classic (Ed25519)",
    "Con una chiave di firma, ogni archivio XIZ e ogni modifica portano la tua firma: chiunque può verificare chi ha cambiato cosa e quando. Le chiavi post-quantum (xizsigpq1…) firmano insieme con Ed25519 e ML-DSA-65: la firma regge finché regge uno dei due, anche contro i computer quantistici futuri; per verificarla serve Xipper 3.2 o successivo. La marca temporale (RFC 3161) è facoltativa ed è l'unico caso in cui Xipper contatta un server per firmare.": "With a signing key, every XIZ archive and every change carry your signature: anyone can check who changed what, and when. Post-quantum keys (xizsigpq1…) sign with Ed25519 and ML-DSA-65 together: the signature holds as long as either does, also against future quantum computers; checking it needs Xipper 3.2 or later. The time-stamp (RFC 3161) is optional and is the only case in which Xipper contacts a server to sign.",
    "Firmata con un algoritmo che questa versione non conosce: non verificata. Aggiorna Xipper.": "Signed with an algorithm this version does not know: not verified. Update Xipper.",
    "Post-quantum: Ed25519 + ML-DSA-65": "Post-quantum: Ed25519 + ML-DSA-65",
    "%@ → %@": "%1$@ → %2$@",
    "Caso": "Case",
    "Certificato attendibile": "Trusted certificate",
    "Certificato non attendibile per questo Mac": "Certificate not trusted by this Mac",
    "Descrizione": "Description",
    "File CSV, TSV e BED compressi colonna per colonna con OpenZL: sulle tabelle di numeri dal 10 al 30% più piccoli di «Massimo», e si aprono più in fretta. All'estrazione ogni file torna identico byte per byte. Si leggono solo con Xipper 3.1 o successivo.": "CSV, TSV and BED files compressed column by column with OpenZL: tables of numbers come out 10 to 30% smaller than with “Maximum”, and open faster. Every file is extracted identical, byte for byte. Readable only with Xipper 3.1 or later.",
    "Nessun passaggio di mano": "No hand-overs",
    "Per verificare il reperto, il registro del caso e i report usa Xipper Forensic o xiz.": "To verify the evidence, the case log and the reports, use Xipper Forensic or xiz.",
    "Reperto": "Evidence item",
    "Reperto forense": "Forensic evidence",
    "SHA-256 %@": "SHA-256 %@",
    "Settori illeggibili: %@": "Unreadable sectors: %@",
    "Tabelle CSV più piccole": "Smaller CSV Tables",
    "Annulla conversione": "Cancel Conversion",
    "Cambio di formato in %@ interrotto": "Format change to %@ interrupted",
    "Converti con poco spazio libero": "Convert with Little Free Space",
    "Il nuovo archivio ha una password: riprendi dal Terminale con «xipper convert --to xiz --little-space --encrypt».": "The new archive has a password: resume in Terminal with “xipper convert --to xiz --little-space --encrypt”.",
    "L'originale non si potrà più aprire da solo dopo il primo blocco: il nuovo archivio prende il suo nome solo dopo la verifica completa.": "After the first batch the original no longer opens on its own: the new archive gets its name only after it is fully verified.",
    "L'originale è ancora intatto: puoi riprendere o annullare la conversione.": "The original is still intact: you can resume or cancel the conversion.",
    "Parte dei file è già solo nel nuovo archivio: riprendi per completarlo. L'originale non si apre più da solo.": "Some files are already only in the new archive: resume to complete it. The original no longer opens on its own.",
    "Sul disco ci sono solo %@ liberi": "Only %@ free on the disk",
    "Xipper converte un blocco alla volta e libera via via lo spazio dell'originale, che alla fine viene eliminato. Se si interrompe, anche per un calo di corrente, riaprendo l'originale Xipper riprende da dove era arrivato.": "Xipper converts one batch at a time and frees the original's space as it goes; the original is deleted at the end. If it stops, even because of a power cut, reopening the original lets Xipper resume where it left off.",
    "verificato, originale sostituito": "verified, original replaced",
    " · .DS_Store e __MACOSX esclusi (%lld)": " · .DS_Store and __MACOSX excluded (%lld)",
    "%@ completata": "%@ completed",
    "%@ di %@": "%1$@ of %2$@",
    "%@ non riuscita": "%@ failed",
    "%@ non è un archivio riconosciuto.": "%@ is not a recognized archive.",
    "%@ sarà cifrato con AES-256. Senza la password nessuno potrà aprirlo, nemmeno tu.": "%@ will be encrypted with AES-256. Without the password nobody can open it, not even you.",
    "%@ supera il limite di sicurezza sulla compressione.": "%@ exceeds the compression safety limit.",
    "%@ è protetto da password.": "%@ is password protected.",
    "%@ è protetto. Inserisci la password per continuare.": "%@ is protected. Enter the password to continue.",
    "%@, in %@": "%1$@, in %2$@",
    "%lld integre · %lld errori": "%1$lld intact · %2$lld errors",
    "Aggiungi": "Add",
    "Aggiungi cartella consentita…": "Add Allowed Folder…",
    "Aggiungi file": "Add Files",
    "Altra cartella…": "Other Folder…",
    "Annulla": "Cancel",
    "Annullato": "Cancelled",
    "Anteprima": "Quick Look",
    "Anteprima non disponibile": "Preview not available",
    "Applica la quarantena ai file estratti da archivi scaricati": "Quarantine files extracted from downloaded archives",
    "Apri": "Open",
    "Apri archivio…": "Open Archive…",
    "Apri cartella": "Open Folder",
    "Apri gli archivi con Xipper": "Open archives with Xipper",
    "Apri la cartella al termine": "Open the folder when done",
    "Archivio": "Archive",
    "Archivio creato": "Archive created",
    "Archivio danneggiato: %@": "Damaged archive: %@",
    "Archivio integro": "Archive is intact",
    "Archivio lungo termine": "Long-term archive",
    "Archivio protetto da password": "Password-protected archive",
    "Assistenti AI (MCP)": "AI Assistants (MCP)",
    "Autenticazione AES non valida: dati alterati": "Invalid AES authentication: data was altered",
    "Avrebbero scritto fuori dalla cartella di destinazione": "They would have written outside the destination folder",
    "BGZF (bgzip) è leggibile da qualsiasi gunzip ed è il formato richiesto da tabix, bcftools e samtools. BAM, CRAM e BCF non vengono mai ricompressi dentro gli archivi.":
        "BGZF (bgzip) can be read by any gunzip and is the format required by tabix, bcftools and samtools. BAM, CRAM and BCF are never recompressed inside archives.",
    "Backup veloce": "Quick backup",
    "Benvenuto in Xipper": "Welcome to Xipper",
    "Blocchi": "Blocks",
    "Buona": "Good",
    "CRC non corrispondente (atteso %@, letto %@)": "CRC mismatch (expected %1$@, read %2$@)",
    "Cartella": "Folder",
    "Cartella superiore": "Enclosing folder",
    "Cartelle": "Folders",
    "Cerca nell'archivio": "Search Archive",
    "Chiedi Touch ID per usare le password salvate": "Require Touch ID to use saved passwords",
    "Chiedi ogni volta": "Ask every time",
    "Chiudi": "Close",
    "Ci sono lavori in corso": "Jobs are still running",
    "Cifrato": "Encrypted",
    "Cifrato con AES-256": "Encrypted with AES-256",
    "Cifratura": "Encryption",
    "Collegamenti simbolici": "Symbolic links",
    "Collegamento a": "Link to",
    "Comando copiato": "Command Copied",
    "Comando copiato: incollalo nel Terminale.": "Command copied: paste it in Terminal.",
    "Comando xipper nel Terminale": "xipper command in Terminal",
    "Compressione": "Compression",
    "Compressione annullata": "Compression cancelled",
    "Compressione in corso": "Compressing",
    "Compressione non riuscita": "Compression failed",
    "Compresso": "Compressed",
    "Comprimi": "Compress",
    "Comprimi ${files} in ${format}": "Compress ${files} as ${format}",
    "Comprimi VCF, BED, GFF, FASTA, FASTQ e SAM in BGZF": "Compress VCF, BED, GFF, FASTA, FASTQ and SAM as BGZF",
    "Comprimi con Xipper": "Compress with Xipper",
    "Consenti": "Allow",
    "Contenuto": "Content",
    "Continua": "Continue",
    "Controlla l'integrità dell'archivio senza estrarlo. Restituisce Sì se è integro.": "Checks the archive's integrity without extracting it. Returns Yes if it is intact.",
    "Copia comando": "Copy Command",
    "Copia comando per Claude Code": "Copy Command for Claude Code",
    "Copia il comando da incollare nel Terminale (chiede la password di amministratore).": "Copy the command to paste in Terminal (asks for the administrator password).",
    "Copia rapporto": "Copy Report",
    "Core ad alta efficienza": "Efficiency cores",
    "Core ad alte prestazioni": "Performance cores",
    "Crea anche l'indice .gzi": "Also create the .gzi index",
    "Crea il collegamento %@/xipper per comprimere ed estrarre dagli script.": "Create the link %@/xipper to compress and extract from scripts.",
    "Crea un altro archivio": "Create Another Archive",
    "Crea un archivio con i file indicati, accanto al primo.": "Creates an archive with the given files, next to the first one.",
    "Danneggiata": "Damaged",
    "Dati danneggiati": "Damaged data",
    "Dati dichiarati": "Declared data",
    "Dati non integri in %@": "Data not intact in %@",
    "Dati troncati": "Truncated data",
    "Dati troncati: letti %@ su %@": "Truncated data: read %1$@ of %2$@",
    "Debole": "Weak",
    "Deflate (compatibile ovunque)": "Deflate (works everywhere)",
    "Destinazione": "Destination",
    "Dettagli": "Details",
    "Di norma Xipper usa i core ad alte prestazioni, che rendono di più quando aspetti il risultato. In background consuma meno energia ma impiega più tempo.":
        "Xipper normally uses the performance cores, which are best when you are waiting for the result. In the background it uses less energy but takes longer.",
    "Dichiara %@ su un disco con %@ liberi.": "It declares %1$@ on a disk with %2$@ free.",
    "Dichiara %@.": "It declares %@.",
    "Dimensione": "Size",
    "Dimentica tutte le password": "Forget All Passwords",
    "Discreta": "Fair",
    "Documento": "Document",
    "Doppio clic su ZIP, tar, gz, xz, zst e BGZF apre Xipper invece di Utility Archivio.": "Double-clicking ZIP, tar, gz, xz, zst and BGZF opens Xipper instead of Archive Utility.",
    "Dove avrebbe scritto": "Where it would have written",
    "Elementi": "Items",
    "Errore di disco (%@) %@: %@": "Disk error (%1$@) %2$@: %3$@",
    "Esci e annulla": "Quit and Cancel",
    "Esiste già: %@": "Already exists: %@",
    "Esiste già: saltato": "Already exists: skipped",
    "Esito": "Result",
    "Esporta rapporto…": "Export Report…",
    "Estrae l'archivio accanto all'originale (o nella cartella indicata) e restituisce la cartella o il file estratto.":
        "Extracts the archive next to the original (or into the given folder) and returns the extracted folder or file.",
    "Estrai": "Extract",
    "Estrai ${archive}": "Extract ${archive}",
    "Estrai %@": "Extract %@",
    "Estrai accanto all'archivio (⌥ per scegliere la cartella)": "Extract next to the archive (⌥ to choose the folder)",
    "Estrai comunque…": "Extract Anyway…",
    "Estrai con Xipper": "Extract with Xipper",
    "Estrai fino a %@": "Extract up to %@",
    "Estrai in una cartella nuova in Download": "Extract into a new folder in Downloads",
    "Estrai qui": "Extract Here",
    "Estrai selezione": "Extract Selection",
    "Estrai voci integre…": "Extract Intact Entries…",
    "Estrai…": "Extract…",
    "Estrarre comunque “%@”?": "Extract “%@” anyway?",
    "Estrazione": "Extraction",
    "Estrazione di %@": "Extraction of %@",
    "Estrazione fermata": "Extraction stopped",
    "Estrazione fermata al limite di %@: i dati scritti sono stati eliminati": "Extraction stopped at the %@ limit: the data written was deleted",
    "Estrazione fermata: sul disco resterebbe meno del 10% di spazio libero. I dati scritti sono stati eliminati": "Extraction stopped: less than 10% of the disk would be left free. The data written was deleted",
    "Sul disco resta meno del 10% di spazio libero: libera spazio prima di estrarre.": "Less than 10% of the disk is free: free up space before extracting.",
    "Estrazione · in pausa": "Extraction · paused",
    "Fatto": "Done",
    "Ferma l'estrazione oltre": "Stop extracting beyond",
    "Fermati se resta meno del 10% di spazio libero": "Stop if less than 10% of free space remains",
    "File": "File",
    "File binario": "Binary file",
    "File corrente": "Current file",
    "File parziale": "Partial file",
    "File speciale (dispositivo o FIFO)": "Special file (device or FIFO)",
    "Formati": "Formats",
    "Formato": "Format",
    "Formato non supportato: %@": "Unsupported format: %@",
    "Formato predefinito": "Default format",
    "Generali": "General",
    "Genomica": "Genomics",
    "Nomi compatibili con Windows": "Windows-compatible names",
    "Automatica": "Automatic",
    "Automatica (%@)": "Automatic (%@)",
    "Cinese semplificato (GBK)": "Chinese, Simplified (GBK)",
    "Cinese tradizionale (Big5)": "Chinese, Traditional (Big5)",
    "Cirillico (DOS, CP866)": "Cyrillic (DOS, CP866)",
    "Cirillico (Windows-1251)": "Cyrillic (Windows-1251)",
    "Codifica dei nomi": "Name Encoding",
    "Coreano (EUC-KR)": "Korean (EUC-KR)",
    "Europa occidentale (DOS, CP850)": "Western European (DOS, CP850)",
    "Giapponese (Shift-JIS)": "Japanese (Shift-JIS)",
    "Occidentale (DOS, CP437)": "Western (DOS, CP437)",
    "Occidentale (Windows-1252)": "Western (Windows-1252)",
    "%@ — %@": "%@ — %@",
    "%lld file copiati senza ricomprimere (%@)": "%lld files copied without recompressing (%@)",
    "%lld file ricompressi (%@)": "%lld files recompressed (%@)",
    "Cambia formato": "Change Format",
    "Cambia formato di “%@”": "Change the format of “%@”",
    "Cambia formato…": "Change Format…",
    "Cambio di formato": "Format change",
    "Ho capito cosa si perde": "I understand what will be lost",
    "I dati di recupero %@ valgono solo per l'originale": "The recovery data %@ only protects the original",
    "I gruppi di accesso XIZ non passano al nuovo archivio": "XIZ access groups do not carry over to the new archive",
    "Il nuovo archivio non avrà la password": "The new archive will have no password",
    "L'originale non viene modificato: il nuovo archivio prende il suo nome solo dopo la verifica.": "The original is not changed: the new archive gets its name only after it is verified.",
    "Le firme non passano al nuovo archivio": "Signatures do not carry over to the new archive",
    "Nuovo archivio: %@, accanto all'originale": "New archive: %@, next to the original",
    "Nuovo formato": "New format",
    "Perché si ricomprimono": "Why they are recompressed",
    "Preparo il piano…": "Preparing the plan…",
    "Spazio libero necessario: fino a %@": "Free space needed: up to %@",
    "Sposta l'originale nel Cestino quando il nuovo archivio è verificato": "Move the original to the Trash once the new archive is verified",
    "copiati": "copied",
    "originale nel Cestino": "original in the Trash",
    "ricompressi": "recompressed",
    "%lld nomi ingannevoli: sembrano documenti ma potrebbero essere programmi": "%lld deceptive names: they look like documents but may be programs",
    "Contiene caratteri che invertono la fine del nome: l'estensione che vedi non è quella vera.": "Contains characters that reverse the end of the name: the extension you see is not the real one.",
    "Gli spazi nascondono la vera estensione, .%@, che si apre come programma.": "Spaces hide the real extension, .%@, which opens as a program.",
    "Nome reale": "Real name",
    "Sembra un file .%@ ma è un .%@, che si apre come programma.": "Looks like a .%@ file but is a .%@, which opens as a program.",
    "⚠️ %lld nomi ingannevoli": "⚠️ %lld deceptive names",
    "Apri %@": "Open %@",
    "Azioni": "Actions",
    "Azioni sugli elementi selezionati": "Actions on the selected items",
    "Deseleziona": "Deselect All",
    "Estrai accanto all'archivio": "Extract Next to the Archive",
    "Estrai in…": "Extract To…",
    "Estrai selezione…": "Extract Selection…",
    "Seleziona %@": "Select %@",
    "Seleziona tutto": "Select All",
    "Selezione multipla": "Multiple Selection",
    "Apple Archive firmato (AEA, ECDSA P-256), non cifrato": "Signed Apple Archive (AEA, ECDSA P-256), not encrypted",
    "Copia la parte nella cartella dell'archivio con il nome “%@” e riprova.": "Copy the part into the archive's folder, named “%@”, and try again.",
    "Dov'è “%@”? Scegli la parte mancante dell'archivio.": "Where is “%@”? Choose the archive's missing part.",
    "Estrai altrove…": "Extract Elsewhere…",
    "Firma l'archivio con la chiave «%@» (non cifrato; macOS lo verifica con aea)": "Sign the archive with the key “%@” (not encrypted; macOS checks it with aea)",
    "Firma non valida o di una chiave sconosciuta": "Invalid signature, or signed by an unknown key",
    "Impossibile usare “%@”": "Cannot use “%@”",
    "Individua…": "Locate…",
    "Manca la parte “%@” dell'archivio": "The archive's part “%@” is missing",
    "Ripara l'archivio con i dati di recupero PAR2 e riprova": "Repair the archive with its PAR2 recovery data and try again",
    "Scegli dove si trova “%@”": "Choose where “%@” is",
    "Scegli una chiave di firma predefinita in Impostazioni › Chiavi": "Choose a default signing key in Settings › Keys",
    "Un Apple Archive può essere firmato o protetto da password, non entrambe le cose": "An Apple Archive can be signed or password-protected, not both",
    "Usa questa parte": "Use This Part",
    "attiva": "on",
    "non attiva": "off",
    "ZIP e 7z: sostituisce i caratteri che Windows non accetta (: ? * \" < > | \\), toglie punti e spazi finali e distingue i nomi uguali a meno delle maiuscole.":
        "ZIP and 7z: replaces characters Windows does not accept (: ? * \" < > | \\), removes trailing dots and spaces, and tells apart names that differ only in case.",
    "Gli archivi tar.zst sono i più veloci e compatti per backup e scambio tra Mac e Linux; ZIP resta il più compatibile con Windows.":
        "tar.zst archives are the fastest and most compact for backups and exchange between Mac and Linux; ZIP remains the most compatible with Windows.",
    "Gli assistenti possono usare solo le cartelle elencate. Le password non passano mai dalla chat: restano nel Portachiavi. Ogni operazione è registrata in ~/Library/Logs/Xipper/mcp-audit.jsonl.":
        "Assistants can only use the listed folders. Passwords never go through the chat: they stay in the Keychain. Every operation is logged in ~/Library/Logs/Xipper/mcp-audit.jsonl.",
    "Gli eseguibili estratti restano in quarantena: Gatekeeper e XProtect li controlleranno alla prima apertura.":
        "Extracted executables stay quarantined: Gatekeeper and XProtect will check them the first time they are opened.",
    "Il volume di destinazione è in sola lettura": "The destination volume is read-only",
    "Il volume non è più disponibile": "The volume is no longer available",
    "Impossibile aprire l'archivio": "Cannot open the archive",
    "Imposta": "Set",
    "In pausa: un file esiste già": "Paused: a file already exists",
    "Includi file nascosti del Mac (.DS_Store, ._*)": "Include hidden Mac files (.DS_Store, ._*)",
    "Indietro": "Back",
    "Inizia": "Get Started",
    "Inserisci a mano": "Enter Manually",
    "Installa": "Install",
    "Installato in %@/xipper.": "Installed in %@/xipper.",
    "Integra": "Intact",
    "Integrazioni": "Integrations",
    "Introduzione a Xipper": "Welcome to Xipper",
    "L'archivio viene da Internet: i file estratti restano in quarantena e Gatekeeper li controllerà alla prima apertura.":
        "The archive comes from the Internet: extracted files stay quarantined and Gatekeeper will check them the first time they are opened.",
    "L'archivio è un unico flusso compresso: i dati dopo il punto danneggiato non sono recuperabili.":
        "The archive is a single compressed stream: the data after the damaged point cannot be recovered.",
    "La compressione si è fermata al %lld%%.": "Compression stopped at %lld%%.",
    "Lavora in background sui core ad alta efficienza": "Work in the background on the efficiency cores",
    "Le password con caratteri accentati o speciali non si possono inserire in 7-Zip.": "Passwords with accented or special characters cannot be typed in 7-Zip.",
    "Le password non coincidono.": "The passwords don't match.",
    "Lettura dell'archivio…": "Reading the archive…",
    "Linux e server": "Linux and servers",
    "Livello": "Level",
    "Mancante: file troncato?": "Missing: truncated file?",
    "Mantieni entrambi": "Keep Both",
    "Mantieni le cartelle": "Keep folders",
    "Marcatore di fine": "End marker",
    "Marker EOF mancante: file troncato": "Missing EOF marker: truncated file",
    "Massimo": "Maximum",
    "Menu Xipper nel clic destro e pulsante nella barra degli strumenti.": "Xipper menu on right-click and a toolbar button.",
    "Metodo": "Method",
    "Metodo di compressione non supportato": "Unsupported compression method",
    "Modificato": "Modified",
    "Mostra": "Show",
    "Mostra contenuto": "Show Contents",
    "Mostra il risultato nel Finder al termine": "Show the result in the Finder when done",
    "Mostra nel Finder": "Show in Finder",
    "Mostra o nasconde l'inspector": "Show or hide the inspector",
    "Motivo": "Reason",
    "Nascondi": "Hide",
    "Nell'archivio": "In the archive",
    "Nessun file da elaborare.": "No files to process.",
    "Nessun file è stato creato.": "No file was created.",
    "Nessuna": "None",
    "Nessuna compressione": "No compression",
    "Nessuno": "None",
    "Nome": "Name",
    "Nome non valido": "Invalid name",
    "Non estrarre": "Don't Extract",
    "Non estratto: archivio spostato nel Cestino": "Not extracted: archive moved to the Trash",
    "Non estratto: possibile zip-bomb": "Not extracted: possible zip bomb",
    "Non ricomprimere file già compressi (foto, video, archivi)": "Don't recompress already compressed files (photos, videos, archives)",
    "Non sono sicuri da estrarre su questo Mac": "They are not safe to extract on this Mac",
    "Normale": "Normal",
    "Nuovo archivio": "New Archive",
    "Opzioni…": "Options…",
    "Originali": "Originals",
    "Ottima": "Excellent",
    "Password degli archivi": "Archive passwords",
    "Password di archivio": "Archive password",
    "Password errata": "Wrong password",
    "Password errata, riprova.": "Wrong password, try again.",
    "Password richiesta": "Password required",
    "Password…": "Password…",
    "Percorso fuori dalla destinazione": "Path outside the destination",
    "Permessi": "Permissions",
    "Permessi insufficienti": "Insufficient permissions",
    "Permessi insufficienti per %@": "Insufficient permissions for %@",
    "Permissiva (100 000:1)": "Permissive (100,000:1)",
    "Possibile zip bomb: estrazione fermata prima di scrivere": "Possible zip bomb: extraction stopped before writing",
    "Presente": "Present",
    "Prestazioni": "Performance",
    "Problema": "Problem",
    "Problemi di integrità": "Integrity problems",
    "Proteggi con password": "Protect with Password",
    "Proteggi con password (AES-256)": "Protect with a password (AES-256)",
    "Protezione zip bomb": "Zip bomb protection",
    "Questi elementi non si possono estrarre nemmeno su richiesta. Se ti servono, estrai l'archivio con un altro strumento a tuo rischio.":
        "These items cannot be extracted, not even on request. If you need them, extract the archive with another tool at your own risk.",
    "Questo archivio si espande in modo anomalo": "This archive expands abnormally",
    "Rapporto": "Ratio",
    "Ricorda nel Portachiavi (sblocco con Touch ID)": "Remember in Keychain (unlock with Touch ID)",
    "Rigida (100:1)": "Strict (100:1)",
    "Rimuovi": "Remove",
    "Rimuovi dalla lista": "Remove from List",
    "Rimuovi la password": "Remove the password",
    "Riparazione non disponibile: l'archivio non contiene dati di recupero PAR2.": "Repair not available: the archive contains no PAR2 recovery data.",
    "Ripeti password": "Repeat password",
    "Riprova": "Try Again",
    "Robustezza": "Strength",
    "Salta": "Skip",
    "Salva altrove…": "Save Elsewhere…",
    "Salva in": "Save in",
    "Salva qui": "Save Here",
    "Salvate nel Portachiavi": "Saved in Keychain",
    "Scegli cosa fare con il file che stai estraendo.": "Choose what to do with the file you are extracting.",
    "Scegli dove salvare l'archivio": "Choose where to save the archive",
    "Scegli i file da comprimere, oppure trascinali qui": "Choose the files to compress, or drag them here",
    "Scegli un archivio da aprire": "Choose an archive to open",
    "Scrittura attraverso un symlink esterno": "Write through an external symlink",
    "Se esci ora verranno annullati. Gli archivi incompleti non vengono lasciati sul disco.": "If you quit now they will be cancelled. Incomplete archives are not left on disk.",
    "Se un file esiste già": "If a file already exists",
    "Selezione": "Selection",
    "Sempre attivo, non si può disattivare.": "Always on, cannot be turned off.",
    "Serve la password": "Password needed",
    "Sicurezza": "Security",
    "Sola lettura (solo elencare e verificare)": "Read-only (list and verify only)",
    "Solo dentro la cartella di destinazione": "Only inside the destination folder",
    "Solo errori": "Errors Only",
    "Solo i file, tutti nella destinazione": "Files only, all in the destination",
    "Sostituisci": "Replace",
    "Spazio ancora necessario": "Space still needed",
    "Spazio libero": "Free space",
    "Spazio libero in %@": "Free space in %@",
    "Spazio su disco esaurito": "Out of disk space",
    "Spazio su disco insufficiente: servono %@, liberi %@": "Not enough disk space: %1$@ needed, %2$@ free",
    "Sposta nel Cestino": "Move to Trash",
    "Standard (1000:1)": "Standard (1000:1)",
    "Struttura": "Structure",
    "Sul disco": "On disk",
    "Symlink che punta fuori dalla destinazione": "Symlink pointing outside the destination",
    "Symlink disattivati nelle Impostazioni": "Symlinks turned off in Settings",
    "Sì (AES/ZipCrypto)": "Yes (AES/ZipCrypto)",
    "Tempo": "Time",
    "Tipo": "Kind",
    "Torna al contenuto": "Back to Contents",
    "Trascina qui file o cartelle": "Drag files or folders here",
    "Tre passaggi facoltativi per averlo sempre a portata di mano.": "Three optional steps to always have it at hand.",
    "Tutte": "All",
    "Tutte le voci hanno superato il controllo (CRC, codici di autenticazione, checksum dei codec).": "Every entry passed the check (CRC, authentication codes, codec checksums).",
    "Tutti (archivi fidati)": "All (trusted archives)",
    "Usa password": "Use Password",
    "Veloce": "Fast",
    "Velocità media": "Average speed",
    "Verifica": "Verify",
    "Verifica ${archive}": "Verify ${archive}",
    "Verifica completata in %@ · nessun dato scritto su disco": "Verification completed in %@ · no data written to disk",
    "Verifica con Xipper": "Verify with Xipper",
    "Verifica di %@": "Verification of %@",
    "Verifica di nuovo": "Verify Again",
    "Verifica l'integrità senza estrarre": "Verify integrity without extracting",
    "Voce": "Entry",
    "Voce nell'archivio": "Entry in the archive",
    "Voci non estratte per sicurezza": "Entries not extracted for safety",
    "Volume in sola lettura": "Read-only volume",
    "Volume non disponibile": "Volume not available",
    "Xipper estrae finché i dati non superano il limite che scegli, poi si ferma ed elimina quanto scritto.":
        "Xipper extracts until the data exceeds the limit you choose, then stops and deletes what it wrote.",
    "Xipper nel Finder": "Xipper in the Finder",
    "Xipper non scrive mai fuori dalla cartella di destinazione, non segue collegamenti durante l'estrazione e rimuove i permessi setuid.":
        "Xipper never writes outside the destination folder, does not follow links while extracting and removes setuid permissions.",
    "Xipper: archivio in elaborazione": "Xipper: processing an archive",
    "ZipCrypto (debole)": "ZipCrypto (weak)",
    "Zstandard (più veloce, 7-Zip/WinZip)": "Zstandard (faster, 7-Zip/WinZip)",
    "compatibilità": "compatibility",
    "da %@ · %@%lld%%": "from %1$@ · %2$@%3$lld%%",
    "da %@ · già compressi": "from %@ · already compressed",
    "eliminato": "deleted",
    "fino a %@": "up to %@",
    "genomica (tabix, samtools)": "genomics (tabix, samtools)",
    "il più veloce": "the fastest",
    "intatti, nessun file è stato modificato": "intact, no file was changed",
    "meno di un secondo": "less than a second",
    "per creare un archivio. Rilascia un archivio per aprirlo.": "to create an archive. Drop an archive to open it.",
    "più recente": "newer",
    "più veloce · 7-Zip, WinZip; non Utility Archivio": "faster · 7-Zip, WinZip; not Archive Utility",
    "senza compressione": "no compression",
    "si apre ovunque": "opens anywhere",
    "tar.xz · Massimo": "tar.xz · Maximum",
    "tar.zst · Veloce": "tar.zst · Fast",
    "un solo file": "a single file",
    "usare la password salvata di %@": "use the saved password of %@",
    "“%@” esiste già in %@": "“%1$@” already exists in %2$@",
    "“%@” pesa %@ ma dichiara %@ di dati estratti. Potrebbe essere una zip-bomb, pensata per riempire il disco.":
        "“%1$@” is %2$@ but declares %3$@ of extracted data. It could be a zip bomb, meant to fill up the disk.",
    "“Mantieni entrambi” salva la copia come “%@”. Sostituisci sposta il file sul disco nel Cestino.":
        "“Keep Both” saves the copy as “%@”. Replace moves the file on disk to the Trash.",
    # Updates
    "Aggiornamenti": "Updates",
    "Apri e chiudi Xipper": "Open and Quit Xipper",
    "Cerca aggiornamenti ogni giorno": "Check for updates every day",
    "Cerca aggiornamenti…": "Check for Updates…",
    "Download in corso…": "Downloading…",
    "GitHub ha risposto %lld.": "GitHub answered %lld.",
    "Hai la %@.": "You have %@.",
    "Hai la versione %@.": "You have version %@.",
    "Il download non è riuscito.": "The download failed.",
    "Il file non viene da GitHub.": "That file does not come from GitHub.",
    "Immagine disco: %@.": "Disk image: %@.",
    "L'ho eliminata. Riprova più tardi o scaricala dalla pagina del rilascio.": "I deleted it. Try again later or download it from the release page.",
    "L'immagine scaricata non corrisponde all'impronta SHA-256 del rilascio.": "The downloaded image does not match the release's SHA-256 checksum.",
    "La apro e chiudo Xipper? Poi trascina Xipper in Applicazioni, sostituendo quello che c'è, e riaprilo. Mi chiudo prima, così la copia che sostituisci non è quella in uso.":
        "Shall I open it and quit Xipper? Then drag Xipper into Applications, replacing the one there, and open it again. I quit first so the copy you replace is not the one running.",
    "La scarico nei Download; poi la apro e Xipper si chiude, così lo trascini in Applicazioni al posto di questa copia.":
        "I download it to Downloads; then I open it and Xipper quits, so you can drag it into Applications in place of this copy.",
    "Non ora": "Not Now",
    "Non sono riuscito a chiedere a GitHub.": "Could not ask GitHub.",
    "Non sono riuscito a metterla nei Download.": "Could not put it in Downloads.",
    "Non sono riuscito a verificare l'impronta SHA-256.": "Could not verify the SHA-256 checksum.",
    "Note di rilascio": "Release Notes",
    "Più tardi": "Later",
    "Questa versione non ha un'immagine disco.": "That release has no disk image.",
    "Scarica": "Download",
    "Scaricala dalla pagina del rilascio.": "Download it from the release page.",
    "Versione": "Version",
    "Xipper %@ è nei Download.": "Xipper %@ is in Downloads.",
    "Xipper chiede a GitHub se c'è una versione nuova e la scarica solo se glielo dici. L'installazione resta manuale: trascini Xipper in Applicazioni come la prima volta.":
        "Xipper asks GitHub whether there is a new version and downloads it only when you say so. Installing stays manual: you drag Xipper into Applications like the first time.",
    "Xipper è aggiornato.": "Xipper is up to date.",
    "È disponibile Xipper %@.": "Xipper %@ is available.",
    # Verification manifest and list action
    "Calcola l'impronta SHA-256 di ogni file, nel formato di shasum -c": "Computes the SHA-256 of every file, in shasum -c format",
    "Elenca contenuto": "List Contents",
    "Elenca contenuto con Xipper": "List Contents with Xipper",
    "Elenca il contenuto di ${archive}": "List the contents of ${archive}",
    "Esporta SHA256SUMS…": "Export SHA256SUMS…",
    "Impossibile calcolare le impronte": "Cannot compute the checksums",
    "Restituisce i percorsi dei file contenuti nell'archivio, senza estrarlo.": "Returns the paths of the files in the archive, without extracting it.",
    # Menu bar extra and notification actions
    "Apri Xipper": "Open Xipper",
    "Icona nella barra dei menu": "Menu bar icon",
    "Impostazioni…": "Settings…",
    "Mostra i lavori in corso e apre Xipper dalla barra dei menu.": "Shows running jobs and opens Xipper from the menu bar.",
    "Mostra rapporto": "Show Report",
    "Nessun lavoro attivo": "No active jobs",
    # 7z, ZipCrypto, browser bars, compact HUD
    "%@ sarà cifrato con ZipCrypto. Senza la password nessuno potrà aprirlo, nemmeno tu.": "%@ will be encrypted with ZipCrypto. Without the password nobody can open it, not even you.",
    "%lld di %lld selezionati · %@ in %@": "%1$lld of %2$lld selected · %3$@ in %4$@",
    "AES-256 (consigliata)": "AES-256 (recommended)",
    "Aggiungi ai Preferiti": "Add to Favorites",
    "Chi possiede anche uno solo dei file in chiaro (per esempio un PDF già inviato per email) può ricavare la chiave e aprire tutto l'archivio in pochi minuti.":
        "Anyone who has even one of the files unencrypted (for example a PDF already sent by email) can recover the key and open the whole archive in minutes.",
    "Completati": "Completed",
    "Compressione solid (archivi più piccoli, estrazione di un singolo file più lenta)": "Solid compression (smaller archives, slower extraction of a single file)",
    "Comprimi l'elenco": "Collapse the List",
    "Con la password, cifra anche i nomi dei file": "With a password, also encrypt file names",
    "Doppio clic su ZIP, 7z, tar, gz, xz, zst e BGZF apre Xipper invece di Utility Archivio.": "Double-clicking ZIP, 7z, tar, gz, xz, zst and BGZF opens Xipper instead of Archive Utility.",
    "La password è disponibile solo per ZIP e 7z": "Passwords are available for ZIP and 7z only",
    "Mostra i lavori": "Show the jobs",
    "Nomi dei file cifrati": "Encrypted File Names",
    "Preferiti": "Favorites",
    "Questo archivio nasconde anche i nomi dei file. Inserisci la password per vederne il contenuto.": "This archive also hides its file names. Enter the password to see its contents.",
    "Recenti": "Recents",
    "Salva tag e attributi del Mac (cartella __MACOSX, come il Finder)": "Save Mac tags and attributes (__MACOSX folder, like the Finder)",
    "Sì": "Yes",
    "Togli dai Preferiti": "Remove from Favorites",
    "Usa AES-256": "Use AES-256",
    "Usa ZipCrypto": "Use ZipCrypto",
    "Usalo solo se chi riceve ha un programma che non supporta AES. 7-Zip, WinRAR, Keka e Xipper aprono gli archivi AES-256.":
        "Use it only if the recipient has a program without AES support. 7-Zip, WinRAR, Keka and Xipper open AES-256 archives.",
    "ZipCrypto (compatibilità)": "ZipCrypto (compatibility)",
    "ZipCrypto è una cifratura debole": "ZipCrypto is weak encryption",
    "compatto": "compact",
    "compatto, nomi cifrati": "compact, encrypted names",
    # Inspector, 5.1, pause, presets, Apple Archive and cpio
    "%@ · verificato senza scrivere su disco · %@ s · %@/s": "%1$@ · verified without writing to disk · %2$@ s · %3$@/s",
    "%@: usa questo preset per un nuovo archivio": "%@: use this preset for a new archive",
    "Condivisione": "Sharing",
    "Fine": "Done",
    "Gli Apple Archive cifrati richiedono almeno %lld caratteri.": "Encrypted Apple Archives need at least %lld characters.",
    "In pausa": "Paused",
    "La password è disponibile per ZIP, 7z e Apple Archive": "Passwords are available for ZIP, 7z and Apple Archive",
    "La password è disponibile per ZIP, 7z, XIZ e Apple Archive": "Passwords are available for ZIP, 7z, XIZ and Apple Archive",
    "Pausa": "Pause",
    "Quarantena": "Quarantine",
    "Riprendi": "Resume",
    "Riservato": "Private",
    "Sì, scaricato con %@": "Yes, downloaded with %@",
    "Unix, initramfs": "Unix, initramfs",
    "Verifica archivio": "Verify Archive",
    "formato Apple, cifratura AEA": "Apple format, AEA encryption",
    # XIZ beta
    "Formato XIZ": "XIZ format",
    "Funzioni sperimentali": "Experimental features",
    "BETA": "BETA",
    "Il formato di Xipper: frame indipendenti, indice in coda, deduplicazione dei file identici e metadati del Mac. È una BETA: il formato può cambiare prima della versione 1 e per ora non supporta la password. Tieni anche una copia in un formato standard.":
        "Xipper's own format: independent frames, index at the end, dedup of identical files and Mac metadata. It is a BETA: the format may change before version 1 and does not support passwords yet. Keep a copy in a standard format too.",
    "formato Xipper sperimentale, deduplicazione": "experimental Xipper format, dedup",
    # Finder extension
    "Apri in Xipper": "Open in Xipper",
    "Eliminare l'elemento da “%@”?": "Delete the item from “%@”?",
    "File .par2 accanto all'archivio, compatibili con par2cmdline e MultiPar: se l'archivio si danneggia, Xipper lo ripara finché il danno non supera la ridondanza scelta.": ".par2 files next to the archive, compatible with par2cmdline and MultiPar: if the archive gets damaged, Xipper repairs it as long as the damage does not exceed the chosen redundancy.",
    "File .par2 accanto all'archivio: servono a ripararlo se si danneggia": ".par2 files next to the archive, used to repair it if it gets damaged",
    "Gli elementi scelti vanno nella cartella «%@» dell'archivio.": "The chosen items go into the “%@” folder of the archive.",
    "L'archivio viene modificato. L'operazione non si può annullare.": "The archive is changed. This can’t be undone.",
    "Modifica dell'archivio…": "Changing the archive…",
    "Ci sono dati di recupero PAR2: «Ripara» ricostruisce le parti danneggiate, se il danno non supera la ridondanza.": "PAR2 recovery data is available: Repair rebuilds the damaged parts, as long as the damage does not exceed the redundancy.",
    "Crea i dati di recupero PAR2 dopo ogni compressione": "Create PAR2 recovery data after every compression",
    "Impossibile creare i dati di recupero": "Couldn’t create the recovery data",
    "Aggiungi file…": "Add Files…",
    "Assenti": "None",
    "Crea dati di recupero": "Create Recovery Data",
    "Creazione dei dati di recupero…": "Creating recovery data…",
    "Dati di recupero": "Recovery Data",
    "Elimina": "Delete",
    "Eliminare %lld elementi da “%@”?": "Delete %lld items from “%@”?",
    "Impossibile modificare “%@”": "Couldn’t change “%@”",
    "Impossibile riparare “%@”": "Couldn’t repair “%@”",
    "Presenti": "Present",
    "Ricostruisce le parti danneggiate dai dati di recupero PAR2": "Rebuilds the damaged parts from the PAR2 recovery data",
    "Ridondanza": "Redundancy",
    "Rinomina": "Rename",
    "Rinomina “%@”": "Rename “%@”",
    "Rinomina…": "Rename…",
    "Ripara": "Repair",
    "Riparazione in corso…": "Repairing…",
    "Monta come volume": "Mount as a Volume",
    " e salva le modifiche": " and save the changes",
    "Alcuni file del volume sono ancora aperti. Chiudili e riprova.": "Some files on the volume are still open. Close them and try again.",
    "Ci sono archivi montati": "Archives are mounted",
    "Espelli": "Eject",
    "Espelli ed esci": "Eject and Quit",
    "Espelli il volume «%@»%@": "Eject the “%@” volume%@",
    "Hai modificato il volume montato. Xipper ricostruisce l'archivio con le modifiche e sostituisce l'originale solo quando il nuovo è completo.": "You changed the mounted volume. Xipper rebuilds the archive with your changes and replaces the original only once the new one is complete.",
    "Impossibile espellere “%@”": "Couldn’t eject “%@”",
    "Impossibile montare “%@”": "Couldn’t mount “%@”",
    "Modifiche non salvate in “%@”": "Changes not saved to “%@”",
    "Monta": "Mount",
    "Monta l'archivio come volume: lo apri e lo modifichi nel Finder senza estrarlo": "Mount the archive as a volume: open and edit it in the Finder without extracting",
    "Non salvare": "Don’t Save",
    "Salva": "Save",
    "Salvare le modifiche in “%@”?": "Save the changes to “%@”?",
    "Xipper li espelle prima di uscire e salva le modifiche negli archivi.": "Xipper ejects them before quitting and saves the changes into the archives.",
    "Comprimi “%@”": "Compress “%@”",
    "Comprimi, estrai o verifica con Xipper": "Compress, extract or verify with Xipper",
    # Quick Look extension
    "Archivio grande: aprilo in Xipper per vedere il contenuto": "Large archive: open it in Xipper to see its contents",
    "Formato non riconosciuto": "Unrecognized format",
    ' (autorità non riconosciuta da questo Mac)': ' (authority not trusted by this Mac)',
    '%@ · %lld custodi su %lld insieme': '%1$@ · %2$lld of %3$lld custodians together',
    '%@ · chiave pubblica': '%@ · public key',
    '%@ · password': '%@ · password',
    '%@, custode %lld': '%1$@, custodian %2$lld',
    '%@: il numero richiesto deve stare tra 2 e %lld.': '%1$@: the required number must be between 2 and %2$lld.',
    '%@: le password non coincidono.': '%@: the passwords do not match.',
    '%@: manca la password.': '%@: the password is missing.',
    '%@: servono almeno 2 custodi.': '%@: at least 2 custodians are needed.',
    '%lld su %lld': '%1$lld of %2$lld',
    'Accesso': 'Access',
    'Aggiungi cartella riservata': 'Add Reserved Folder',
    'Aggiungi custode': 'Add Custodian',
    'Aggiungi destinatario': 'Add Recipient',
    'Aggiungi gruppo di custodi': 'Add Custodian Group',
    'Aggiungi la password di un altro custode': "Add Another Custodian's Password",
    'Archivio non firmato': 'Archive not signed',
    'Autorità di marca temporale (URL)': 'Time-stamp authority (URL)',
    'Cancella definitivamente': 'Erase Permanently',
    'Cancella definitivamente…': 'Erase Permanently…',
    'Cancellare definitivamente %lld elementi?': 'Erase %lld items permanently?',
    'Cancellare definitivamente “%@”?': 'Erase “%@” permanently?',
    'Cancellazione…': 'Erasing…',
    'Cartella principale': 'Main folder',
    'Cartelle aperte': 'Open folders',
    'Cartelle chiuse': 'Closed folders',
    'Cartelle riservate': 'Reserved folders',
    'Cartelle riservate, destinatari, custodi, file cancellabili e firma (XIZ)': 'Reserved folders, recipients, custodians, erasable files and signature (XIZ)',
    'Catena interrotta: una versione precedente è stata alterata': 'Chain broken: an earlier version was altered',
    'Chi ha questo file può aprire gli archivi destinati a te o firmare al posto tuo. Tienilo in un posto sicuro e non mandarlo per email.': 'Whoever has this file can open archives meant for you or sign in your name. Keep it somewhere safe and do not email it.',
    'Chi può aprire': 'Who can open',
    'Chi può aprirlo': 'Who can open it',
    'Chiave di firma «%@» importata.': 'Signing key “%@” imported.',
    'Chiave esportata in %@.': 'Key exported to %@.',
    'Chiave pubblica': 'Public key',
    'Chiave pubblica di «%@» copiata.': 'Public key of “%@” copied.',
    'Chiavi': 'Keys',
    'Chiavi di firma': 'Signing keys',
    "Con una chiave di firma, ogni archivio XIZ e ogni modifica portano la tua firma: chiunque può verificare chi ha cambiato cosa e quando. La marca temporale (RFC 3161) è facoltativa ed è l'unico caso in cui Xipper contatta un server per firmare.": 'With a signing key, every XIZ archive and every change carries your signature: anyone can check who changed what and when. The time-stamp (RFC 3161) is optional and is the only time Xipper contacts a server to sign.',
    'Copia chiave pubblica': 'Copy Public Key',
    'Crea prova di appartenenza…': 'Create Proof of Inclusion…',
    'Crea una chiave di firma nelle Impostazioni…': 'Create a signing key in Settings…',
    'Custodi': 'Custodians',
    'Custodi %lld': 'Custodians %lld',
    'Dai un nome a ogni cartella riservata.': 'Give every reserved folder a name.',
    'Destinatario %lld': 'Recipient %lld',
    'Due cartelle riservate hanno lo stesso nome.': 'Two reserved folders have the same name.',
    'Eliminare «%@» dal Portachiavi?': 'Delete “%@” from the Keychain?',
    'Elimina…': 'Delete…',
    'Esporta': 'Export',
    'Esportare la chiave segreta «%@»?': 'Export the secret key “%@”?',
    'Esporta…': 'Export…',
    "Fa parte dell'archivio.": 'It is part of the archive.',
    'File cancellabili': 'Erasable files',
    "File nell'archivio: %@": 'File in the archive: %@',
    'Firma': 'Signature',
    'Firma anche le modifiche agli archivi firmati': 'Also sign changes to signed archives',
    'Firma di %@': 'Signature of %@',
    'Firma i nuovi archivi XIZ con': 'Sign new XIZ archives with',
    'Firma non valida': 'Invalid signature',
    'Firmato da %@ il %@.': 'Signed by %1$@ on %2$@.',
    'Firme': 'Signatures',
    'Identità «%@» importata.': 'Identity “%@” imported.',
    'Il contenuto coincide.': 'The content matches.',
    "Il contenuto è DIVERSO da quello dell'archivio.": "The content is DIFFERENT from the archive's.",
    'Il file non contiene una chiave XIZ.': 'The file does not contain an XIZ key.',
    'Il file non contiene una chiave XIZ o age.': 'The file does not contain an XIZ or age key.',
    'Scegli un file di chiave XIZ o age (creato da «xipper keygen», esportato da Xipper o creato da «age-keygen»).': 'Choose an XIZ or age key file (made by “xipper keygen”, exported from Xipper, or made by “age-keygen”).',
    'Importa': 'Import',
    'Importa…': 'Import…',
    'Impossibile cancellare': 'Cannot erase',
    'Impossibile creare la prova': 'Cannot create the proof',
    'Impossibile scrivere il file.': 'Cannot write the file.',
    'Impossibile verificare la prova': 'Cannot verify the proof',
    "L'archivio non è firmato: nessuno garantisce per questa prova.": 'The archive is not signed: nobody vouches for this proof.',
    "La chiave dei file viene distrutta: il contenuto diventa illeggibile in questo archivio e in tutte le sue versioni, e nelle copie fatte da adesso in poi. Le copie dell'archivio fatte prima conservano i file. Non si può annullare.": "The files' key is destroyed: their content becomes unreadable in this archive and all its versions, and in copies made from now on. Copies of the archive made earlier keep the files. This cannot be undone.",
    "La password scelta con il pulsante Password apre tutto l'archivio.": 'The password set with the Password button opens the whole archive.',
    "La prova dimostra che questo file fa parte dell'archivio firmato, senza consegnare il resto.": 'The proof shows that this file is part of the signed archive, without handing over the rest.',
    'Le cartelle di un gruppo di custodi si aprono solo quando il numero richiesto di custodi sblocca insieme; nessuno può farlo da solo.': 'The folders of a custodian group open only when the required number of custodians unlock together; nobody can do it alone.',
    'Le mie identità': 'My identities',
    'Marca temporale %@': 'Time-stamp %@',
    'Marca temporale NON valida.': 'Time-stamp NOT valid.',
    'Marca temporale non valida': 'Invalid time-stamp',
    'Marca temporale: %@, %@%@': 'Time-stamp: %1$@, %2$@%3$@',
    "NON risulta nell'archivio.": 'It is NOT in the archive.',
    'Nessuna chiave': 'No key',
    'Nessuna chiave di firma.': 'No signing keys.',
    'Nessuna identità.': 'No identities.',
    'Nome del gruppo': 'Group name',
    'Nome della chiave': 'Key name',
    'Nome nelle firme': 'Name in signatures',
    'Non firmare': 'Do not sign',
    'Non potrai più firmare con questa chiave; le firme già fatte restano valide.': 'You will no longer be able to sign with this key; signatures already made stay valid.',
    'Nuova chiave di firma': 'New Signing Key',
    'Nuova chiave di firma…': 'New Signing Key…',
    'Nuova identità': 'New Identity',
    'Nuova identità…': 'New Identity…',
    'OK': 'OK',
    'Ogni cartella riservata è cifrata con una chiave propria. Tutto il resto forma la cartella principale.': 'Each reserved folder is encrypted with its own key. Everything else is the main folder.',
    "Ogni file ha una chiave propria: «Cancella definitivamente» lo rende illeggibile in tutte le versioni dell'archivio. Le copie fatte prima della cancellazione lo conservano.": 'Each file has its own key: “Erase Permanently” makes it unreadable in every version of the archive. Copies made before the erasure keep it.',
    'Ognuno vede ed estrae solo le cartelle che può aprire; le altre non compaiono nemmeno.': 'Everyone sees and extracts only the folders they can open; the others do not even appear.',
    'Opzioni': 'Options',
    'Password di un altro custode': "Another custodian's password",
    'Per le cartelle custodite, ogni custode inserisce la propria password su questo Mac.': 'For folders held by custodians, each custodian types their own password on this Mac.',
    'Principale': 'Main',
    'Prova non valida': 'Proof not valid',
    'Prova valida': 'Valid proof',
    'Può aprirlo:': 'Can open it:',
    'Questo archivio si apre con una password, una chiave o più custodi insieme.': 'This archive opens with a password, a key or several custodians together.',
    'Rimuovi tutto': 'Remove All',
    'Ripeti': 'Repeat',
    'Sblocca %@': 'Unlock %@',
    'Sblocca…': 'Unlock…',
    'Scegli almeno una cartella per ogni cartella riservata.': 'Choose at least one folder for each reserved folder.',
    'Scegli cartella': 'Choose Folder',
    'Scegli il file a cui si riferisce la prova.': 'Choose the file the proof is about.',
    'Scegli la prova di appartenenza (.json).': 'Choose the proof of inclusion (.json).',
    'Scegli un file di chiave XIZ (creato da «xipper keygen» o esportato da Xipper).': 'Choose an XIZ key file (made by “xipper keygen” or exported from Xipper).',
    'Senza questa chiave non potrai più aprire le cartelle degli archivi destinati a te, a meno di averne una copia.': 'Without this key you will no longer be able to open the folders of archives meant for you, unless you have a copy of it.',
    'Serve almeno un destinatario, un gruppo di custodi o una password.': 'At least one recipient, custodian group or password is needed.',
    'Tutto': 'Everything',
    'Usa le mie chiavi': 'Use My Keys',
    'Usa una delle tue identità': 'Use one of your identities',
    'Verifica prova di appartenenza…': 'Verify Proof of Inclusion…',
    'creazione · %@': 'created · %@',
    'es. Dati grezzi': 'e.g. Raw data',
    'es. Laboratorio': 'e.g. Laboratory',
    'es. Referti': 'e.g. Reports',
    'esportare la chiave «%@»': 'export the key “%@”',
    'firmare con la chiave «%@»': 'sign with the key “%@”',
    'modifica %lld · %@': 'change %1$lld · %2$@',
    'nessuna': 'none',
    'senza nome': 'unnamed',
    'Frase di 6 parole italiane': '6-word Italian passphrase',
    'Frase di 6 parole inglesi': '6-word English passphrase',
    'Caratteri casuali': 'Random characters',
    'Password debole': 'Weak password',
    'Cambia password': 'Change Password',
    'Usa comunque': 'Use Anyway',
    "Chi ha l'archivio può provare password senza limiti: questa si indovina in %@ con 1000 GPU. Una frase di 6 parole resiste per miliardi di anni.": 'Whoever has the archive can try passwords without limit: this one is guessed in %@ with 1000 GPUs. A 6-word passphrase holds for billions of years.',
    'Si indovina in %@ con 1000 GPU': 'Guessed in %@ with 1000 GPUs',
    'più di un milione di anni': 'more than a million years',
    'meno di un secondo': 'less than a second',
    'Richiedi anche un file chiave': 'Also Require a Key File',
    "Chi ha una copia dell'archivio può provare password molto in fretta (%@). Apri i file con la password per poterla cifrare di nuovo.": 'Anyone with a copy of the archive can try passwords very quickly (%@). Open the files with the password to re-encrypt it.',
    "Chi ha una copia dell'archivio può provare password molto in fretta (%@). Cifrarla di nuovo cambia solo la chiave, non il contenuto.": 'Anyone with a copy of the archive can try passwords very quickly (%@). Re-encrypting changes only the key, not the content.',
    'Cifra di nuovo': 'Re-encrypt',
    'Cifratura…': 'Encrypting…',
    'La password di questo archivio è protetta da parametri deboli': "This archive's password is protected by weak parameters",
    "Non è stato possibile cifrare di nuovo l'archivio.": 'The archive could not be re-encrypted.',
    "Ogni tentativo costa circa 1 secondo e 1 GB di memoria, anche a chi apre l'archivio. Aiuta poco: una buona password conta molto di più.": 'Each attempt costs about 1 second and 1 GB of memory, also for whoever opens the archive. It helps little: a good password matters much more.',
    'Protezione più lenta da forzare': 'Slower to Crack',
    "L'archivio si aprirà solo con la password e con un file che salverai a parte: chi ruba l'archivio non può provare password.": 'The archive will open only with the password and a file you save separately: whoever steals the archive cannot try passwords.',
    'Questo archivio si apre con la password e con il suo file chiave.': 'This archive opens with the password and its key file.',
    'Scegli il file chiave…': 'Choose Key File…',
    'Scegli il file chiave': 'Choose the Key File',
    'Non è un file chiave di Xipper.': 'This is not a Xipper key file.',
    'Salva il file chiave': 'Save the Key File',
    "Senza questo file la password non basta ad aprire l'archivio. Tienilo lontano dall'archivio (per esempio su una chiavetta) e fanne una copia.": 'Without this file the password is not enough to open the archive. Keep it away from the archive (on a USB stick, for example) and make a copy.',
    '%@ · password e file chiave': '%@ · password and key file',
    'usare le tue chiavi per aprire %@': 'use your keys to open %@',
    '«%@» creata nel Portachiavi.': '“%@” created in the Keychain.',
    'La cartella riservata «%@» non esiste più: aggiorna chi può aprirla.': 'The reserved folder “%@” no longer exists: update who can open it.',
    'Genera password sicura': 'Generate a strong password',
    'Copia': 'Copy',
    "Conservala o salvala nel Portachiavi: senza di lei l'archivio non si apre.": 'Keep it safe or save it in the Keychain: without it the archive cannot be opened.',
    'Togli %@': 'Remove %@',
    'Elimina la cartella riservata': 'Delete the reserved folder',
    'Elimina il gruppo di custodi': 'Delete the custodian group',
    'Azioni per %@': 'Actions for %@',
}

# Plural keys: (Italian one, Italian other, English one, English other). The count is the %lld argument.
PLURAL = {
    "%lld nomi adattati per Windows": ("%lld nome adattato per Windows", "%lld nomi adattati per Windows",
                                       "%lld name adapted for Windows", "%lld names adapted for Windows"),
    "%lld elementi": ("%lld elemento", "%lld elementi", "%lld item", "%lld items"),
    "%lld elementi bloccati per sicurezza": ("%lld elemento bloccato per sicurezza", "%lld elementi bloccati per sicurezza",
                                             "%lld item blocked for safety", "%lld items blocked for safety"),
    "%lld elementi estratti in **%@**.": ("%lld elemento estratto in **%@**.", "%lld elementi estratti in **%@**.",
                                          "%lld item extracted to **%@**.", "%lld items extracted to **%@**."),
    "%lld elementi · %@": ("%lld elemento · %@", "%lld elementi · %@", "%lld item · %@", "%lld items · %@"),
    "%lld problemi trovati": ("%lld problema trovato", "%lld problemi trovati", "%lld problem found", "%lld problems found"),
    "%lld voci danneggiate su %lld": ("%lld voce danneggiata su %lld", "%lld voci danneggiate su %lld",
                                      "%lld damaged entry of %lld", "%lld damaged entries of %lld"),
    "%@ è integro (%lld elementi).": ("%@ è integro (%lld elemento).", "%@ è integro (%lld elementi).",
                                      "%@ is intact (%lld item).", "%@ is intact (%lld items)."),
    "%@: %lld problemi trovati.": ("%@: %lld problema trovato.", "%@: %lld problemi trovati.",
                                   "%@: %lld problem found.", "%@: %lld problems found."),
    "Applica agli altri %lld conflitti": ("Applica all'altro conflitto", "Applica agli altri %lld conflitti",
                                          "Apply to the other conflict", "Apply to the other %lld conflicts"),
    "Cartella · %lld elementi": ("Cartella · %lld elemento", "Cartella · %lld elementi", "Folder · %lld item", "Folder · %lld items"),
    "Completata con avvisi · %lld voci": ("Completata con avvisi · %lld voce", "Completata con avvisi · %lld voci",
                                          "Completed with warnings · %lld entry", "Completed with warnings · %lld entries"),
    "Estrai %lld elementi": ("Estrai %lld elemento", "Estrai %lld elementi", "Extract %lld Item", "Extract %lld Items"),
    "Estrazione di %lld elementi · in pausa": ("Estrazione di %lld elemento · in pausa", "Estrazione di %lld elementi · in pausa",
                                               "Extracting %lld item · paused", "Extracting %lld items · paused"),
    "Integro · %lld elementi verificati": ("Integro · %lld elemento verificato", "Integro · %lld elementi verificati",
                                           "Intact · %lld item verified", "Intact · %lld items verified"),
    "Le altre %lld voci sono integre e si possono estrarre.": ("L'altra voce è integra e si può estrarre.", "Le altre %lld voci sono integre e si possono estrarre.",
                                                               "The other entry is intact and can be extracted.", "The other %lld entries are intact and can be extracted."),
    "circa %lld minuti": ("circa %lld minuto", "circa %lld minuti", "about %lld minute", "about %lld minutes"),
    "circa %lld secondi": ("circa %lld secondo", "circa %lld secondi", "about %lld second", "about %lld seconds"),
    "%lld lavori": ("%lld lavoro", "%lld lavori", "%lld job", "%lld jobs"),
    "%lld elementi · %@ in %@": ("%lld elemento · %@ in %@", "%lld elementi · %@ in %@", "%lld item · %@ in %@", "%lld items · %@ in %@"),
    "%lld integre · 0 errori": ("%lld integra · 0 errori", "%lld integre · 0 errori", "%lld intact · 0 errors", "%lld intact · 0 errors"),
    "Tutte le %lld voci sono integre": ("L'unica voce è integra", "Tutte le %lld voci sono integre", "The only entry is intact", "All %lld entries are intact"),
    "%lld lavori attivi": ("%lld lavoro attivo", "%lld lavori attivi", "%lld active job", "%lld active jobs"),
    "Comprimi %lld elementi": ("Comprimi %lld elemento", "Comprimi %lld elementi", "Compress %lld Item", "Compress %lld Items"),
    "BGZF · %lld blocchi · marcatore di fine MANCANTE (file troncato?)": (
        "BGZF · %lld blocco · marcatore di fine MANCANTE (file troncato?)", "BGZF · %lld blocchi · marcatore di fine MANCANTE (file troncato?)",
        "BGZF · %lld block · end marker MISSING (truncated file?)", "BGZF · %lld blocks · end marker MISSING (truncated file?)"),
    "BGZF · %lld blocchi · marcatore di fine presente": (
        "BGZF · %lld blocco · marcatore di fine presente", "BGZF · %lld blocchi · marcatore di fine presente",
        "BGZF · %lld block · end marker present", "BGZF · %lld blocks · end marker present"),
    "rapporto %lld%%": None,
    "%lld file": ("%lld file", "%lld file", "%lld file", "%lld files"),
    "%lld saltati": ("%lld saltato", "%lld saltati", "%lld skipped", "%lld skipped"),
    "%lld elementi · %@ → %@ (%lld%%)": ("%lld elemento · %@ → %@ (%lld%%)", "%lld elementi · %@ → %@ (%lld%%)",
                                          "%lld item · %@ → %@ (%lld%%)", "%lld items · %@ → %@ (%lld%%)"),
    "%lld archivi integri": ("%lld archivio integro", "%lld archivi integri", "%lld intact archive", "%lld intact archives"),
    "… e altri %lld elementi": ("… e un altro elemento", "… e altri %lld elementi", "… and one more item", "… and %lld more items"),
    '%lld cartelle': ('%lld cartella', '%lld cartelle', '%lld folder', '%lld folders'),
    '%lld modifiche non firmate': ('%lld modifica non firmata', '%lld modifiche non firmate', '%lld unsigned change', '%lld unsigned changes'),
}
EN["rapporto %lld%%"] = "ratio %lld%%"
EN["solo lettura"] = "read only"
EN["Riconoscimenti"] = "Acknowledgements"
EN["Testo delle licenze non trovato."] = "License text not found."
EN["%@ letture su %lld sequenze di riferimento. Per leggerle, convertilo in BAM con il riferimento FASTA usato per scriverlo."] = "%@ reads on %lld reference sequences. To read them, convert it to BAM with the reference FASTA it was written with."
EN["Allineamenti"] = "Alignments"
EN["ML-KEM-1024"] = "ML-KEM-1024"
EN["Post-quantum, livello alto (ML-DSA-87, Xipper 3.7)"] = "Post-Quantum, High Level (ML-DSA-87, Xipper 3.7)"

# 3.7: identities in the Secure Enclave (kem 3)
EN["Nel Secure Enclave, livello alto (non copiabile, Xipper 3.7)…"] = "In the Secure Enclave, High Level (Cannot Be Copied, Xipper 3.7)…"
EN["Identità nel Secure Enclave"] = "Identity in the Secure Enclave"
EN["%@ (questo Mac)"] = "%@ (this Mac)"
EN["L'identità nasce nel Secure Enclave di questo Mac e non ne esce mai: nessuno può copiarla, nemmeno tu. Chiunque può mandarti archivi con la sua chiave pubblica, ma solo questo Mac li apre: se il Mac si rompe, viene inizializzato o sostituito, quegli archivi non si aprono più con lei. Dai sempre anche un'altra chiave o una password per gli archivi importanti. ML-KEM-1024 + P-256 (post-quantum, livello alto); chi ti manda l'archivio deve avere Xipper 3.7 o successivo."] = "The identity is made in this Mac’s Secure Enclave and never leaves it: nobody can copy it, not even you. Anyone can send you archives with its public key, but only this Mac opens them: if the Mac breaks, is erased or replaced, those archives no longer open with it. For important archives always give another key or a password too. ML-KEM-1024 + P-256 (post-quantum, high level); whoever sends you the archive needs Xipper 3.7 or later."
# 3.7: composite signatures with a certificate or the Secure Enclave
EN["Nel Secure Enclave, livello alto (ML-DSA-87, Xipper 3.7)…"] = "In the Secure Enclave, High Level (ML-DSA-87, Xipper 3.7)…"
EN["Insieme al certificato firma anche"] = "Together with the Certificate Also Sign With"
EN["Nessuna chiave (solo il certificato)"] = "No Key (Certificate Only)"
EN["Secure Enclave, livello alto"] = "Secure Enclave, high level"
EN["La chiave nasce nel Secure Enclave di questo Mac e non ne esce mai: nessuno può copiarla, nemmeno tu. Se il Mac si rompe, viene inizializzato o sostituito, la chiave è persa: le firme già fatte restano verificabili, ma non potrai firmare altro con lei. Firma insieme con P-256 e ML-DSA-87 (post-quantum, livello alto); per verificare serve Xipper 3.7 o successivo."] = "The key is made in this Mac’s Secure Enclave and never leaves it: nobody can copy it, not even you. If the Mac breaks, is erased or replaced, the key is lost: signatures already made stay verifiable, but you cannot sign anything else with it. It signs with P-256 and ML-DSA-87, high level together (post-quantum); verifying needs Xipper 3.7 or later."
EN["Con una chiave di firma, ogni archivio XIZ e ogni modifica portano la tua firma: chiunque può verificare chi ha cambiato cosa e quando. Le chiavi post-quantum (xizsigpq1…) firmano insieme con Ed25519 e ML-DSA-65: la firma regge finché regge uno dei due, anche contro i computer quantistici futuri; per verificarla serve Xipper 3.2 o successivo. Una chiave nel Secure Enclave (xizsigse1…) non esce mai da questo Mac: nessuno può copiarla, ma si perde con il Mac; per verificarla serve Xipper 3.3. Con un certificato (anche su smart card) la firma porta il tuo nome certificato; affiancandogli una chiave post-quantum, ogni firma porta entrambe e regge anche contro i computer quantistici futuri (serve Xipper 3.7 per verificarla). La marca temporale (RFC 3161) è facoltativa ed è l'unico caso in cui Xipper contatta un server per firmare."] = "With a signing key, every XIZ archive and every change carries your signature: anyone can check who changed what and when. A key in the Secure Enclave (xizsigse1…) never leaves this Mac: nobody can copy it, but it is lost with the Mac; verifying it needs Xipper 3.3. With a certificate (also on a smart card) the signature carries your certified name; paired with a post-quantum key, every signature carries both and also holds against future quantum computers (checking it needs Xipper 3.7). The time-stamp (RFC 3161) is optional and is the only time Xipper contacts a server to sign."
EN["Post-quantum, livello alto (ML-KEM-1024, Xipper 3.7)"] = "Post-Quantum, High Level (ML-KEM-1024, Xipper 3.7)"
EN["Post-quantum, livello alto (XIZ 1.15)"] = "Post-quantum, high level (XIZ 1.15)"
EN["Post-quantum, livello alto: %@"] = "Post-quantum, high level: %@"
EN["post-quantum, livello alto"] = "post-quantum, high level"
EN["%@ · %lld firme"] = "%1$@ · %2$lld signatures"
EN["Chi conserva una copia oggi potrà aprire con un computer quantistico quello che apre %@, che usa chiavi X25519. Per proteggerlo, cifra di nuovo l'archivio con chiavi X-Wing."] = "Whoever keeps a copy today will be able to open, with a quantum computer, what %@ opens: it uses X25519 keys. To protect it, encrypt the archive again with X-Wing keys."
EN["Chiave classica: un computer quantistico potrebbe aprire quello che apre"] = "Classical key: a quantum computer could open what it opens"
EN["Firma classica: un computer quantistico potrebbe falsificarla"] = "Classical signature: a quantum computer could forge it"
EN["Firmata solo con la metà Ed25519 di una chiave ibrida, senza la parte post-quantum: non è una firma post-quantum di quella chiave."] = "Signed with only the Ed25519 half of a hybrid key, without the post-quantum part: not a post-quantum signature of that key."
EN["Non post-quantum: %@ usa chiavi X25519. Chi conserva una copia dell'archivio potrà aprire con un computer quantistico quello che queste chiavi aprono. Meglio chiavi X-Wing (xizpq1…)."] = "Not post-quantum: %@ uses X25519 keys. Whoever keeps a copy of the archive will be able to open, with a quantum computer, what these keys open. X-Wing keys (xizpq1…) are better."
EN["Ogni accesso è una password, un file chiave o una chiave X-Wing: resiste a un computer quantistico"] = "Every way in is a password, a key file or an X-Wing key: it resists a quantum computer"
EN["Parziale"] = "Partial"
EN["Post-quantum"] = "Post-quantum"
EN["Rifiuta le chiavi X25519: ogni accesso deve essere una password o una chiave X-Wing, così l'archivio resiste a un computer quantistico."] = "Refuse X25519 keys: every way in must be a password or an X-Wing key, so the archive resists a quantum computer."
EN["Solo post-quantum"] = "Post-Quantum Only"
EN["Solo post-quantum: %@ usa chiavi X25519. Usa chiavi X-Wing (xizpq1…) o una password."] = "Post-quantum only: %@ uses X25519 keys. Use X-Wing keys (xizpq1…) or a password."
EN["X25519"] = "X25519"
EN["BAM con il riferimento FASTA usato per scrivere il CRAM"] = "BAM, with the reference FASTA the CRAM was written with"
EN["CRAM 3.1 con il riferimento FASTA su cui sono allineate le letture: di solito il 30–50% più piccolo"] = "CRAM 3.1, with the reference FASTA the reads were aligned to: usually 30–50% smaller"
EN["Container"] = "Containers"
EN["Conversione in BAM…"] = "Converting to BAM…"
EN["Conversione in CRAM…"] = "Converting to CRAM…"
EN["Converti in BAM…"] = "Convert to BAM…"
EN["Converti in CRAM…"] = "Convert to CRAM…"
EN["Crea indice (.bai)"] = "Create index (.bai)"
EN["Crea indice (.crai)"] = "Create index (.crai)"
EN["Creazione dell'indice…"] = "Creating the index…"
EN["Impossibile convertire “%@”"] = "Could not convert “%@”"
EN["Impossibile creare l'indice di “%@”"] = "Could not create the index of “%@”"
EN["Letture"] = "Reads"
EN["Ordinamento"] = "Sort order"
EN["Read group"] = "Read groups"
EN["Scegli il riferimento FASTA su cui sono state allineate le letture"] = "Choose the reference FASTA the reads were aligned to"
EN["Scegli il riferimento FASTA usato per scrivere il CRAM"] = "Choose the reference FASTA the CRAM was written with"
EN["Sequenze di riferimento"] = "Reference sequences"
EN["Usa riferimento"] = "Use reference"
EN["%@ letture"] = "%@ reads"
EN["%lld sequenze di riferimento (%@)"] = "%lld reference sequences (%@)"
EN["ordinamento %@"] = "sorted by %@"
EN["Altri metodi ZIP"] = "More ZIP methods"
EN["LZMA (più piccolo, 7-Zip/WinZip)"] = "LZMA (smaller, 7-Zip/WinZip)"
EN["bzip2 (7-Zip/WinZip)"] = "bzip2 (7-Zip/WinZip)"
EN["xz (più piccolo, 7-Zip/WinZip)"] = "xz (smaller, 7-Zip/WinZip)"
EN["ZIP · %@"] = "ZIP · %@"
EN["Altro con Xipper"] = "More with Xipper"
EN["Decomprimi %lld archivi"] = "Decompress %lld archives"
EN["Decomprimi gli archivi"] = "Decompress the archives"
EN["Decomprimi “%@”"] = "Decompress “%@”"

EN["%@ di %@: %lld%%"] = "%1$@ of %2$@: %3$lld%%"
EN["Archivi danneggiati"] = "Damaged archives"
EN["Archivi riparati"] = "Archives repaired"
EN["Avanzamento"] = "Progress"
EN["Avanzamento di %@"] = "Progress of %@"
EN["Controlla ogni mese gli archivi XIZ con i dati di recupero"] = "Check XIZ archives with recovery data every month"
EN["Controlla ora"] = "Check Now"
EN["Controllo in corso…"] = "Checking…"
EN["Prova d'esistenza"] = "Proof of Existence"
EN["Registro %lld"] = "Record %lld"
EN["Registro"] = "Record"
EN["Valido"] = "Valid"
EN["Non valido"] = "Not valid"
EN["Da rinnovare entro il %@"] = "Renew by %@"
EN["Nessuna. Una marca temporale rinnovabile (RFC 4998), in un file accanto all'archivio, prova che esisteva già oggi, anche quando le firme e gli algoritmi di oggi non basteranno più."] = "None. A renewable time-stamp (RFC 4998), in a file next to the archive, proves that it already existed today, even when today's signatures and algorithms are no longer enough."
EN["Marca ora"] = "Time-Stamp Now"
EN["Chiede una marca temporale per l'archivio com'è adesso"] = "Asks for a time-stamp of the archive as it is now"
EN["Rinnova"] = "Renew"
EN["Aggiunge una marca su quelle già presenti, prima che scada il certificato dell'autorità"] = "Adds a time-stamp over the existing ones, before the authority's certificate expires"
EN["Serve un'autorità di marcatura temporale: Impostazioni › Chiavi."] = "A time-stamp authority is needed: Settings › Keys."
EN["Esisteva il %@"] = "Existed on %@"
EN["copre fino alla versione %lld di %lld"] = "covers up to version %lld of %lld"
EN["Dati di recupero dentro l'archivio: servono a ripararlo se si danneggia, anche senza password"] = "Recovery data inside the archive: it repairs the archive if it gets damaged, even without the password"
EN["Dentro l'archivio"] = "Inside the archive"
EN["Estrazione fermata: %@ supera il limite di sicurezza sulla compressione."] = "Extraction stopped: %@ exceeds the compression safety limit."
EN["I dati di recupero non bastano a riparare %@. Fanne una nuova copia da un'altra fonte, se ce l'hai."] = "The recovery data is not enough to repair %@. Make a new copy from another source, if you have one."
EN["In background rilegge ogni archivio creato o protetto da Xipper e ripara da solo i danni che i dati di recupero coprono. Archivi seguiti: %lld."] = "In the background, rereads every archive Xipper created or protected and repairs on its own any damage the recovery data covers. Archives followed: %lld."
EN["L'archivio contiene dati di recupero: «Ripara» ricostruisce le parti danneggiate, se il danno non supera la ridondanza."] = "The archive contains recovery data: “Repair” rebuilds the damaged parts, if the damage does not exceed the redundancy."
EN["La verifica periodica ha trovato e riparato dei danni in %@."] = "The periodic check found and repaired damage in %@."
EN["Lavoro annullato: %@ di %@"] = "Job cancelled: %1$@ of %2$@"
EN["Lavoro avviato: %@ di %@"] = "Job started: %1$@ of %2$@"
EN["Lavoro completato: %@ di %@. %@"] = "Job completed: %1$@ of %2$@. %3$@"
EN["Lavoro non riuscito: %@ di %@. %@"] = "Job failed: %1$@ of %2$@. %3$@"
EN["Negli archivi XIZ i dati di recupero stanno dentro l'archivio e lo seguono in ogni copia; per gli altri formati sono file .par2 accanto, compatibili con par2cmdline e MultiPar. Se l'archivio si danneggia, Xipper lo ripara finché il danno non supera la ridondanza scelta."] = "In XIZ archives the recovery data is inside the archive and travels with every copy; for the other formats it is .par2 files alongside, compatible with par2cmdline and MultiPar. If the archive gets damaged, Xipper repairs it as long as the damage does not exceed the chosen redundancy."
EN["Password richiesta: %@ è protetto da password."] = "Password required: %@ is password protected."
EN["Ripara fino a %lld punti danneggiati, anche senza password"] = "Repairs up to %lld damaged spots, even without the password"
EN["Velocità"] = "Speed"
EN["%@: la chiave pubblica non è valida (xizpq1… o xizpk1…)."] = "%@: the public key is not valid (xizpq1… or xizpk1…)."
EN["Chi vuole mandarti un archivio XIZ usa la tua chiave pubblica: solo tu potrai aprire le cartelle destinate a te. Le identità post-quantum (xizpq1…) resistono anche ai computer quantistici futuri; chi ti manda l'archivio deve avere Xipper 3.0 o successivo. Le classiche (xizpk1…) funzionano con tutte le versioni."] = "To send you an XIZ archive, people use your public key: only you can open the folders meant for you. Post-quantum identities (xizpq1…) also resist future quantum computers; the sender needs Xipper 3.0 or later. Classic ones (xizpk1…) work with every version."
EN["Classica (X25519)"] = "Classic (X25519)"
EN["Post-quantum (consigliata)"] = "Post-quantum (recommended)"
EN["post-quantum"] = "post-quantum"
EN["xizpq1… o xizpk1…"] = "xizpq1… or xizpk1…"
EN["%@ (versione %lld)"] = "%@ (version %lld)"
EN["%lld file nuovi, %lld cambiati, %lld da togliere."] = "%lld new files, %lld changed, %lld to remove."
EN["Aggiorna"] = "Update"
EN["Aggiorna da una cartella…"] = "Update from a Folder…"
EN["Aggiornare l'archivio?"] = "Update the archive?"
EN["Aggiunge i file nuovi o cambiati e toglie quelli che non ci sono più, in una nuova versione"] = "Adds new or changed files and removes those that are gone, in a new version"
EN["Apri questa versione in sola lettura: puoi sfogliarla, estrarla o montarla"] = "Open this version read-only: you can browse, extract or mount it"
EN["L'archivio è già aggiornato."] = "The archive is already up to date."
EN["La versione attuale resta disponibile in «Versioni»."] = "The current version stays available in “Versions”."
EN["Scegli le cartelle da cui è stato creato l'archivio: Xipper aggiunge i file nuovi o cambiati e toglie quelli che non ci sono più."] = "Choose the folders the archive was created from: Xipper adds new or changed files and removes those that are gone."
EN["Una sola versione: ogni modifica ne aggiunge una, e quelle precedenti restano consultabili."] = "Only one version: every change adds one, and the earlier ones stay available."
EN["Versione %lld"] = "Version %lld"
EN["Versione %lld (attuale)"] = "Version %lld (current)"
EN["Versioni"] = "Versions"
EN["Codec di Apple (LZRAVEN e LZMESH)"] = "Apple codecs (LZRAVEN and LZMESH)"
EN["«Massimo» circa 7% più piccolo di LZMA2 e più veloce da aprire, gli altri livelli più compatti di zstd alla stessa velocità. Gli archivi si aprono solo con Xipper 3.0 o successivo su macOS 27 o successivo."] = "“Maximum” about 7% smaller than LZMA2 and faster to open, the other levels more compact than zstd at the same speed. Archives open only with Xipper 3.0 or later on macOS 27 or later."
EN["PNG, PDF e documenti più piccoli"] = "Smaller PNGs, PDFs and documents"
EN["Immagini PNG, PDF e documenti Office ed EPUB circa il 15% più piccoli senza perdere nulla: all'estrazione ogni file torna identico byte per byte. Compressione ed estrazione di questi file più lente. Si leggono solo con Xipper 3.0 o successivo."] = "PNG images, PDFs and Office and EPUB documents about 15% smaller without losing anything: on extraction every file comes back identical byte for byte. Slower compression and extraction of these files. Readable only with Xipper 3.0 or later."
EN["Foto JPEG più piccole"] = "Smaller JPEG photos"
EN["Circa il 20% in meno senza perdere nulla: all'estrazione ogni foto torna identica byte per byte. Compressione ed estrazione delle foto più lente. Si leggono solo con Xipper 2.7 o successivo."] = "About 20% smaller with nothing lost: on extraction every photo comes back identical, byte for byte. Compressing and extracting photos is slower. Readable only with Xipper 2.7 or later."
EN["%@ in corso…"] = "%@ in progress…"
EN["inspector.fileCount"] = "Files"
EN["%lld riparati, %lld non riparabili"] = "%1$lld repaired, %2$lld not repairable"


def unit(value):
    return {"stringUnit": {"state": "translated", "value": value}}


def plural(one, other):
    return {"variations": {"plural": {"one": unit(one), "other": unit(other)}}}


missing = []
for catalog in sorted(pathlib.Path("App").glob("*/Localizable.xcstrings")):
    data = json.loads(catalog.read_text())
    for key, entry in data["strings"].items():
        if entry.get("shouldTranslate") is False:
            continue
        locs = entry.setdefault("localizations", {})
        if key in PLURAL and PLURAL[key]:
            it1, itn, en1, enn = PLURAL[key]
            locs["it"] = plural(it1, itn)
            locs["en"] = plural(en1, enn)
        elif key in EN:
            locs["en"] = unit(EN[key])
        elif key in SAME:
            locs["en"] = unit(key)
        elif "en" not in locs:  # translated in the catalog itself
            missing.append(f"{catalog.parent.name}: {key!r}")
    catalog.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True, separators=(",", " : ")) + "\n")

if missing:
    print("Missing English translations:", *missing, sep="\n  ")
    sys.exit(1)
print("All strings translated.")
