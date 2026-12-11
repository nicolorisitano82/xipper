#!/usr/bin/env python3
"""Builds the SEO parts of the GitHub Pages site in docs/ (https://nicolorisitano82.github.io/xipper/).

- docs/index.html: the block between <!-- seo:head --> markers (canonical, hreflang, Open Graph,
  icons, JSON-LD) and the guides and FAQ sections between <!-- seo:guides --> markers.
- One page per search intent, in English (docs/<slug>/) and Italian (docs/it/<slug>/), plus the
  Italian home page (docs/it/), all with the home page's stylesheet.
- docs/sitemap.xml and docs/robots.txt.

The version comes from App/Xipper.xcodeproj (MARKETING_VERSION). Run it after changing a page or
releasing a version:  python3 scripts/make-site.py
"""
import datetime
import html
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
BASE = "https://nicolorisitano82.github.io/xipper/"
REPO = "https://github.com/nicolorisitano82/xipper"
DOWNLOAD = REPO + "/releases/latest"
WINDOWS = REPO + "/releases/tag/windows-v0.8.0"
TODAY = datetime.date.today().isoformat()
VERSION = re.search(r"MARKETING_VERSION = ([^;]+);", (ROOT / "App/Xipper.xcodeproj/project.pbxproj").read_text()).group(1)
OG_IMAGE = BASE + "screenshots/archivio.png"

# --------------------------------------------------------------------------------------------
# Pages. Each entry: slug per language, title (≤ 60 chars), description (≤ 160 chars), h1, lead,
# sections (h2, paragraphs or ("ul", items)), faq [(q, a)], related slugs (English keys).
# Facts only from docs/README-USER.en.md and the home page.
# --------------------------------------------------------------------------------------------
PAGES = {
    "open-rar-on-mac": {
        "en": dict(
            slug="open-rar-on-mac",
            title="How to open RAR files on Mac (RAR5 too) — Xipper",
            description="Open and extract RAR and RAR5 archives on macOS, encrypted and multi-volume ones included, with Xipper: free, native for Apple Silicon, in the Finder.",
            h1="Open RAR files on a Mac",
            lead="macOS can't open RAR archives on its own: Archive Utility only knows ZIP, tar and a few others. Xipper opens RAR and RAR5 archives natively on Apple Silicon, straight from the Finder.",
            sections=[
                ("Extract a RAR from the Finder", [
                    "Install Xipper, enable its Finder extension when it asks, then right-click the .rar file and choose <strong>Decompress</strong>. The files appear next to the archive; Xipper works in the background and closes when it's done.",
                    "Double-click the archive instead to browse it first: preview any file with the space bar, drag single files out, or extract only what you need.",
                ]),
                ("What Xipper supports", [("ul", [
                    "RAR 4 and RAR5 archives, read-only.",
                    "Multi-volume archives (<code>.part1.rar</code>, <code>.r00</code>…).",
                    "Encrypted RAR5 archives, with their password (saved in the Keychain if you want, unlocked with Touch ID).",
                    "Safe extraction: nothing is written outside the destination folder, zip bombs are blocked and downloaded files keep their quarantine flag.",
                    "The RAR decoder runs in a separate, sandboxed process: a malformed archive can't take Xipper down.",
                ])]),
                ("Convert RAR to ZIP or 7z", [
                    "Once a RAR is open, <strong>Change Format…</strong> rewrites it as ZIP, 7z, tar or XIZ, and Xipper verifies the new archive before giving it the name. From Terminal: <code>xipper convert archive.rar --to zip</code>.",
                ]),
            ],
            faq=[
                ("Is Xipper free?", "Yes. Xipper is free and open source under the MIT license, with no account and no telemetry."),
                ("Can Xipper create RAR archives?", "No. RAR is a proprietary format and Xipper only reads it. To send files, use ZIP (works everywhere), 7z (smaller) or XIZ (per-folder access)."),
                ("Does it open encrypted RAR 4 archives?", "Not yet: encrypted RAR5 archives open with their password, encrypted RAR 4 and encrypted multi-volume archives don't."),
            ],
            related=["7z-on-mac", "archive-utility-alternative", "compress-files-mac"],
        ),
        "it": dict(
            slug="aprire-file-rar-mac",
            title="Come aprire i file RAR su Mac (anche RAR5) — Xipper",
            description="Apri ed estrai archivi RAR e RAR5 su macOS, anche cifrati e multivolume, con Xipper: gratuito, nativo per Apple Silicon, direttamente dal Finder.",
            h1="Aprire i file RAR su Mac",
            lead="macOS da solo non apre i RAR: Utility Archivio conosce ZIP, tar e pochi altri formati. Xipper apre gli archivi RAR e RAR5 in modo nativo su Apple Silicon, direttamente dal Finder.",
            sections=[
                ("Estrarre un RAR dal Finder", [
                    "Installa Xipper, attiva l'estensione del Finder quando te lo chiede, poi fai clic destro sul file .rar e scegli <strong>Decomprimi</strong>. I file compaiono accanto all'archivio; Xipper lavora in background e si chiude a lavoro finito.",
                    "Con un doppio clic invece sfogli l'archivio: anteprima di ogni file con la barra spaziatrice, trascini fuori i singoli file o estrai solo quello che ti serve.",
                ]),
                ("Cosa supporta Xipper", [("ul", [
                    "Archivi RAR 4 e RAR5, in sola lettura.",
                    "Archivi multivolume (<code>.part1.rar</code>, <code>.r00</code>…).",
                    "RAR5 cifrati, con la loro password (salvabile nel Portachiavi e sbloccabile con Touch ID).",
                    "Estrazione sicura: niente viene scritto fuori dalla cartella di destinazione, le zip bomb vengono bloccate e i file scaricati mantengono la quarantena.",
                    "Il decoder RAR gira in un processo separato e isolato: un archivio malformato non fa chiudere Xipper.",
                ])]),
                ("Convertire RAR in ZIP o 7z", [
                    "Con il RAR aperto, <strong>Cambia formato…</strong> lo riscrive come ZIP, 7z, tar o XIZ, e Xipper verifica il nuovo archivio prima di dargli il nome. Dal Terminale: <code>xipper convert archivio.rar --to zip</code>.",
                ]),
            ],
            faq=[
                ("Xipper è gratuito?", "Sì. Xipper è gratuito e open source con licenza MIT, senza account e senza telemetria."),
                ("Xipper può creare archivi RAR?", "No. RAR è un formato proprietario e Xipper lo legge soltanto. Per inviare file usa ZIP (funziona ovunque), 7z (più piccolo) o XIZ (accesso per cartella)."),
                ("Apre i RAR 4 cifrati?", "Non ancora: i RAR5 cifrati si aprono con la password, i RAR 4 cifrati e i multivolume cifrati no."),
            ],
        ),
    },
    "7z-on-mac": {
        "en": dict(
            slug="7z-on-mac",
            title="7-Zip for Mac: create and open 7z files — Xipper",
            description="Create, open, edit and encrypt 7z archives on macOS with a native app for Apple Silicon. AES-256 with encrypted names, multi-threaded LZMA2, free.",
            h1="Create and open 7z files on a Mac",
            lead="7-Zip's own Mac build is a command-line tool. Xipper gives the 7z format a native Mac app: create, open, edit and encrypt 7z archives from the Finder, with LZMA2 tuned for Apple Silicon.",
            sections=[
                ("Make a 7z", [
                    "Drop files on Xipper's window, pick <strong>7z</strong>, a level and an optional password. With a password, Xipper uses AES-256 and encrypts the file names too, so nobody can see what's inside without it.",
                    "Compression is multi-threaded LZMA2 with the ARM64 filter for executables; decompression uses 7-Zip's ARM64 assembly decoder.",
                ]),
                ("Edit a 7z without extracting it", [
                    "Rename, delete or add files directly in the archive. Xipper keeps untouched data as it is: in a solid 7z only the blocks you change are compressed again.",
                ]),
                ("Convert between 7z and ZIP", [
                    "<strong>Change Format…</strong> turns a ZIP into a 7z and back by copying the compressed bytes when the method allows it, so it's fast and lossless. The new archive is verified before it replaces anything.",
                ]),
            ],
            faq=[
                ("Can Windows users open my 7z?", "Yes, with 7-Zip, NanaZip or any tool that reads 7z. Xipper writes standard 7z archives."),
                ("Does Xipper open self-extracting 7z (.exe)?", "Yes, it reads the 7z archive inside self-extracting files, as well as empty 7z archives and the IA64 filter."),
                ("Is there a command-line version?", "Yes: <code>xipper create -f 7z out.7z folder/</code>, <code>xipper extract</code>, <code>xipper convert</code>. It's installed from the app on first launch."),
            ],
            related=["password-protect-zip-mac", "compress-files-mac", "open-rar-on-mac"],
        ),
        "it": dict(
            slug="7z-su-mac",
            title="7-Zip per Mac: creare e aprire file 7z — Xipper",
            description="Crea, apri, modifica e cifra archivi 7z su macOS con un'app nativa per Apple Silicon. AES-256 con nomi cifrati, LZMA2 multi-thread, gratuita.",
            h1="Creare e aprire file 7z su Mac",
            lead="La versione Mac di 7-Zip è solo a riga di comando. Xipper dà al formato 7z un'app Mac nativa: crei, apri, modifichi e cifri archivi 7z dal Finder, con LZMA2 ottimizzato per Apple Silicon.",
            sections=[
                ("Creare un 7z", [
                    "Trascina i file sulla finestra di Xipper, scegli <strong>7z</strong>, il livello e se vuoi una password. Con la password Xipper usa AES-256 e cifra anche i nomi dei file: senza password non si vede nemmeno cosa c'è dentro.",
                    "La compressione è LZMA2 multi-thread con il filtro ARM64 per gli eseguibili; la decompressione usa il decoder in assembly ARM64 di 7-Zip.",
                ]),
                ("Modificare un 7z senza estrarlo", [
                    "Rinomina, elimina o aggiungi file direttamente nell'archivio. Xipper lascia com'è quello che non cambia: in un 7z solido vengono ricompressi solo i blocchi toccati.",
                ]),
                ("Convertire tra 7z e ZIP", [
                    "<strong>Cambia formato…</strong> trasforma uno ZIP in 7z e viceversa copiando i byte compressi quando il metodo lo consente: veloce e senza perdite. Il nuovo archivio viene verificato prima di sostituire qualcosa.",
                ]),
            ],
            faq=[
                ("Chi usa Windows può aprire il mio 7z?", "Sì, con 7-Zip, NanaZip o qualsiasi programma che legge i 7z. Xipper scrive archivi 7z standard."),
                ("Xipper apre i 7z autoestraenti (.exe)?", "Sì, legge l'archivio 7z contenuto nei file autoestraenti, oltre ai 7z vuoti e al filtro IA64."),
                ("C'è una versione a riga di comando?", "Sì: <code>xipper create -f 7z out.7z cartella/</code>, <code>xipper extract</code>, <code>xipper convert</code>. Si installa dall'app al primo avvio."),
            ],
        ),
    },
    "password-protect-zip-mac": {
        "en": dict(
            slug="password-protect-zip-mac",
            title="Password-protect a ZIP on Mac (AES-256) — Xipper",
            description="Create password-protected ZIP, 7z and XIZ archives on macOS with AES-256. Strength meter, passphrase generator, Keychain and Touch ID. Free.",
            h1="Password-protect a ZIP file on a Mac",
            lead="Archive Utility can't add a password to a ZIP. Xipper can, with AES-256, from the same window you use to compress, and it tells you how strong your password really is.",
            sections=[
                ("How to do it", [("ul", [
                    "Drop the files on Xipper's window.",
                    "Pick <strong>ZIP</strong> (or 7z, or XIZ) and type a password.",
                    "Press <strong>Compress</strong>. The archive is encrypted with AES-256; 7-Zip, WinZip and Xipper on any Mac open it.",
                ])]),
                ("A password that holds", [
                    "Under the password, <strong>Strength</strong> estimates with zxcvbn how many guesses it takes and how long 1000 GPUs would need. <strong>Generate Secure Password</strong> offers a 6-word passphrase (77 bits) that's easy to type and to dictate over the phone.",
                    "Passwords can be saved in the Keychain and unlocked with Touch ID, so you don't have to remember them for your own archives.",
                ]),
                ("When ZIP isn't enough", [
                    "ZIP encryption hides the content but not the file names. 7z with a password hides the names too. XIZ goes further: Argon2id with AES-256-GCM, a password bound to a key file, public-key recipients (post-quantum included) and per-folder access, where each person sees only their own folders.",
                ]),
            ],
            faq=[
                ("Will Windows open my encrypted ZIP?", "Yes with 7-Zip, WinZip or WinRAR. File Explorer's built-in ZIP support may not open AES-encrypted ZIPs; for that case Xipper can use the old ZipCrypto method on request, which is weak."),
                ("Can I use the command line?", "Yes: <code>xipper create -p secret.zip files/</code> asks for the password, and <code>xipper passphrase</code> makes a passphrase."),
                ("What if I forget the password?", "There's no back door: without the password the content can't be recovered. Save it in the Keychain or in a password manager."),
            ],
            related=["encrypted-archive-per-folder-access", "zip-for-windows-from-mac", "7z-on-mac"],
        ),
        "it": dict(
            slug="zip-con-password-mac",
            title="Creare uno ZIP con password su Mac (AES-256) — Xipper",
            description="Crea archivi ZIP, 7z e XIZ protetti da password su macOS con AES-256. Misuratore di robustezza, generatore di passphrase, Portachiavi e Touch ID. Gratis.",
            h1="Creare uno ZIP con password su Mac",
            lead="Utility Archivio non sa mettere una password a uno ZIP. Xipper sì, con AES-256, dalla stessa finestra con cui comprimi, e ti dice quanto è davvero robusta la password.",
            sections=[
                ("Come si fa", [("ul", [
                    "Trascina i file sulla finestra di Xipper.",
                    "Scegli <strong>ZIP</strong> (o 7z, o XIZ) e scrivi una password.",
                    "Premi <strong>Comprimi</strong>. L'archivio è cifrato con AES-256; lo aprono 7-Zip, WinZip e Xipper su qualsiasi Mac.",
                ])]),
                ("Una password che regge", [
                    "Sotto la password, <strong>Robustezza</strong> stima con zxcvbn quanti tentativi servono e quanto impiegherebbero 1000 GPU. <strong>Genera password sicura</strong> propone una frase di 6 parole italiane (77 bit), facile da scrivere e da dettare al telefono.",
                    "Le password si possono salvare nel Portachiavi e sbloccare con Touch ID, così non devi ricordarle per i tuoi archivi.",
                ]),
                ("Quando lo ZIP non basta", [
                    "La cifratura ZIP nasconde il contenuto ma non i nomi dei file. Il 7z con password nasconde anche i nomi. XIZ va oltre: Argon2id con AES-256-GCM, password legata a un file chiave, destinatari con chiave pubblica (anche post-quantum) e accesso per cartella, dove ognuno vede solo le proprie cartelle.",
                ]),
            ],
            faq=[
                ("Windows apre il mio ZIP cifrato?", "Sì con 7-Zip, WinZip o WinRAR. Il supporto ZIP integrato in Esplora file potrebbe non aprire gli ZIP cifrati con AES; per quel caso Xipper può usare su richiesta il vecchio metodo ZipCrypto, che è debole."),
                ("Posso usare la riga di comando?", "Sì: <code>xipper create -p segreto.zip file/</code> chiede la password, e <code>xipper passphrase</code> genera una frase."),
                ("E se dimentico la password?", "Non esistono scorciatoie: senza password il contenuto non si recupera. Salvala nel Portachiavi o in un gestore di password."),
            ],
        ),
    },
    "zip-for-windows-from-mac": {
        "en": dict(
            slug="zip-for-windows-from-mac",
            title="Zip on Mac without __MACOSX and .DS_Store — Xipper",
            description="Make ZIP files on a Mac that open cleanly on Windows: no __MACOSX folders, no .DS_Store, NFC names, no names Windows can't extract. Free macOS app.",
            h1="Zip files on a Mac that look right on Windows",
            lead="A ZIP made with the Finder's Compress command carries a <code>__MACOSX</code> folder and <code>.DS_Store</code> files that Windows users see as junk. Xipper leaves them out.",
            sections=[
                ("What Xipper cleans up", [("ul", [
                    "No <code>__MACOSX</code> folder with resource forks.",
                    "No <code>.DS_Store</code> files.",
                    "File names in NFC, so accented letters (è, ñ, ü) look the same on Windows.",
                    "On request, no names Windows can't extract: <code>CON</code>, <code>NUL</code>, trailing dots and spaces, reserved characters like <code>: * ? \" &lt; &gt; |</code>.",
                ])]),
                ("From the Finder or Terminal", [
                    "Right-click files in the Finder and choose <strong>Compress</strong>: the ZIP appears next to them. In Terminal, <code>xipper create --windows-names report.zip Report/</code> does the same with the Windows-name check.",
                ]),
                ("Sending sensitive files to a PC", [
                    "Add a password (AES-256, opens with 7-Zip or WinZip), or use XIZ: the free <a href=\"" + WINDOWS + "\">Xipper XIZ for Windows</a> opens it on the other side.",
                ]),
            ],
            faq=[
                ("Why does the Finder add __MACOSX?", "It stores Mac metadata (resource forks, extended attributes) in a hidden folder so another Mac can restore them. Windows doesn't use it and shows it as a folder."),
            ],
            related=["password-protect-zip-mac", "open-xiz-on-windows", "archive-utility-alternative"],
        ),
        "it": dict(
            slug="zip-per-windows-da-mac",
            title="ZIP su Mac senza __MACOSX e .DS_Store — Xipper",
            description="Crea ZIP sul Mac che si aprono puliti su Windows: niente cartelle __MACOSX, niente .DS_Store, nomi NFC, nessun nome che Windows non sa estrarre. Gratis.",
            h1="ZIP dal Mac che su Windows si vedono puliti",
            lead="Uno ZIP fatto con «Comprimi» del Finder si porta dietro la cartella <code>__MACOSX</code> e i file <code>.DS_Store</code>, che chi usa Windows vede come spazzatura. Xipper li lascia fuori.",
            sections=[
                ("Cosa toglie Xipper", [("ul", [
                    "Niente cartella <code>__MACOSX</code> con le resource fork.",
                    "Niente file <code>.DS_Store</code>.",
                    "Nomi dei file in NFC, così le lettere accentate (è, à, ù) si vedono uguali su Windows.",
                    "Su richiesta, nessun nome che Windows non sa estrarre: <code>CON</code>, <code>NUL</code>, punti e spazi finali, caratteri riservati come <code>: * ? \" &lt; &gt; |</code>.",
                ])]),
                ("Dal Finder o dal Terminale", [
                    "Clic destro sui file nel Finder e scegli <strong>Comprimi</strong>: lo ZIP compare accanto. Dal Terminale, <code>xipper create --windows-names relazione.zip Relazione/</code> fa lo stesso con il controllo dei nomi per Windows.",
                ]),
                ("Inviare file riservati a un PC", [
                    "Aggiungi una password (AES-256, si apre con 7-Zip o WinZip), oppure usa XIZ: dall'altra parte lo apre <a href=\"" + WINDOWS + "\">Xipper XIZ per Windows</a>, gratuito.",
                ]),
            ],
            faq=[
                ("Perché il Finder aggiunge __MACOSX?", "Salva i metadati del Mac (resource fork, attributi estesi) in una cartella nascosta, per ripristinarli su un altro Mac. Windows non li usa e la mostra come una cartella."),
            ],
        ),
    },
    "archive-utility-alternative": {
        "en": dict(
            slug="archive-utility-alternative",
            title="Archive Utility alternative for Mac (free) — Xipper",
            description="A free, native alternative to Archive Utility, The Unarchiver, Keka and BetterZip: 7z, RAR, tar.zst, passwords, editing, PAR2 repair, Finder integration.",
            h1="A free Archive Utility alternative for Mac",
            lead="Archive Utility opens a handful of formats and has no settings worth the name. Xipper is a free, open-source archiver built natively for Apple Silicon, and it's about 20 times faster at making ZIPs.",
            sections=[
                ("Archive Utility vs Xipper", [("ul", [
                    "<strong>Speed:</strong> 0.33 s to create a 316 MB ZIP on an M3 Max, against 6.57 s for Archive Utility on the same files.",
                    "<strong>Formats:</strong> ZIP, 7z, tar (gz, bz2, xz, zst, lz4, br), Apple Archive, cpio and XIZ; RAR, ISO, UDF and DMG read-only.",
                    "<strong>Passwords:</strong> AES-256 for ZIP and 7z, AEA for Apple Archive, Argon2id for XIZ.",
                    "<strong>Editing:</strong> rename, delete and add files without extracting the archive.",
                    "<strong>Repair:</strong> PAR2 recovery data, compatible with par2cmdline and MultiPar.",
                    "<strong>Safety:</strong> blocks zip slip and zip bombs, keeps the quarantine flag, decodes RAR and 7z in a sandbox.",
                ])]),
                ("Built into macOS", [
                    "Finder extension with Compress and Decompress, Quick Actions, Quick Look previews and thumbnails for archives, Shortcuts actions, progress on the Dock icon and an optional menu bar extra. Finder actions run in the background and never overwrite anything.",
                ]),
                ("Compared with other Mac archivers", [
                    "Like The Unarchiver it opens RAR; like Keka and BetterZip it creates 7z and encrypted archives. On top of that it edits archives in place, mounts them as volumes, repairs them with PAR2 and has its own format, XIZ, with per-folder access and signed history. It's free, MIT-licensed and has no telemetry.",
                ]),
            ],
            faq=[
                ("Can Xipper be the default app for archives?", "Yes. On first launch it offers to become the default app for archives; you can change it later in the Finder's Get Info window."),
                ("Which Macs does it run on?", "Macs with Apple Silicon (M1 or later) on macOS 26 or later."),
                ("Is it on the Mac App Store?", "No. Download the DMG from GitHub Releases or install it with Homebrew: <code>brew trust nicolorisitano82/xipper</code>, then <code>brew install --cask nicolorisitano82/xipper/xipper</code>."),
            ],
            related=["open-rar-on-mac", "7z-on-mac", "mount-zip-as-volume"],
        ),
        "it": dict(
            slug="alternativa-utility-archivio",
            title="Alternativa a Utility Archivio per Mac (gratis) — Xipper",
            description="Alternativa gratuita e nativa a Utility Archivio, The Unarchiver, Keka e BetterZip: 7z, RAR, tar.zst, password, modifica, riparazione PAR2, Finder.",
            h1="Un'alternativa gratuita a Utility Archivio per Mac",
            lead="Utility Archivio apre pochi formati e non ha vere impostazioni. Xipper è un archiviatore gratuito e open source, nativo per Apple Silicon, ed è circa 20 volte più veloce a creare ZIP.",
            sections=[
                ("Utility Archivio e Xipper a confronto", [("ul", [
                    "<strong>Velocità:</strong> 0,33 s per creare uno ZIP da 316 MB su un M3 Max, contro 6,57 s di Utility Archivio sugli stessi file.",
                    "<strong>Formati:</strong> ZIP, 7z, tar (gz, bz2, xz, zst, lz4, br), Apple Archive, cpio e XIZ; RAR, ISO, UDF e DMG in sola lettura.",
                    "<strong>Password:</strong> AES-256 per ZIP e 7z, AEA per Apple Archive, Argon2id per XIZ.",
                    "<strong>Modifica:</strong> rinomini, elimini e aggiungi file senza estrarre l'archivio.",
                    "<strong>Riparazione:</strong> dati di recupero PAR2, compatibili con par2cmdline e MultiPar.",
                    "<strong>Sicurezza:</strong> blocca zip slip e zip bomb, mantiene la quarantena, decodifica RAR e 7z in un processo isolato.",
                ])]),
                ("Integrato in macOS", [
                    "Estensione del Finder con Comprimi e Decomprimi, Azioni rapide, anteprime Quick Look e miniature degli archivi, azioni di Comandi Rapidi, avanzamento sull'icona del Dock e icona opzionale nella barra dei menu. Le azioni dal Finder lavorano in background e non sovrascrivono mai nulla.",
                ]),
                ("Rispetto agli altri archiviatori per Mac", [
                    "Come The Unarchiver apre i RAR; come Keka e BetterZip crea 7z e archivi cifrati. In più modifica gli archivi sul posto, li monta come volumi, li ripara con PAR2 e ha un formato suo, XIZ, con accesso per cartella e cronologia firmata. È gratuito, con licenza MIT e senza telemetria.",
                ]),
            ],
            faq=[
                ("Xipper può essere l'app predefinita per gli archivi?", "Sì. Al primo avvio propone di diventarlo; puoi cambiarlo dopo dalla finestra Ottieni informazioni del Finder."),
                ("Su quali Mac funziona?", "Mac con Apple Silicon (M1 o successivi) con macOS 26 o successivo."),
                ("È sul Mac App Store?", "No. Scarica il DMG da GitHub Releases o installalo con Homebrew: <code>brew trust nicolorisitano82/xipper</code>, poi <code>brew install --cask nicolorisitano82/xipper/xipper</code>."),
            ],
        ),
    },
    "repair-corrupted-zip": {
        "en": dict(
            slug="repair-corrupted-zip",
            title="Repair a corrupted ZIP or 7z on Mac with PAR2 — Xipper",
            description="Protect archives with PAR2 recovery data and repair damaged ZIP, 7z and XIZ files on macOS, even after inserted or deleted bytes. par2cmdline compatible.",
            h1="Repair corrupted archives on a Mac",
            lead="A bad sector, a truncated download or a flaky USB stick can break an archive. Xipper verifies archives, writes PAR2 recovery data next to them and repairs them when something goes wrong.",
            sections=[
                ("Verify first", [
                    "<strong>Verify</strong> checks every entry without writing anything. From the Finder: right-click › <strong>Verify</strong>; from Terminal: <code>xipper test archive.zip</code>.",
                ]),
                ("Recovery data", [
                    "<strong>Create Recovery Data</strong> in the inspector writes PAR2 files next to the archive, readable by par2cmdline and MultiPar too. If the archive is damaged later, <strong>Repair</strong> rebuilds it, even when data was shifted by an inserted or deleted byte.",
                    "In XIZ archives the recovery data can live inside the archive itself, with an optional monthly check in the background.",
                ]),
                ("ZIP without recovery data", [
                    "Xipper can still repair a damaged ZIP: it rebuilds the directory from the entries' own headers, copies them without recompressing and leaves out those that fail their CRC check. The original stays untouched (<code>xipper repair -o fixed.zip damaged.zip</code>).",
                ]),
            ],
            faq=[
                ("How much space does recovery data take?", "10% of the archive by default; you can choose more or less (<code>xipper par2 create --redundancy N</code>)."),
                ("Is PAR2 from Xipper compatible with other tools?", "Yes, Xipper writes standard PAR2 files that par2cmdline and MultiPar read."),
            ],
            related=["archive-utility-alternative", "encrypted-archive-per-folder-access", "compress-files-mac"],
        ),
        "it": dict(
            slug="riparare-zip-danneggiato",
            title="Riparare uno ZIP o 7z danneggiato su Mac con PAR2 — Xipper",
            description="Proteggi gli archivi con dati di recupero PAR2 e ripara ZIP, 7z e XIZ danneggiati su macOS, anche con byte inseriti o tolti. Compatibile par2cmdline.",
            h1="Riparare archivi danneggiati su Mac",
            lead="Un settore difettoso, un download troncato o una chiavetta USB inaffidabile possono rompere un archivio. Xipper verifica gli archivi, scrive accanto i dati di recupero PAR2 e li ripara quando qualcosa va storto.",
            sections=[
                ("Prima verifica", [
                    "<strong>Verifica</strong> controlla ogni elemento senza scrivere nulla. Dal Finder: clic destro › <strong>Verifica</strong>; dal Terminale: <code>xipper test archivio.zip</code>.",
                ]),
                ("Dati di recupero", [
                    "<strong>Crea dati di recupero</strong> nell'inspector scrive file PAR2 accanto all'archivio, leggibili anche da par2cmdline e MultiPar. Se in seguito l'archivio si danneggia, <strong>Ripara</strong> lo ricostruisce, anche quando i dati sono stati spostati da un byte inserito o tolto.",
                    "Negli archivi XIZ i dati di recupero possono stare dentro l'archivio stesso, con una verifica mensile opzionale in background.",
                ]),
                ("ZIP senza dati di recupero", [
                    "Xipper può comunque riparare uno ZIP danneggiato: ricostruisce la directory dalle intestazioni dei singoli elementi, li copia senza ricomprimerli e lascia fuori quelli che non superano il controllo CRC. L'originale resta intatto (<code>xipper repair -o riparato.zip danneggiato.zip</code>).",
                ]),
            ],
            faq=[
                ("Quanto spazio occupano i dati di recupero?", "Il 10% dell'archivio per impostazione predefinita; puoi sceglierne di più o di meno (<code>xipper par2 create --redundancy N</code>)."),
                ("I PAR2 di Xipper sono compatibili con altri programmi?", "Sì, Xipper scrive file PAR2 standard che leggono par2cmdline e MultiPar."),
            ],
        ),
    },
    "mount-zip-as-volume": {
        "en": dict(
            slug="mount-zip-as-volume",
            title="Mount a ZIP as a drive in the Mac Finder — Xipper",
            description="Mount ZIP, 7z and other archives as volumes in the macOS Finder, edit files in place and save the changes when you eject. No kernel extension.",
            h1="Mount an archive as a volume in the Finder",
            lead="Sometimes you don't want to extract an archive: you want to open it like a disk, change a file and put it back. Xipper mounts archives as volumes, with no kernel extension.",
            sections=[
                ("How it works", [
                    "Press <strong>Mount</strong> in Xipper, or in the Finder choose Xipper › <strong>Mount as a Volume</strong>. The archive appears in <code>/Volumes</code> and in the Finder's sidebar. Open, edit, add and delete files with any app.",
                    "When you eject the volume, Xipper asks whether to save the changes and writes them back into the archive.",
                ]),
                ("Good to know", [("ul", [
                    "The volume is a local WebDAV server: nothing leaves your Mac and no system extension is installed.",
                    "Encrypted archives ask for the password first (or take it from the Keychain).",
                    "The first time a very large file is opened, the Mac reads all of it.",
                ])]),
            ],
            faq=[
                ("Which formats can be mounted?", "The formats Xipper can write — ZIP, 7z, tar, XIZ and others — mount read-write; read-only formats such as RAR mount read-only."),
                ("Do I need macFUSE?", "No. Xipper uses a local WebDAV volume that macOS supports out of the box."),
            ],
            related=["archive-utility-alternative", "7z-on-mac", "repair-corrupted-zip"],
        ),
        "it": dict(
            slug="montare-zip-come-disco",
            title="Montare uno ZIP come disco nel Finder del Mac — Xipper",
            description="Monta ZIP, 7z e altri archivi come volumi nel Finder di macOS, modifica i file sul posto e salva le modifiche all'espulsione. Senza estensioni del kernel.",
            h1="Montare un archivio come volume nel Finder",
            lead="A volte non vuoi estrarre un archivio: vuoi aprirlo come un disco, cambiare un file e rimetterlo dentro. Xipper monta gli archivi come volumi, senza estensioni del kernel.",
            sections=[
                ("Come funziona", [
                    "Premi <strong>Monta</strong> in Xipper, oppure nel Finder scegli Xipper › <strong>Monta come volume</strong>. L'archivio compare in <code>/Volumes</code> e nella barra laterale del Finder. Apri, modifica, aggiungi ed elimina file con qualsiasi app.",
                    "Quando espelli il volume, Xipper chiede se salvare le modifiche e le riscrive nell'archivio.",
                ]),
                ("Da sapere", [("ul", [
                    "Il volume è un server WebDAV locale: nulla esce dal Mac e non viene installata nessuna estensione di sistema.",
                    "Gli archivi cifrati chiedono prima la password (o la prendono dal Portachiavi).",
                    "La prima volta che si apre un file molto grande, il Mac lo legge tutto.",
                ])]),
            ],
            faq=[
                ("Quali formati si possono montare?", "I formati che Xipper sa scrivere — ZIP, 7z, tar, XIZ e altri — si montano in lettura e scrittura; quelli in sola lettura, come RAR, in sola lettura."),
                ("Serve macFUSE?", "No. Xipper usa un volume WebDAV locale, supportato da macOS senza installare nulla."),
            ],
        ),
    },
    "encrypted-archive-per-folder-access": {
        "en": dict(
            slug="encrypted-archive-per-folder-access",
            title="Encrypted archive with per-folder access — XIZ format",
            description="XIZ is an open archive format where each recipient opens only their folders: passwords or public keys, k-of-n unlock, signed history, file erasure, post-quantum keys.",
            h1="One encrypted archive, a different view for each person",
            lead="With ZIP or 7z, whoever has the password sees everything. XIZ, Xipper's open format, lets you give each person access to their own folders only — the other folders don't even show up.",
            sections=[
                ("What XIZ can do", [("ul", [
                    "<strong>Per-folder access:</strong> several recipients, each with a password or a public key (X25519, post-quantum X-Wing or, from Xipper 3.7, ML-KEM-1024 + X25519 at NIST level 5). Keys live in the Keychain and unlock with Touch ID; from 3.7 an identity can also live in the Mac's Secure Enclave (ML-KEM-1024 + P-256), where it can't be copied and only that Mac opens what's sent to it.",
                    "<strong>Post-quantum status:</strong> from Xipper 3.7, Xipper, <code>xiz</code> and the Windows app tell you whether an archive resists a future quantum computer (complete, partial or classical), warn about classic keys and, with <em>Post-quantum only</em>, refuse them.",
                    "<strong>k-of-n unlock:</strong> a folder opens only when, for example, 2 of 3 holders unlock it together (Shamir secret sharing).",
                    "<strong>Signed history:</strong> every change is signed (Ed25519, optionally with ML-DSA-65 or, from Xipper 3.7, ML-DSA-87), chained to the previous one and optionally timestamped (RFC 3161). From 3.7 a certificate, a smart card or a Secure Enclave key can sign together with ML-DSA, as one composite post-quantum signature. Anyone can check it without the password.",
                    "<strong>Proof of one file:</strong> prove a file belongs to a signed archive without handing over the rest (Merkle tree, RFC 6962).",
                    "<strong>Erasure:</strong> each file has its own key; destroying it makes the file unreadable in every version.",
                    "<strong>Password plus key file:</strong> an archive that opens only with both, so a stolen archive can't even be brute-forced.",
                ])]),
                ("Open format, open tools", [
                    "XIZ has a <a href=\"" + REPO + "/blob/main/docs/XIZ_SPEC.md\">public specification</a>, a C library (libxiz) and a free <a href=\"" + WINDOWS + "\">Windows app</a>, so recipients don't need a Mac.",
                ]),
                ("Who it's for", [
                    "Lawyers and accountants sharing case files, labs exchanging patient data, teams handing over evidence, anyone who needs to send one archive to several people without giving everyone everything.",
                ]),
            ],
            faq=[
                ("Is XIZ encryption standard?", "It uses standard primitives: Argon2id, AES-256-GCM, X25519, X-Wing, P-256, ML-KEM-768 and ML-KEM-1024, Ed25519, ML-DSA-65 and ML-DSA-87 (FIPS 203 and 204), as described in the public specification."),
                ("Can a recipient tell which other folders exist?", "No. Folders a recipient can't open don't appear in their listing."),
                ("Is XIZ safe against quantum computers?", "Passwords and post-quantum keys are: an archive recorded today stays closed for a future quantum computer. Classic X25519 keys are not, and Xipper marks them and can refuse them. From Xipper 3.7 the strongest level is ML-KEM-1024 + X25519 for keys and Ed25519 + ML-DSA-87 for signatures."),
            ],
            related=["open-xiz-on-windows", "password-protect-zip-mac", "repair-corrupted-zip"],
        ),
        "it": dict(
            slug="archivio-cifrato-accesso-cartelle",
            title="Archivio cifrato con accesso per cartella — formato XIZ",
            description="XIZ è un formato aperto in cui ogni destinatario apre solo le sue cartelle: password o chiavi pubbliche, sblocco k su n, cronologia firmata, cancellazione, post-quantum.",
            h1="Un archivio cifrato, una vista diversa per ogni persona",
            lead="Con ZIP o 7z chi ha la password vede tutto. XIZ, il formato aperto di Xipper, ti permette di dare a ciascuno accesso solo alle proprie cartelle: le altre non compaiono nemmeno.",
            sections=[
                ("Cosa fa XIZ", [("ul", [
                    "<strong>Accesso per cartella:</strong> più destinatari, ognuno con password o chiave pubblica (X25519, X-Wing post-quantum o, da Xipper 3.7, ML-KEM-1024 + X25519 al livello NIST 5). Le chiavi stanno nel Portachiavi e si sbloccano con Touch ID; dalla 3.7 un'identità può stare anche nel Secure Enclave del Mac (ML-KEM-1024 + P-256), dove non si copia e solo quel Mac apre ciò che le viene mandato.",
                    "<strong>Stato post-quantum:</strong> da Xipper 3.7, Xipper, <code>xiz</code> e l'app Windows dicono se un archivio resiste a un futuro computer quantistico (completo, parziale o classico), avvisano delle chiavi classiche e, con <em>Solo post-quantum</em>, le rifiutano.",
                    "<strong>Sblocco k su n:</strong> una cartella si apre solo quando, per esempio, 2 custodi su 3 la sbloccano insieme (condivisione del segreto di Shamir).",
                    "<strong>Cronologia firmata:</strong> ogni modifica è firmata (Ed25519, anche con ML-DSA-65 o, da Xipper 3.7, ML-DSA-87), concatenata alla precedente e con marca temporale opzionale (RFC 3161). Dalla 3.7 un certificato, una smart card o una chiave nel Secure Enclave possono firmare insieme a ML-DSA, in un'unica firma composita post-quantum. Chiunque la verifica senza password.",
                    "<strong>Prova di un file:</strong> dimostri che un file appartiene a un archivio firmato senza consegnare il resto (albero di Merkle, RFC 6962).",
                    "<strong>Cancellazione:</strong> ogni file ha la sua chiave; distruggerla rende il file illeggibile in tutte le versioni.",
                    "<strong>Password più file chiave:</strong> un archivio che si apre solo con entrambi, così chi lo ruba non può nemmeno tentare le password.",
                ])]),
                ("Formato aperto, strumenti aperti", [
                    "XIZ ha una <a href=\"" + REPO + "/blob/main/docs/XIZ_SPEC.md\">specifica pubblica</a>, una libreria C (libxiz) e un'<a href=\"" + WINDOWS + "\">app gratuita per Windows</a>, così chi riceve non ha bisogno di un Mac.",
                ]),
                ("Per chi è", [
                    "Avvocati e commercialisti che condividono pratiche, laboratori che si scambiano dati di pazienti, team che consegnano reperti, chiunque debba mandare un solo archivio a più persone senza dare tutto a tutti.",
                ]),
            ],
            faq=[
                ("La cifratura di XIZ è standard?", "Usa primitive standard: Argon2id, AES-256-GCM, X25519, X-Wing, P-256, ML-KEM-768 e ML-KEM-1024, Ed25519, ML-DSA-65 e ML-DSA-87 (FIPS 203 e 204), come descritto nella specifica pubblica."),
                ("Un destinatario capisce quali altre cartelle esistono?", "No. Le cartelle che non può aprire non compaiono nel suo elenco."),
                ("XIZ è sicuro contro i computer quantistici?", "Le password e le chiavi post-quantum sì: un archivio registrato oggi resta chiuso anche per un futuro computer quantistico. Le chiavi classiche X25519 no, e Xipper le segnala e può rifiutarle. Da Xipper 3.7 il livello più alto è ML-KEM-1024 + X25519 per le chiavi ed Ed25519 + ML-DSA-87 per le firme."),
            ],
        ),
    },
    "open-xiz-on-windows": {
        "en": dict(
            slug="open-xiz-on-windows",
            title="Open XIZ files on Windows — Xipper XIZ for Windows",
            description="Xipper XIZ for Windows opens, verifies and extracts XIZ archives on Windows 10 and 11 (x64 and ARM64): passwords, keys, per-folder access. Free, no install.",
            h1="Open XIZ archives on Windows",
            lead="Someone sent you a .xiz file from a Mac? Xipper XIZ for Windows is a free companion app that opens it on a PC. It handles the XIZ format only.",
            download=WINDOWS,
            download_label="Download for Windows",
            cta_full="Xipper XIZ for Windows is free and open source, for Windows 10 and 11 on x86_64 and ARM64.",
            sections=[
                ("What it does", [("ul", [
                    "Browse an XIZ archive like a folder in File Explorer; extract all of it or part of it.",
                    "Verify the archive and repair a copy from its recovery record.",
                    "Passwords, key files, XIZ and age keys (post-quantum included), k-of-n holders and per-folder access: each person opens only what's addressed to them.",
                    "Create XIZ archives, and add or remove files in them.",
                ])]),
                ("Nothing to install", [
                    "A single executable for Windows 10 and 11, on x86_64 and ARM64, in 7 languages, MIT-licensed. <a href=\"" + WINDOWS + "\">Download it from GitHub</a>.",
                ]),
                ("Current limits", [
                    "It's an early preview, tested under Wine but not yet on a real Windows PC. It verifies signatures, post-quantum and composite included, but doesn't sign: signing is done with Xipper on a Mac. Apple codecs (LZRAVEN, LZMESH) aren't supported yet.",
                ]),
            ],
            faq=[
                ("Can 7-Zip or WinRAR open .xiz files?", "No, XIZ is Xipper's own format. Use Xipper XIZ for Windows, or the <code>xiz</code> command-line tool built from libxiz."),
                ("Do I need a Mac to create XIZ archives?", "No, the Windows app can create them too, also for high-level and Secure Enclave recipients; signing is done with Xipper on a Mac."),
            ],
            related=["encrypted-archive-per-folder-access", "zip-for-windows-from-mac", "password-protect-zip-mac"],
        ),
        "it": dict(
            slug="aprire-xiz-windows",
            title="Aprire file XIZ su Windows — Xipper XIZ per Windows",
            description="Xipper XIZ per Windows apre, verifica ed estrae archivi XIZ su Windows 10 e 11 (x64 e ARM64): password, chiavi, accesso per cartella. Gratis, senza installazione.",
            h1="Aprire gli archivi XIZ su Windows",
            lead="Ti hanno mandato un file .xiz da un Mac? Xipper XIZ per Windows è un'app gratuita che lo apre su un PC. Gestisce solo il formato XIZ.",
            download=WINDOWS,
            download_label="Scarica per Windows",
            cta_full="Xipper XIZ per Windows è gratuito e open source, per Windows 10 e 11 su x86_64 e ARM64.",
            sections=[
                ("Cosa fa", [("ul", [
                    "Sfogli un archivio XIZ come una cartella in Esplora file; estrai tutto o solo una parte.",
                    "Verifichi l'archivio e ne ripari una copia dai dati di recupero.",
                    "Password, file chiave, chiavi XIZ e age (anche post-quantum), custodi k su n e accesso per cartella: ognuno apre solo quello che è indirizzato a lui.",
                    "Crei archivi XIZ e ci aggiungi o togli file.",
                ])]),
                ("Niente da installare", [
                    "Un solo eseguibile per Windows 10 e 11, su x86_64 e ARM64, in 7 lingue, licenza MIT. <a href=\"" + WINDOWS + "\">Scaricalo da GitHub</a>.",
                ]),
                ("Limiti attuali", [
                    "È un'anteprima, provata sotto Wine ma non ancora su un vero PC Windows. Verifica le firme, anche post-quantum e composite, ma non firma: si firma con Xipper su Mac. I codec Apple (LZRAVEN, LZMESH) non sono ancora supportati.",
                ]),
            ],
            faq=[
                ("7-Zip o WinRAR aprono i file .xiz?", "No, XIZ è il formato di Xipper. Usa Xipper XIZ per Windows, o lo strumento a riga di comando <code>xiz</code> basato su libxiz."),
                ("Serve un Mac per creare archivi XIZ?", "No, anche l'app per Windows li crea, anche per destinatari di livello alto e nel Secure Enclave; si firma con Xipper su Mac."),
            ],
        ),
    },
    "archiver-cli-mcp": {
        "en": dict(
            slug="archiver-cli-mcp",
            title="Archive CLI and MCP server for AI agents — Xipper",
            description="xipper: a macOS command-line archiver (zip, 7z, tar, xz, zstd, XIZ) and an MCP server that lets AI agents create and extract archives in folders you allow.",
            h1="An archiver for scripts and AI agents",
            lead="Everything Xipper's app does is also in the <code>xipper</code> command. And <code>xipper mcp</code> runs a Model Context Protocol server, so AI agents can work with archives safely.",
            sections=[
                ("The command", [("ul", [
                    "<code>xipper create</code>, <code>extract</code>, <code>list</code>, <code>test</code>, <code>convert</code> for ZIP, 7z, tar (gz, bz2, xz, zst, lz4, br), Apple Archive and XIZ.",
                    "<code>xipper create --windows-names</code> for ZIPs that extract cleanly on Windows.",
                    "<code>xipper history</code>, <code>prove</code>, <code>verify-proof</code>, <code>erase</code>, <code>rekey</code> for XIZ.",
                    "Keys and signing identities as <code>keychain:NAME</code>, unlocked with Touch ID.",
                    "Installed from the app on first launch, or with Homebrew: <code>brew trust nicolorisitano82/xipper</code>, then <code>brew install nicolorisitano82/xipper/xipper</code>.",
                ])]),
                ("The MCP server", [
                    "<code>xipper mcp</code> exposes archive tools to MCP clients such as Claude. It's limited to the folders you allow, and every action goes to an audit log.",
                ]),
            ],
            faq=[
                ("Does the CLI need the app?", "No: the Homebrew formula builds the CLI from source. The app installs the same command for you."),
                ("Which AI clients work with xipper mcp?", "Any client that speaks the Model Context Protocol over stdio."),
            ],
            related=["compress-files-mac", "bam-cram-conversion-mac", "7z-on-mac"],
        ),
        "it": dict(
            slug="archiviatore-riga-di-comando-mcp",
            title="Archiviatore a riga di comando e server MCP — Xipper",
            description="xipper: archiviatore a riga di comando per macOS (zip, 7z, tar, xz, zstd, XIZ) e server MCP che permette agli agenti IA di usare gli archivi nelle cartelle consentite.",
            h1="Un archiviatore per script e agenti IA",
            lead="Tutto quello che fa l'app Xipper c'è anche nel comando <code>xipper</code>. E <code>xipper mcp</code> avvia un server Model Context Protocol, così gli agenti IA lavorano con gli archivi in sicurezza.",
            sections=[
                ("Il comando", [("ul", [
                    "<code>xipper create</code>, <code>extract</code>, <code>list</code>, <code>test</code>, <code>convert</code> per ZIP, 7z, tar (gz, bz2, xz, zst, lz4, br), Apple Archive e XIZ.",
                    "<code>xipper create --windows-names</code> per ZIP che si estraggono puliti su Windows.",
                    "<code>xipper history</code>, <code>prove</code>, <code>verify-proof</code>, <code>erase</code>, <code>rekey</code> per XIZ.",
                    "Chiavi e identità di firma come <code>keychain:NOME</code>, sbloccate con Touch ID.",
                    "Si installa dall'app al primo avvio, oppure con Homebrew: <code>brew trust nicolorisitano82/xipper</code>, poi <code>brew install nicolorisitano82/xipper/xipper</code>.",
                ])]),
                ("Il server MCP", [
                    "<code>xipper mcp</code> espone gli strumenti per gli archivi ai client MCP come Claude. È limitato alle cartelle che consenti, e ogni azione finisce in un registro di controllo.",
                ]),
            ],
            faq=[
                ("Il comando richiede l'app?", "No: la formula Homebrew compila il comando dai sorgenti. L'app installa lo stesso comando per te."),
                ("Quali client IA funzionano con xipper mcp?", "Qualsiasi client che parla il Model Context Protocol su stdio."),
            ],
        ),
    },
    "bam-cram-conversion-mac": {
        "en": dict(
            slug="bam-cram-conversion-mac",
            title="Convert BAM to CRAM 3.1 on Mac, build indexes — Xipper",
            description="Convert BAM to CRAM 3.1 and back on macOS, write .bai, .csi, .crai, .fai and tabix indexes, output bgzip-compatible BGZF and check VCF, BCF, BAM and CRAM files.",
            h1="Genomics files on a Mac: BAM, CRAM and indexes",
            lead="Xipper reads and writes the compressed formats of genomics, so you can shrink sequencing data and index it without installing a toolchain.",
            sections=[
                ("What's built in", [("ul", [
                    "<strong>BAM ↔ CRAM 3.1</strong> with the reference FASTA: CRAM is usually 30–50% smaller than BAM, and samtools reads it.",
                    "<strong>Indexes:</strong> <code>.bai</code>, <code>.csi</code>, <code>.crai</code>, BCF <code>.csi</code>, <code>.fai</code> and tabix (SAM too).",
                    "<strong>BGZF</strong> output that matches <code>bgzip</code>.",
                    "<strong>Checks</strong> of VCF, BCF, BAM and CRAM files, and checksum manifests.",
                ])]),
                ("In the app and in Terminal", [
                    "Open a <code>.bam</code> or <code>.cram</code> in Xipper and choose <strong>Convert to CRAM…</strong> or <strong>Convert to BAM…</strong>. The same operations are in the <code>xipper</code> command for pipelines.",
                ]),
            ],
            faq=[
                ("Is the output compatible with samtools and htslib?", "Yes: CRAM 3.1, BGZF and the indexes are tested against samtools, bcftools and tabix."),
                ("Does Xipper upload my data anywhere?", "No. Everything runs on your Mac; the only network access is the optional update check on GitHub."),
            ],
            related=["archiver-cli-mcp", "compress-files-mac", "encrypted-archive-per-folder-access"],
        ),
        "it": dict(
            slug="convertire-bam-cram-mac",
            title="Convertire BAM in CRAM 3.1 su Mac, creare indici — Xipper",
            description="Converti BAM in CRAM 3.1 e viceversa su macOS, scrivi indici .bai, .csi, .crai, .fai e tabix, BGZF compatibile con bgzip e verifica file VCF, BCF, BAM e CRAM.",
            h1="File di genomica su Mac: BAM, CRAM e indici",
            lead="Xipper legge e scrive i formati compressi della genomica, così riduci i dati di sequenziamento e li indicizzi senza installare una toolchain.",
            sections=[
                ("Cosa c'è dentro", [("ul", [
                    "<strong>BAM ↔ CRAM 3.1</strong> con il FASTA di riferimento: il CRAM è di solito il 30–50% più piccolo del BAM, e samtools lo legge.",
                    "<strong>Indici:</strong> <code>.bai</code>, <code>.csi</code>, <code>.crai</code>, <code>.csi</code> per BCF, <code>.fai</code> e tabix (anche SAM).",
                    "<strong>BGZF</strong> identico a quello di <code>bgzip</code>.",
                    "<strong>Controlli</strong> di file VCF, BCF, BAM e CRAM, e manifest di checksum.",
                ])]),
                ("Nell'app e nel Terminale", [
                    "Apri un <code>.bam</code> o un <code>.cram</code> in Xipper e scegli <strong>Converti in CRAM…</strong> o <strong>Converti in BAM…</strong>. Le stesse operazioni sono nel comando <code>xipper</code> per le pipeline.",
                ]),
            ],
            faq=[
                ("L'output è compatibile con samtools e htslib?", "Sì: CRAM 3.1, BGZF e indici sono provati con samtools, bcftools e tabix."),
                ("Xipper carica i miei dati da qualche parte?", "No. Tutto gira sul tuo Mac; l'unico accesso alla rete è il controllo opzionale degli aggiornamenti su GitHub."),
            ],
        ),
    },
    "compress-files-mac": {
        "en": dict(
            slug="compress-files-mac",
            title="Compress files on Mac: zip, 7z, tar.zst, xz — Xipper",
            description="Compress files and folders on macOS into ZIP, 7z, tar.gz, tar.xz, tar.zst, lz4, brotli, Apple Archive or XIZ, fast on Apple Silicon. Smaller photos and PDFs too.",
            h1="Compress files on a Mac, in any format",
            lead="Xipper compresses files and folders into the format that fits the job, using every core of your Apple Silicon Mac.",
            sections=[
                ("Pick the right format", [("ul", [
                    "<strong>ZIP</strong> to share with anyone; parallel writing makes it fast.",
                    "<strong>7z</strong> for the smallest archives with LZMA2 and encrypted names.",
                    "<strong>tar.zst, tar.xz, tar.gz, tar.bz2, tar.lz4, tar.br</strong> for Unix, servers and backups; zstd, xz and LZMA2 are multi-threaded.",
                    "<strong>Apple Archive</strong> with AEA encryption and signatures macOS can verify.",
                    "<strong>XIZ</strong> for sensitive data, versions and recovery data inside the archive.",
                ])]),
                ("Smaller than you'd expect", [
                    "In XIZ, optional recompressors make common files smaller and still extract them identical byte for byte: JPEG photos about 20% smaller, PNGs about 30%, PDFs 17%, Office documents 13%, CSV tables 10–30% (OpenZL), AI model weights 5–9%. On macOS 27, Apple's LZRAVEN and LZMESH codecs beat LZMA2 at the maximum level.",
                ]),
                ("From the Finder", [
                    "Right-click any file or folder › <strong>Compress</strong>: the archive appears next to it.",
                ]),
            ],
            faq=[
                ("Which format compresses best?", "For general files, 7z or XIZ at the Maximum level; XIZ with its recompressors wins on photos, PDFs and documents. For speed, ZIP or tar.zst."),
                ("Can I split an archive into parts?", "Yes, ZIP and 7z can be split into volumes for size-limited uploads and media (<code>xipper create --volume SIZE</code>)."),
            ],
            related=["7z-on-mac", "archiver-cli-mcp", "archive-utility-alternative"],
        ),
        "it": dict(
            slug="comprimere-file-mac",
            title="Comprimere file su Mac: zip, 7z, tar.zst, xz — Xipper",
            description="Comprimi file e cartelle su macOS in ZIP, 7z, tar.gz, tar.xz, tar.zst, lz4, brotli, Apple Archive o XIZ, veloce su Apple Silicon. Anche foto e PDF più piccoli.",
            h1="Comprimere file su Mac, in ogni formato",
            lead="Xipper comprime file e cartelle nel formato adatto a ogni uso, sfruttando tutti i core del tuo Mac con Apple Silicon.",
            sections=[
                ("Scegliere il formato giusto", [("ul", [
                    "<strong>ZIP</strong> per condividere con chiunque; la scrittura parallela lo rende veloce.",
                    "<strong>7z</strong> per gli archivi più piccoli, con LZMA2 e nomi cifrati.",
                    "<strong>tar.zst, tar.xz, tar.gz, tar.bz2, tar.lz4, tar.br</strong> per Unix, server e backup; zstd, xz e LZMA2 sono multi-thread.",
                    "<strong>Apple Archive</strong> con cifratura AEA e firme verificabili da macOS.",
                    "<strong>XIZ</strong> per dati riservati, versioni e dati di recupero dentro l'archivio.",
                ])]),
                ("Più piccoli di quanto pensi", [
                    "In XIZ, ricompressori opzionali rimpiccioliscono i file comuni e li estraggono identici byte per byte: foto JPEG circa il 20% in meno, PNG circa il 30%, PDF il 17%, documenti Office il 13%, tabelle CSV il 10–30% (OpenZL), pesi dei modelli di IA il 5–9%. Su macOS 27 i codec Apple LZRAVEN e LZMESH battono LZMA2 al livello massimo.",
                ]),
                ("Dal Finder", [
                    "Clic destro su qualsiasi file o cartella › <strong>Comprimi</strong>: l'archivio compare accanto.",
                ]),
            ],
            faq=[
                ("Quale formato comprime di più?", "Per file generici, 7z o XIZ al livello Massimo; XIZ con i suoi ricompressori vince su foto, PDF e documenti. Per la velocità, ZIP o tar.zst."),
                ("Posso dividere un archivio in parti?", "Sì, ZIP e 7z si possono dividere in volumi per upload e supporti con limiti di dimensione (<code>xipper create --volume DIMENSIONE</code>)."),
            ],
        ),
    },
    "xipper-forensic": {
        "en": dict(
            slug="xipper-forensic",
            title="Xipper Forensic (beta): forensic imaging on Mac",
            description="Xipper Forensic, in beta: acquire disks, folders and images on a Mac with Apple silicon into signed forensic XIZ archives, with chain of custody and E01 export.",
            h1="Xipper Forensic",
            beta="Beta. Xipper Forensic is new and has been validated only on the test cases described in its validation document. Use it alongside your established tools, read the validation document before a real case and report any problem on GitHub.",
            lead="Acquire, verify and keep digital evidence on a Mac with Apple silicon. Each acquisition becomes a forensic XIZ archive that carries the hash of every block, the source hash, the case and evidence records, the map of unreadable sectors and the chain of custody, all signed. A separate app of the Xipper family, free and MIT-licensed.",
            download=REPO + "/releases/tag/forensic-v1.1.0",
            download_label="Download the beta",
            cta_text="Xipper Forensic is free, open source and native for Apple Silicon.",
            sections=[
                ("Acquisition in six steps", [("ul", [
                    "<strong>Evidence item:</strong> number, description, model, serial number, seals found.",
                    "<strong>Source:</strong> a whole disk or a partition read sector by sector through a small read-only helper; files and folders with a signed inventory; a raw image or an E01 (MD5 and SHA-1 checked); a Mac in recoveryOS through Share Disk.",
                    "<strong>Options:</strong> SHA-256 always, MD5 and SHA-1 for compatibility, three read-error modes, compression, password encryption.",
                    "<strong>Checks</strong> before starting: passed, warning (kept in the log) or blocked. The startup disk and the destination disk are refused.",
                    "<strong>Acquisition</strong> with a disk map of unreadable sectors, pause and interruption with a reason; macOS can't mount the disk while it's read.",
                    "<strong>Outcome:</strong> complete, complete with warnings (listed and signed) or failed, with signed JSON and PDF reports.",
                ])]),
                ("Signed chain of custody", [
                    "The examiner signs with a post-quantum Xipper key (hybrid Ed25519 + ML-DSA-65, high level Ed25519 + ML-DSA-87, or kept in the Mac's Secure Enclave) or with a certificate from the Keychain or a smart card (ECDSA P-256 or RSA), alone or together with a Xipper key as one composite signature. From 1.1 the case log, the reports and the receipts are signed with the whole key too, like the archive. Optional RFC 3161 time-stamps, with their qualified status checked against the EU trusted list. Every hand-over adds a signed custody segment without touching the content.",
                ]),
                ("Delivery and export", [
                    "<strong>Deliver a Copy</strong> prepares a copy for a recipient's key or a password, the raw image, an E01, or single files with their proof of belonging to the signed archive, plus a signed receipt. Images export as raw or E01 (checked with libewf and The Sleuth Kit).",
                ]),
                ("Verification without the app", [
                    "Whoever receives the evidence can check it on Linux, Windows or macOS with <code>xiz</code>, an independent reader of the format written in C: <code>xiz forensic R01.xiz</code>. The format is documented in the <a href=\"" + REPO + "/blob/main/docs/XIZ_SPEC.md\">XIZ specification</a> (§20).",
                ]),
                ("What it is not", [
                    "It doesn't analyse evidence (timelines, carving, keyword search): it produces and keeps the evidence that analysis tools read, as raw or E01. Apple silicon Macs with macOS 26 or later only, both for the acquiring Mac and for a source Mac in Share Disk.",
                ]),
            ],
            faq=[
                ("Why beta?", "It's a new tool: versions 1.0 and 1.1 passed 13 of 13 validation test cases, but it hasn't been used on enough real cases yet. The <a href=\"" + REPO + "/blob/main/docs/forensic/VALIDAZIONE.md" + "\">validation document</a> (in Italian) lists what was tested and what wasn't."),
                ("Is it the same app as Xipper?", "No. Xipper Forensic is a separate app with its own version; Xipper itself has no forensic functions, but it opens, verifies and extracts forensic XIZ archives and shows their case records read-only."),
                ("Does it prevent tampering?", "It makes tampering evident, it doesn't prevent it. Write the archive's SHA-256 and the number of hand-overs into your written record."),
                ("Is it free?", "Yes, free and MIT-licensed, like Xipper."),
            ],
            related=["encrypted-archive-per-folder-access", "open-xiz-on-windows", "repair-corrupted-zip"],
        ),
        "it": dict(
            slug="xipper-forensic",
            title="Xipper Forensic (beta): acquisizione forense su Mac",
            description="Xipper Forensic, in beta: acquisisci dischi, cartelle e immagini su Mac con Apple silicon in archivi XIZ forensi firmati, con catena di custodia ed export E01.",
            h1="Xipper Forensic",
            beta="Beta. Xipper Forensic è nuovo ed è stato validato solo sui casi di prova descritti nel documento di validazione. Usalo affiancato agli strumenti che già usi, leggi il documento di validazione prima di un incarico reale e segnala ogni problema su GitHub.",
            lead="Acquisisci, verifica e custodisci evidenze digitali su un Mac con Apple silicon. Ogni acquisizione diventa un archivio XIZ forense che contiene l'hash di ogni blocco, l'hash della sorgente, i dati del caso e del reperto, la mappa dei settori illeggibili e la catena di custodia, tutto firmato. Un'app separata della famiglia Xipper, gratuita e con licenza MIT.",
            download=REPO + "/releases/tag/forensic-v1.1.0",
            download_label="Scarica la beta",
            cta_text="Xipper Forensic è gratuito, open source e nativo per Apple Silicon.",
            sections=[
                ("L'acquisizione in sei passi", [("ul", [
                    "<strong>Reperto:</strong> numero, descrizione, modello, numero di serie, sigilli trovati.",
                    "<strong>Sorgente:</strong> un disco intero o una partizione letti settore per settore tramite un piccolo helper in sola lettura; file e cartelle con un inventario firmato; un'immagine raw o un E01 (con verifica di MD5 e SHA-1); un Mac in recoveryOS tramite Condividi disco.",
                    "<strong>Opzioni:</strong> SHA-256 sempre, MD5 e SHA-1 per compatibilità, tre modalità per gli errori di lettura, compressione, cifratura con password.",
                    "<strong>Controlli</strong> prima di partire: superato, avviso (registrato nel log) o bloccato. Il disco di avvio e quello di destinazione vengono rifiutati.",
                    "<strong>Acquisizione</strong> con la mappa dei settori illeggibili, pausa e interruzione motivata; macOS non può montare il disco mentre viene letto.",
                    "<strong>Esito:</strong> completa, completa con avvisi (elencati e firmati) o fallita, con report JSON e PDF firmati.",
                ])]),
                ("Catena di custodia firmata", [
                    "L'operatore firma con una chiave Xipper post-quantum (ibrida Ed25519 + ML-DSA-65, di livello alto Ed25519 + ML-DSA-87, oppure custodita nel Secure Enclave del Mac) o con un certificato del Portachiavi o di una smart card (ECDSA P-256 o RSA), da solo o insieme a una chiave Xipper in un'unica firma composita. Dalla 1.1 anche registro del caso, report e ricevute sono firmati con la chiave intera, come l'archivio. Marche temporali RFC 3161 opzionali, con lo stato qualificato verificato sull'elenco di fiducia UE (per l'Italia, AgID). Ogni passaggio di mano aggiunge un segmento di custodia firmato senza toccare il contenuto.",
                ]),
                ("Consegna ed esportazione", [
                    "<strong>Consegna una copia</strong> prepara una copia per la chiave di un destinatario o con una password, l'immagine raw, un E01 o singoli file con la prova di appartenenza all'archivio firmato, più una ricevuta firmata. Le immagini si esportano raw o E01 (verificati con libewf e The Sleuth Kit).",
                ]),
                ("Verifica senza l'app", [
                    "Chi riceve l'evidenza può controllarla su Linux, Windows o macOS con <code>xiz</code>, un lettore indipendente del formato scritto in C: <code>xiz forensic R01.xiz</code>. Il formato è descritto nella <a href=\"" + REPO + "/blob/main/docs/XIZ_SPEC.md\">specifica XIZ</a> (§20).",
                ]),
                ("Cosa non è", [
                    "Non analizza le evidenze (timeline, carving, ricerca per parole chiave): produce e custodisce l'evidenza che gli strumenti di analisi leggono, in raw o E01. Solo Mac con Apple silicon e macOS 26 o successivo, sia per il Mac che acquisisce sia per un Mac sorgente in Condividi disco.",
                ]),
            ],
            faq=[
                ("Perché beta?", "È uno strumento nuovo: le versioni 1.0 e 1.1 hanno superato 13 casi di prova su 13 della validazione, ma non è ancora stata usata su abbastanza casi reali. Il <a href=\"" + REPO + "/blob/main/docs/forensic/VALIDAZIONE.md" + "\">documento di validazione</a> elenca cosa è stato provato e cosa no."),
                ("È la stessa app di Xipper?", "No. Xipper Forensic è un'app separata con la sua versione; Xipper non ha funzioni forensi, ma apre, verifica ed estrae gli archivi XIZ forensi e ne mostra i dati del caso in sola lettura."),
                ("Impedisce le manomissioni?", "Le rende evidenti, non le impedisce. Scrivi nel verbale lo SHA-256 dell'archivio e il numero di passaggi di mano."),
                ("È gratuito?", "Sì, gratuito e con licenza MIT, come Xipper."),
            ],
        ),
    },
}

HOME_FAQ = {
    "en": [
        ("Is Xipper free?", "Yes. Xipper is free and open source under the MIT license. No account, no ads, no telemetry."),
        ("Which Macs does Xipper run on?", "Macs with Apple Silicon (M1 or later) running macOS 26 or later."),
        ("Can Xipper open RAR files?", "Yes, RAR and RAR5 (encrypted and multi-volume included), read-only. It also opens ISO, UDF and DMG images."),
        ("How do I install Xipper?", "Download the DMG from GitHub Releases and drag Xipper into Applications, or run <code>brew trust nicolorisitano82/xipper</code> and <code>brew install --cask nicolorisitano82/xipper/xipper</code>. The first time, allow it in System Settings › Privacy &amp; Security › Open Anyway."),
        ("Is there a Windows version?", "Xipper is a Mac app. Xipper XIZ for Windows is a free companion that opens, verifies and creates XIZ archives on Windows 10 and 11."),
    ],
    "it": [
        ("Xipper è gratuito?", "Sì. Xipper è gratuito e open source con licenza MIT. Niente account, niente pubblicità, niente telemetria."),
        ("Su quali Mac funziona Xipper?", "Mac con Apple Silicon (M1 o successivi) con macOS 26 o successivo."),
        ("Xipper apre i file RAR?", "Sì, RAR e RAR5 (anche cifrati e multivolume), in sola lettura. Apre anche immagini ISO, UDF e DMG."),
        ("Come si installa Xipper?", "Scarica il DMG da GitHub Releases e trascina Xipper in Applicazioni, oppure esegui <code>brew trust nicolorisitano82/xipper</code> e <code>brew install --cask nicolorisitano82/xipper/xipper</code>. La prima volta consentilo in Impostazioni di Sistema › Privacy e sicurezza › Apri comunque."),
        ("Esiste una versione per Windows?", "Xipper è un'app per Mac. Xipper XIZ per Windows è un'app gratuita che apre, verifica e crea archivi XIZ su Windows 10 e 11."),
    ],
}

UI = {
    "en": dict(home="Home", guides="Guides", download="Download for macOS", faq="Frequently asked questions",
               related="Related guides", other="Italiano", lang_name="it", cta_text="Xipper is free, open source and native for Apple Silicon.",
               footer="Xipper · MIT license · by Nicolò Risitano", guides_title="Guides", guides_sub="Step-by-step answers to what people search for most."),
    "it": dict(home="Home", guides="Guide", download="Scarica per macOS", faq="Domande frequenti",
               related="Guide correlate", other="English", lang_name="en", cta_text="Xipper è gratuito, open source e nativo per Apple Silicon.",
               footer="Xipper · licenza MIT · di Nicolò Risitano", guides_title="Guide", guides_sub="Risposte passo passo alle ricerche più frequenti."),
}


def url(lang, slug=None):
    if slug is None:
        return BASE if lang == "en" else BASE + "it/"
    return BASE + (slug + "/" if lang == "en" else "it/" + slug + "/")


def esc(s):
    return html.escape(s, quote=True)


def strip_tags(s):
    return html.unescape(re.sub(r"<[^>]+>", "", s))


def software_ld(lang):
    return {
        "@type": "SoftwareApplication",
        "@id": BASE + "#app",
        "name": "Xipper",
        "applicationCategory": "UtilitiesApplication",
        "applicationSubCategory": "File archiver",
        "operatingSystem": "macOS 26 or later (Apple Silicon)",
        "softwareVersion": VERSION,
        "downloadUrl": DOWNLOAD,
        "installUrl": DOWNLOAD,
        "url": BASE,
        "image": BASE + "assets/icon-512.png",
        "screenshot": [BASE + "screenshots/" + n for n in ("archivio.png", "comprimi.png", "accesso.png", "firme.png")],
        "license": "https://opensource.org/licenses/MIT",
        "isAccessibleForFree": True,
        "offers": {"@type": "Offer", "price": "0", "priceCurrency": "EUR"},
        "author": {"@type": "Person", "name": "Nicolò Risitano", "url": "https://github.com/nicolorisitano82"},
        "inLanguage": ["en", "it", "de", "fr", "es", "ja", "zh-Hans"],
        "description": "Native archiver for macOS on Apple Silicon: ZIP, 7z, tar, RAR, Apple Archive and XIZ, with editing in place, PAR2 repair, mounting as volumes, a CLI and an MCP server.",
        "sameAs": [REPO],
    }


def forensic_ld():
    return {
        "@type": "SoftwareApplication",
        "@id": BASE + "xipper-forensic/#app",
        "name": "Xipper Forensic",
        "applicationCategory": "SecurityApplication",
        "applicationSubCategory": "Digital forensics",
        "operatingSystem": "macOS 26 or later (Apple Silicon)",
        "softwareVersion": "1.1.0 (beta)",
        "downloadUrl": REPO + "/releases/tag/forensic-v1.1.0",
        "url": BASE + "xipper-forensic/",
        "license": "https://opensource.org/licenses/MIT",
        "isAccessibleForFree": True,
        "offers": {"@type": "Offer", "price": "0", "priceCurrency": "EUR"},
        "author": {"@type": "Person", "name": "Nicolò Risitano", "url": "https://github.com/nicolorisitano82"},
        "isRelatedTo": {"@id": BASE + "#app"},
    }


def faq_ld(faq):
    return {"@type": "FAQPage", "mainEntity": [
        {"@type": "Question", "name": strip_tags(q), "acceptedAnswer": {"@type": "Answer", "text": strip_tags(a)}} for q, a in faq]}


def ld_script(graph):
    data = json.dumps({"@context": "https://schema.org", "@graph": graph}, ensure_ascii=False, indent=1)
    return '<script type="application/ld+json">\n' + data.replace("</", "<\\/") + "\n</script>"


def head_common(lang, title, description, canonical, alternates, og_type="website"):
    """<head> tags shared by every page (after charset/viewport)."""
    lines = [
        f'<title>{esc(title)}</title>',
        f'<meta name="description" content="{esc(description)}">',
        '<meta name="robots" content="index, follow, max-image-preview:large">',
        f'<link rel="canonical" href="{canonical}">',
    ]
    for hl, href in alternates.items():
        lines.append(f'<link rel="alternate" hreflang="{hl}" href="{href}">')
    lines += [
        '<link rel="icon" type="image/png" sizes="32x32" href="' + BASE + 'assets/favicon-32.png">',
        '<link rel="apple-touch-icon" href="' + BASE + 'assets/apple-touch-icon.png">',
        '<meta name="theme-color" content="#2f6bff">',
        '<meta name="author" content="Nicolò Risitano">',
        f'<meta property="og:type" content="{og_type}">',
        '<meta property="og:site_name" content="Xipper">',
        f'<meta property="og:locale" content="{"en_US" if lang == "en" else "it_IT"}">',
        f'<meta property="og:locale:alternate" content="{"it_IT" if lang == "en" else "en_US"}">',
        f'<meta property="og:title" content="{esc(title)}">',
        f'<meta property="og:description" content="{esc(description)}">',
        f'<meta property="og:url" content="{canonical}">',
        f'<meta property="og:image" content="{OG_IMAGE}">',
        '<meta property="og:image:width" content="1400">',
        '<meta property="og:image:height" content="885">',
        f'<meta property="og:image:alt" content="{"Xipper, a native archiver for macOS" if lang == "en" else "Xipper, archiviatore nativo per macOS"}">',
        '<meta name="twitter:card" content="summary_large_image">',
        f'<meta name="twitter:title" content="{esc(title)}">',
        f'<meta name="twitter:description" content="{esc(description)}">',
        f'<meta name="twitter:image" content="{OG_IMAGE}">',
    ]
    return "\n".join(lines)


def home_css():
    s = (DOCS / "index.html").read_text()
    s = re.sub(r"<!-- seo:head -->.*?<!-- /seo:head -->", "", s, flags=re.S)  # the home page's own stylesheet only
    return s[s.index("<style>"): s.index("</style>") + len("</style>")]


def glass_tags(root):
    """The Liquid Glass bundle (site/, built by `npm run build`), by a path relative to the page."""
    return f'<link rel="stylesheet" href="{root}assets/glass/glass.css">\n<script type="module" src="{root}assets/glass/glass.js"></script>'


EXTRA_CSS = """<style>
  .guide-hero { position: absolute; left: 0; right: 0; top: 60px; height: 420px; padding: 0; overflow: hidden; z-index: 0; }
  .guide { position: relative; z-index: 1; }
  .crumbs { font-size: 14px; color: var(--muted); margin: 28px 0 0; }
  .crumbs a { color: var(--muted); }
  .guide h1 { font-size: clamp(30px, 5vw, 44px); line-height: 1.12; margin: 12px 0 16px; letter-spacing: -.02em; }
  .guide h2 { margin-top: 40px; }
  .guide p, .guide li { font-size: 17px; line-height: 1.6; }
  .guide ul { padding-left: 22px; }
  .guide li { margin: 6px 0; }
  .faq details { border: 1px solid var(--border); border-radius: 12px; padding: 14px 18px; margin: 10px 0; background: var(--surface); }
  .faq summary { cursor: pointer; font-weight: 600; }
  .faq details p { margin: 10px 0 0; color: var(--muted); }
  .guides-list { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 12px; padding: 0; list-style: none; }
  .guides-list a { display: block; padding: 14px 16px; border: 1px solid var(--border); border-radius: 12px; background: var(--surface); text-decoration: none; color: var(--text); height: 100%; }
  .guides-list a:hover { border-color: var(--accent); }
  .guides-list small { display: block; color: var(--muted); margin-top: 4px; font-size: 13px; line-height: 1.4; }
  .ctabox { margin: 48px 0; padding: 24px; border-radius: 16px; background: var(--accent-soft); }
  .ctabox p { margin: 0 0 14px; }
  .badge[data-glass] { display: inline-block; vertical-align: middle; font-size: 14px; font-weight: 700; letter-spacing: .04em; text-transform: uppercase;
           padding: 4px 10px; border-radius: 999px; background: #ffb020; color: #1d1300; margin-left: 8px; }
  .beta { border: 1px solid #ffb020; border-radius: 12px; padding: 12px 16px; background: rgba(255, 176, 32, .12); font-size: 15px !important; }
</style>"""


def faq_html(lang, faq, heading_tag="h2"):
    items = "\n".join(f"<details><summary>{q}</summary><p>{a}</p></details>" for q, a in faq)
    return f'<section class="faq" id="faq"><{heading_tag}>{UI[lang]["faq"]}</{heading_tag}>\n{items}\n</section>'


def guides_list(lang, keys):
    out = []
    for k in keys:
        p = PAGES[k][lang]
        out.append(f'<li><a href="{url(lang, p["slug"])}"><strong>{esc(p["h1"])}</strong><small>{esc(p["description"])}</small></a></li>')
    return '<ul class="guides-list">\n' + "\n".join(out) + "\n</ul>"


def header(lang, dl=None):
    u = UI[lang]
    dl = dl or DOWNLOAD
    other = "it" if lang == "en" else "en"
    return f"""<header class="top">
  <div class="wrap">
    <a class="brand" href="{url(lang)}"><img src="{BASE}assets/favicon-32.png" width="28" height="28" alt="">Xipper</a>
    <nav class="links">
      <a class="opt" href="{url(lang)}#guides">{u["guides"]}</a>
      <a class="opt" href="{url(other)}" hreflang="{other}" lang="{other}">{u["other"]}</a>
      <a class="opt" href="{REPO}">GitHub</a>
      <a class="btn small primary" data-glass="button" data-material="tinted" data-size="md" data-class="bg-blue-600 text-white" href="{dl}">{u["download"].split(" ")[0]}</a>
    </nav>
  </div>
</header>"""


def footer(lang):
    u = UI[lang]
    links = " ".join(f'<a href="{url(lang, PAGES[k][lang]["slug"])}">{esc(PAGES[k][lang]["h1"])}</a>' for k in PAGES)
    return f"""<footer>
  <div class="wrap">
    <span>{u["footer"]}</span>
    <nav>
      <a href="{REPO}">GitHub</a>
      <a href="{REPO}/releases">Releases</a>
      {links}
    </nav>
  </div>
</footer>"""


def render_sections(sections):
    out = []
    for h2, blocks in sections:
        out.append(f"<h2>{esc(h2)}</h2>")
        for b in blocks:
            if isinstance(b, tuple) and b[0] == "ul":
                out.append("<ul>" + "".join(f"<li>{li}</li>" for li in b[1]) + "</ul>")
            else:
                out.append(f"<p>{b}</p>")
    return "\n".join(out)


def guide_page(key, lang):
    p = PAGES[key][lang]
    other = "it" if lang == "en" else "en"
    canonical = url(lang, p["slug"])
    alternates = {"en": url("en", PAGES[key]["en"]["slug"]), "it": url("it", PAGES[key]["it"]["slug"]),
                  "x-default": url("en", PAGES[key]["en"]["slug"])}
    related = PAGES[key]["en"]["related"]
    u = UI[lang]
    dl, dl_label = p.get("download", DOWNLOAD), p.get("download_label", u["download"])
    beta = f'<p class="beta"><strong>{esc(p["beta"].split(". ", 1)[0])}.</strong> {esc(p["beta"].split(". ", 1)[1])}</p>' if p.get("beta") else ""
    graph = [
        forensic_ld() if key == "xipper-forensic" else software_ld(lang),
        {"@type": "WebPage", "@id": canonical, "url": canonical, "name": p["title"], "description": p["description"],
         "inLanguage": lang, "dateModified": TODAY,
         "about": {"@id": BASE + ("xipper-forensic/#app" if key == "xipper-forensic" else "#app")}, "isPartOf": {"@id": BASE + "#site"}},
        {"@type": "BreadcrumbList", "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "Xipper", "item": url(lang)},
            {"@type": "ListItem", "position": 2, "name": p["h1"], "item": canonical}]},
        faq_ld(p["faq"]),
    ]
    return f"""<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{head_common(lang, p["title"], p["description"], canonical, alternates, "article")}
{home_css()}
{EXTRA_CSS}
{glass_tags("../" if lang == "en" else "../../")}
{ld_script(graph)}
</head>
<body>
<!-- Generated by scripts/make-site.py: edit the script, not this file. -->
{header(lang, dl)}
<main>
  <div class="hero guide-hero"><div class="aurora soft"></div></div>
  <div class="wrap guide">
    <nav class="crumbs" aria-label="Breadcrumb"><a href="{url(lang)}">Xipper</a> › {esc(p["h1"])} · <a href="{alternates[other]}" hreflang="{other}" lang="{other}">{u["other"]}</a></nav>
    <article>
      <h1>{esc(p["h1"])}{' <span class="badge" data-glass="badge">Beta</span>' if p.get("beta") else ""}</h1>
      {beta}
      <p class="lead">{p["lead"]}</p>
      <div class="cta">
        <a class="btn primary" data-glass="button" data-material="tinted" data-class="bg-blue-600 text-white" href="{dl}">{dl_label}</a>
        <a class="btn" data-glass="button" href="{REPO}">GitHub</a>
      </div>
{render_sections(p["sections"])}
{faq_html(lang, p["faq"])}
    </article>
    <div class="ctabox"><p>{p["cta_full"] if p.get("cta_full") else p.get("cta_text", u["cta_text"]) + " macOS 26+, M1 " + ("or later" if lang == "en" else "o successivi") + "."}</p><a class="btn primary" data-glass="button" data-material="tinted" data-class="bg-blue-600 text-white" href="{dl}">{dl_label}</a></div>
    <h2>{u["related"]}</h2>
{guides_list(lang, related)}
  </div>
</main>
{footer(lang)}
</body>
</html>
"""


IT_HOME = dict(
    title="Xipper — archiviatore nativo per macOS su Apple Silicon",
    description="Xipper è un archiviatore veloce e nativo per Mac con Apple Silicon: ZIP, 7z, tar, RAR, Apple Archive e XIZ, con password AES-256, riparazione PAR2, Finder. Gratis, MIT.",
    h1="L'archiviatore che il tuo Mac merita.",
    lead="Xipper è un archiviatore nativo per macOS su Apple Silicon. Crea, estrae, verifica, cifra, ripara e modifica file ZIP, 7z, tar, RAR e Apple Archive senza uscire dal Finder. Ha anche un comando da Terminale e un server MCP per script e agenti IA.",
    features=[
        ("Veloce su Apple Silicon", "Scrittura ZIP parallela, gzip, bzip2 e BGZF paralleli, xz, zstd e LZMA2 multi-thread, e il decoder LZMA in assembly ARM64 di 7-Zip. 0,33 s per uno ZIP da 316 MB su M3 Max, contro 6,57 s di Utility Archivio."),
        ("Modifica senza estrarre", "Elimina, rinomina e aggiungi elementi. ZIP, 7z e XIZ lasciano com'è quello che non cambia, senza ricomprimerlo."),
        ("Archivi montati come volumi", "Apri un archivio nel Finder e modificalo sul posto. All'espulsione Xipper riscrive le modifiche. Nessuna estensione del kernel."),
        ("Dati di recupero PAR2", "Compatibili con par2cmdline e MultiPar. Ripara archivi danneggiati anche quando i dati sono stati spostati da un inserimento o una cancellazione."),
        ("Estrazione sicura", "Non scrive mai fuori dalla destinazione, blocca zip slip, link esterni e zip bomb, mantiene la quarantena. I decoder RAR e 7z girano in un processo isolato."),
        ("Cifratura forte", "AES-256 per ZIP e 7z (con nomi cifrati), AEA per Apple Archive, Argon2id con AES-256-GCM per XIZ. Password nel Portachiavi con Touch ID."),
        ("ZIP che funzionano su Windows", "Niente <code>.DS_Store</code> né <code>__MACOSX</code>, nomi NFC e, su richiesta, nessun nome che Windows non sa estrarre."),
        ("Integrato in macOS", "Estensione del Finder, Azioni rapide, anteprime Quick Look e miniature, Comandi Rapidi, avanzamento nel Dock e icona nella barra dei menu."),
        ("Cambia formato in sicurezza", "Converti da ZIP a 7z e viceversa copiando i byte compressi così come sono. Xipper mostra prima il piano e verifica il nuovo archivio prima che prenda il nome."),
        ("XIZ per i dati riservati", "Il <a href=\"" + url("it", PAGES["encrypted-archive-per-folder-access"]["it"]["slug"]) + "\">formato aperto di Xipper</a>: accesso per cartella, sblocco k su n, cronologia firmata, prova di un file e cancellazione definitiva."),
        ("Post-quantum", "Ogni archivio mostra il suo stato post-quantum (completo, parziale o classico) e <em>Solo post-quantum</em> rifiuta le chiavi classiche. Le nuove identità sono X-Wing; il livello alto arriva al livello NIST 5, con chiavi ML-KEM-1024 + X25519 e firme Ed25519 + ML-DSA-87."),
        ("Chiavi che non si copiano", "Un'identità può stare nel Secure Enclave del Mac (ML-KEM-1024 + P-256): chiunque ti manda archivi, solo quel Mac li apre. Anche le firme possono nascere lì, o con un certificato o una smart card insieme a ML-DSA."),
        ("Anche su Windows", "<a href=\"" + WINDOWS + "\">Xipper XIZ per Windows</a>, gratuito, apre, crea e verifica archivi XIZ su Windows 10 e 11; si firma solo sul Mac. Oppure <code>xiz</code>, la libreria C libxiz, su Linux, Windows e macOS."),
        ("Xipper Forensic", "Un'app separata della famiglia, in beta: acquisisce dischi, cartelle e immagini in archivi XIZ forensi con catena di custodia, firme post-quantum su archivio, registro del caso e report, ed export E01. <a href=\"" + url("it", PAGES["xipper-forensic"]["it"]["slug"]) + "\">Scopri di più</a>."),
    ],
)


def it_home():
    p = IT_HOME
    canonical = url("it")
    alternates = {"en": url("en"), "it": url("it"), "x-default": url("en")}
    u = UI["it"]
    graph = [
        software_ld("it"),
        {"@type": "WebPage", "@id": canonical, "url": canonical, "name": p["title"], "description": p["description"],
         "inLanguage": "it", "dateModified": TODAY, "about": {"@id": BASE + "#app"}, "isPartOf": {"@id": BASE + "#site"}},
        faq_ld(HOME_FAQ["it"]),
    ]
    cards = "\n".join(f'<div class="card" data-glass="card"><h3>{esc(h)}</h3><p>{t}</p></div>' for h, t in p["features"])
    return f"""<!doctype html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{head_common("it", p["title"], p["description"], canonical, alternates)}
{home_css()}
{EXTRA_CSS}
{glass_tags("../")}
{ld_script(graph)}
</head>
<body>
<!-- Generated by scripts/make-site.py: edit the script, not this file. -->
{header("it")}
<main>
  <div class="hero">
  <div class="aurora"></div>
  <div class="wrap">
    <span class="pill"><span data-glass="badge">Gratis</span> licenza MIT · niente account · niente telemetria</span>
    <h1>{esc(p["h1"])}</h1>
    <p class="lead">{p["lead"]}</p>
    <div class="cta">
      <a class="btn primary" data-glass="button" data-material="tinted" data-class="bg-blue-600 text-white" href="{DOWNLOAD}">{u["download"]}</a>
      <a class="btn" data-glass="button" href="{REPO}">GitHub</a>
    </div>
    <p class="meta">Apple Silicon · macOS 26 o successivo · <a href="{url("it", "xipper-forensic")}">Xipper Forensic (beta)</a></p>
    <div class="stats">
      <div class="stat" data-glass="card" data-class="px-6 py-5 text-left"><b>0,33 s</b><small>per creare uno ZIP da 316 MB su un M3 Max</small></div>
      <div class="stat" data-glass="card" data-class="px-6 py-5 text-left"><b>6,57 s</b><small>per Utility Archivio sugli stessi file</small></div>
    </div>
    <div class="shot">
      <img src="{BASE}screenshots/archivio.png" width="1400" height="885" alt="Un archivio XIZ aperto in Xipper: elementi, inspector, verifica e dati di recupero PAR2" fetchpriority="high">
    </div>
  </div>
  </div>
  <section id="features">
    <div class="aurora soft"></div>
    <div class="wrap">
      <h2>Tutto quello che deve fare un archiviatore, in modo nativo</h2>
      <div class="grid">
{cards}
      </div>
      <div class="formats" aria-label="Formati supportati">
        <span class="chip">ZIP · ZIP64 · diviso</span><span class="chip">7z</span><span class="chip">tar · gz · bz2 · xz · zst · lz4 · br</span>
        <span class="chip">RAR · RAR5 (lettura)</span><span class="chip">Apple Archive · AEA</span><span class="chip">cpio</span>
        <span class="chip">ISO · UDF · DMG (lettura)</span><span class="chip">XIZ</span><span class="chip">BAM · CRAM 3.1 · BGZF</span>
      </div>
    </div>
  </section>
  <section id="guides">
    <div class="wrap">
      <h2>{u["guides_title"]}</h2>
      <p class="sub">{u["guides_sub"]}</p>
{guides_list("it", list(PAGES))}
    </div>
  </section>
  <section>
    <div class="wrap">
{faq_html("it", HOME_FAQ["it"])}
    </div>
  </section>
</main>
{footer("it")}
</body>
</html>
"""


def patch_home():
    path = DOCS / "index.html"
    s = path.read_text()
    canonical = url("en")
    alternates = {"en": url("en"), "it": url("it"), "x-default": url("en")}
    title = re.search(r"<title>(.*?)</title>", s).group(1)
    desc = re.search(r'<meta name="description" content="(.*?)">', s).group(1)
    graph = [
        {"@type": "WebSite", "@id": BASE + "#site", "url": BASE, "name": "Xipper", "inLanguage": ["en", "it"]},
        software_ld("en"),
        faq_ld(HOME_FAQ["en"]),
    ]
    head = (head_common("en", html.unescape(title), html.unescape(desc), canonical, alternates)
            + "\n" + EXTRA_CSS + "\n" + ld_script(graph))
    # The first run replaces the hand-written tags; later runs the marked block.
    if "<!-- seo:head -->" not in s:
        start = s.index("<title>")
        end = s.index("<style>")
        s = s[:start] + "<!-- seo:head -->\n<!-- /seo:head -->\n" + s[end:]
    s = re.sub(r"<!-- seo:head -->.*?<!-- /seo:head -->", lambda _: "<!-- seo:head -->\n" + head + "\n<!-- /seo:head -->", s, flags=re.S)
    guides = f"""<!-- seo:guides -->
  <section id="guides">
    <div class="wrap">
      <h2>{UI["en"]["guides_title"]}</h2>
      <p class="sub">{UI["en"]["guides_sub"]}</p>
{guides_list("en", list(PAGES))}
    </div>
  </section>
  <section>
    <div class="wrap">
{faq_html("en", HOME_FAQ["en"])}
    </div>
  </section>
<!-- /seo:guides -->"""
    if "<!-- seo:guides -->" not in s:
        s = s.replace("</main>", "<!-- seo:guides -->\n<!-- /seo:guides -->\n</main>", 1)
    s = re.sub(r"<!-- seo:guides -->.*?<!-- /seo:guides -->", lambda _: guides, s, flags=re.S)
    # Navigation and footer links to the guides and the Italian page.
    if 'href="#guides"' not in s:
        s = s.replace('<a href="#install">Install</a>', '<a class="opt" href="#guides">Guides</a>\n      <a class="opt" href="it/" hreflang="it" lang="it">Italiano</a>\n      <a href="#install">Install</a>', 1)
    path.write_text(s)


def write(rel, text):
    p = DOCS / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def main():
    patch_home()
    write("it/index.html", it_home())
    urls = [(url("en"), "1.0", {"en": url("en"), "it": url("it")}), (url("it"), "0.9", {"en": url("en"), "it": url("it")})]
    for key, langs in PAGES.items():
        alt = {lang: url(lang, langs[lang]["slug"]) for lang in ("en", "it")}
        for lang in ("en", "it"):
            p = langs[lang]
            assert len(p["title"]) <= 65, (p["slug"], len(p["title"]))
            assert len(p["description"]) <= 170, (p["slug"], len(p["description"]))
            rel = (p["slug"] if lang == "en" else "it/" + p["slug"]) + "/index.html"
            write(rel, guide_page(key, lang))
            urls.append((alt[lang], "0.8", alt))
    sm = ['<?xml version="1.0" encoding="UTF-8"?>',
          '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">']
    for loc, prio, alt in urls:
        sm.append(f"  <url><loc>{loc}</loc><lastmod>{TODAY}</lastmod><priority>{prio}</priority>")
        for hl, href in alt.items():
            sm.append(f'    <xhtml:link rel="alternate" hreflang="{hl}" href="{href}"/>')
        sm.append(f'    <xhtml:link rel="alternate" hreflang="x-default" href="{alt["en"]}"/>')
        sm.append("  </url>")
    sm.append("</urlset>")
    write("sitemap.xml", "\n".join(sm) + "\n")
    # Crawlers read robots.txt only at the host's root; this one documents the sitemap for the
    # day the site moves to its own domain. Submit sitemap.xml in Search Console meanwhile.
    write("robots.txt", f"User-agent: *\nAllow: /\n\nSitemap: {BASE}sitemap.xml\n")
    print(f"Xipper {VERSION}: {len(urls)} pages in the sitemap")


if __name__ == "__main__":
    main()
