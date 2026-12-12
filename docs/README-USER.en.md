# Xipper 3.8

*[Italiano](LEGGIMI.md) · English*

Xipper is an archiver for Macs with Apple Silicon (M1 or later) running **macOS 26 or later**. It creates, opens, verifies, repairs and extracts archives quickly and safely: ZIP, 7z, tar (gz, bz2, xz, zst, lz4, br), lz4, brotli, cpio, Apple Archive and XIZ, Xipper's own format; it also opens RAR, encrypted RAR5 included, and ISO, UDF and DMG images. For genomics it converts BAM ↔ CRAM 3.1 and builds the indexes samtools, bcftools and tabix use.

## Installing
1. Open the Xipper `.dmg` file and drag **Xipper** into **Applications**.
2. **First launch.** Xipper is signed with its own certificate, not an Apple Developer ID, so macOS blocks it the first time.
   - Open Xipper. When macOS says the developer cannot be verified, choose **Done**.
   - Go to **System Settings › Privacy & Security**, scroll to "Xipper was blocked" and click **Open Anyway**. Confirm with your password or Touch ID.
   - Or, in Terminal:

     ```bash
     xattr -dr com.apple.quarantine /Applications/Xipper.app
     ```

3. Optionally check the DMG against the SHA-256 in the `.sha256` file next to it.

## What it does
- **Compress:** drop files and folders on the window, pick format, level and an optional password (ZIP, 7z and XIZ with AES-256; Apple Archive with AEA). ZIP can also use bzip2, LZMA, xz and Deflate64 (Format menu › More ZIP methods), readable by 7-Zip and WinZip but not by Archive Utility.
- **Open and browse:** double-click an archive; preview with the space bar, drag files out to the Desktop.
- **Extract:** next to the archive, or chosen entries anywhere. Xipper never writes outside the destination, blocks zip bombs and keeps the quarantine of downloaded files.
- **Edit without extracting:** in the browser, right-click › **Rename…**, **Delete**, **Add Files…**, or drop files on the table. ZIP, 7z and XIZ keep what does not change as it is, without recompressing it (in a solid 7z, only the blocks you touch are compressed again).
- **Mount as a volume:** the **Mount** button (or Finder › Xipper › Mount as a Volume). The archive appears in `/Volumes`; open and edit it in the Finder, and when you eject it Xipper asks whether to save the changes.
- **Proof of existence:** in the inspector, **Time-Stamp Now** asks for a time-stamp of the archive (signed or not) and keeps it next to it, in `name.xiz.ers` (RFC 4998); **Renew** keeps it valid before the authority's certificate expires. It needs an authority in **Settings › Keys**. Keep the `.ers` file with the archive.
- **Verify and repair:** **Verify** checks integrity without writing anything. **Create Recovery Data** (inspector) writes PAR2 files next to the archive; if the archive ever gets damaged, **Repair** rebuilds it, even when data was shifted by an insertion or a deletion. In XIZ archives the recovery data can live inside the archive (Settings › General › Recovery Data), with an optional monthly background check.
- **Smaller photos:** with Settings › Formats › XIZ › «Smaller JPEG photos», JPEG files take about 20% less space and extract identical byte for byte (archives readable by Xipper 2.7 and later).
- **Smaller tables:** with Settings › Formats › XIZ › «Smaller CSV Tables» CSV, TSV and BED files are compressed column by column with OpenZL: tables of numbers take 10 to 30% less space than at the Maximum level, open faster and extract identical byte for byte (archives readable by Xipper 3.1 and later; from the command line `xipper create --tables`).
- **Smaller AI models:** with Settings › Formats › XIZ › «Smaller AI Models» model weights (`.safetensors` and PyTorch `.pt`, `.pth`, `.bin`, `.ckpt`) are compressed tensor by tensor with OpenZL: 5 to 9% smaller than at the Maximum level, at zstd's speed, and they extract identical byte for byte (archives readable by Xipper 3.1 and later; from the command line `xipper create --models`).
- **Signed documents:** `.p7m` files, signed PDFs and ASiC containers open in the **Signed document** window (for PDFs: **File › Verify Signature…**), which tells who signed, when, whether the signature is qualified according to the EU trusted list (for Italy, AgID's) and whether the certificate was revoked; online checks happen only with your permission. **File › Sign Digitally…** signs a file as `.p7m` with a certificate from the Keychain or a smart card, with a time-stamp if you like, also next to or over existing signatures. Xipper checks signatures technically: the legal value of a specific case is for an expert to assess.
- **Forensic archives:** archives made by Xipper Forensic (a separate product) open, verify and extract like any other XIZ; the inspector shows the case, the evidence item, the source fingerprint and the hand-overs, read-only.
- **Smaller PNGs, PDFs and documents:** with Settings › Formats › XIZ › «Smaller PNGs, PDFs and documents» Xipper recompresses the data inside PNG images, PDFs and Office and EPUB documents: on real files PNGs take about 30% less space, PDFs 17%, documents 13%, and they extract identical byte for byte (archives readable by Xipper 3.0 and later).
- **Apple codecs:** on macOS 27, Settings › Formats › XIZ › «Apple codecs (LZRAVEN and LZMESH)» uses Apple's compressors: archives smaller than LZMA2 at the Maximum level, faster to open at the other levels. They can be read on macOS 27 only.
- **Versions:** every change to a XIZ archive keeps its previous version. In the inspector, the **Versions** section opens the archive as it was, read-only; **Update from a Folder…** adds new or changed files and removes the ones that are gone (also from the command line: `xipper versions`, `xipper update`).
- **Change format with little space:** from ZIP, 7z or uncompressed tar to XIZ, **Change Format…** offers «Convert with Little Free Space» when the disk cannot hold both archives: Xipper converts one batch at a time and frees the original's space as it goes; the original is deleted at the end. If it stops, even because of a power cut, reopening the original lets Xipper resume where it left off.
- **XIZ for sensitive data:** with the XIZ format, the **Access** button sets reserved folders, who opens what (password or public key), groups of custodians (for example 2 of 3 must unlock together), erasable files and your signature. Your keys live in the Keychain (**Settings › Keys**, Touch ID); new identities are post-quantum (X-Wing: ML-KEM-768 + X25519), so an archive recorded today stays protected from future quantum computers, and so are new signing keys (Ed25519 + ML-DSA-65: the signature holds as long as either does; checking it needs Xipper 3.2). A signing key can also be made in the Mac's Secure Enclave, which it never leaves (it cannot be copied and is lost with the Mac; checked by Xipper 3.3), and XIZ archives can be signed with a certificate or a smart card too. Keys from age 1.3 can be imported too (`age1pq1…`, `AGE-SECRET-KEY-PQ-1…` and classic `age1…`). Since 3.7 there is also a **high level** (NIST category 5, XIZ 1.15): ML-KEM-1024 + X25519 identities (`xizkem1…`) and Ed25519 + ML-DSA-87 signing keys (`xizsigc1…`), in **Settings › Keys** or with `xipper keygen --pq --level 5`; archives made with them need Xipper 3.7. Keys that never leave their device reach the post-quantum level too: a high-level Secure Enclave key (P-256 + ML-DSA-87), and a certificate or smart card paired with a post-quantum key (**Together with the Certificate Also Sign With**, or `xipper create --certificate NAME --sign KEY`), so the signature carries your certified name and holds against quantum computers as well. An identity can be made in the Secure Enclave too (ML-KEM-1024 + P-256, `xipper keygen --secure-enclave`): anyone can send you archives with its public key, only this Mac opens them; for important archives always add another key or a password. Since 3.7 the inspector, `xipper info`, `xiz info` and the Windows app show whether an archive is post-quantum (**Yes**, **Partial** when a classic X25519 key also opens it, **No**), the Access sheet warns about classic keys and **Post-Quantum Only** (`--require-pq`) refuses them, and classic signatures are marked as such. Since 3.5 an XIZ password can be bound to a **key file** (`.xizfactor`, **Also Require a Key File**): the archive opens only with both, and whoever steals the archive cannot even try passwords. In an archive, the inspector shows the signed history; right-click a file for **Create Proof of Inclusion…** or **Erase Permanently…**; **File › Verify Proof of Inclusion…** checks a proof. The same from the command line: give each person access only to their folders (password or public key), require 2 of 3 custodians to open a part, sign every change so `xipper history` shows who changed what and when, prove that one file belongs to the archive without handing over the rest (`prove`, `verify-proof`), and erase a file for good (`erase`, in archives created as erasable; copies made before keep it). `xipper help` lists the options.
- **Strong passwords:** under the password, **Strength** estimates with zxcvbn how many guesses it needs (common passwords, names, words, dates, keyboard patterns) and how long 1000 GPUs would take; "Summer2026!" falls in seconds. **Generate Secure Password** offers a passphrase of 6 Italian or English words (77 bits). A weak password asks for confirmation; on the command line it needs `--weak-password-ok`, and `xipper passphrase` makes a passphrase.
- **Genomics:**
  - BGZF compatible with `bgzip`;
  - **CRAM 3.1**: open a `.cram` or `.bam` and use **Convert to BAM…** / **Convert to CRAM…** with the reference FASTA (CRAM is usually 30–50% smaller than BAM, and samtools reads it);
  - `.bai`/`.csi`, `.crai`, BCF `.csi`, `.fai` and tabix indexes (SAM too);
  - VCF/BCF/BAM/CRAM checks and checksum manifests.

Xipper speaks Italian, English, German, French, Spanish, Japanese and Simplified Chinese, and announces job progress to VoiceOver. RAR and 7z archives are decoded in a separate, isolated process: a malformed archive cannot make Xipper quit.

## Finder integration
On first launch Xipper offers three optional steps: the Finder extension, Xipper as the default app for archives, and the `xipper` command in Terminal. Reopen them from **Help › Welcome to Xipper**.

- **Xipper menu and toolbar button:** enable **Xipper in the Finder** in **System Settings › General › Login Items & Extensions › Finder Extensions**.
- **Quick Actions / Services:** **Compress with Xipper**, **Extract with Xipper**, **Verify with Xipper**.
- **Quick Look** for archives and **Shortcuts** actions (Compress, Extract, Verify, List Contents).

Xipper's Finder menu offers the fitting action first: **Decompress** on archives, **Compress** on everything else; the others are under **More with Xipper**.

Finder actions always create new files next to the originals and never overwrite anything.

## Known limits
- **RAR** opens read-only (multi-volume too); encrypted RAR5 archives open with their password, but not encrypted RAR 4 or encrypted multi-volume ones; ISO, UDF and DMG images open read-only (Xipper reads them without mounting them in the Finder); MPEG-G is planned, with no date yet.
- CRAM files are not browsed like archives: convert them to BAM, with the reference FASTA they were written with.
- Encrypted Apple Archives need a password of at least 20 characters (a macOS limit).
- A mounted archive is a local WebDAV volume: the first time a very large file is opened, the Mac reads all of it.

## Acknowledgements
Xipper includes open-source code (zstd, libdeflate, liblzma, htscodecs, libarchive, Argon2, LZMA SDK, Brotli, brunsli, preflate, OpenZL): the licenses are in **Xipper › Acknowledgements**.

## Updates
Once a day Xipper asks GitHub whether there is a new version (also from **Xipper › Check for Updates…**). It downloads it only if you say so, checks its SHA-256 and opens the disk image: drag Xipper into **Applications** as the first time.

## Privacy
Xipper collects no data. Its only connection to the Internet is the update check on GitHub, which can be turned off in **Settings › General**.

## Problems
Open an issue at <https://github.com/nicolorisitano82/xipper/issues> with your macOS version, what you did and what happened.
