# External review request: the XIZ 1.15 hybrid KEMs

*Prepared 12 December 2026 for an outside cryptographic reviewer. Italian summary at the end.*

XIZ is the open archive format of Xipper, a macOS archiver (MIT license,
<https://github.com/nicolorisitano82/xipper>). Version 1.15 of the format adds two hybrid
post-quantum KEMs for archive recipients. They are implemented and released, in Xipper 3.7.0, libxiz
1.1.0 and Xipper XIZ for Windows 0.8.0. The specification stays a **draft** until someone outside the
project has reviewed the two constructions below.

**What we ask.** Read the constructions in §1 and the deviations from the CFRG drafts in §2, then
answer the questions in §3. We estimate one to two days for the constructions alone, and two to four
more days if you also look at the C and Swift code. Findings will be published in the repository and
credited to you if you want.

## 1. The constructions

Both KEMs follow the CG framework of draft-irtf-cfrg-hybrid-kems-12 §5.5: a C2PRI combiner over a
post-quantum KEM and a nominal Diffie-Hellman group. Encapsulation keys and ciphertexts are
concatenated PQ first.

### kem 2: ML-KEM-1024 + X25519

- **Key generation.** SHAKE-256(seed, 96) = d ‖ z ‖ sk_X, from a 32-byte seed, exactly as X-Wing.
  ML-KEM-1024 `KeyGen_internal(d, z)` gives pk_M; pk_X = X25519(sk_X, 9).
- **Public key.** 1601 bytes: `0x02 ‖ pk_M[1568] ‖ pk_X[32]`.
- **Encapsulation.**
  - `(ss_M, ct_M) = ML-KEM-1024.Encaps(pk_M)`.
  - With an ephemeral X25519 key e: ct_X = X25519(e, 9) and ss_X = X25519(e, pk_X).
  - The ciphertext is 1600 bytes: `ct_M ‖ ct_X`.
- **Shared secret.** `ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "XIZ115-1024")`. The label is 11 ASCII
  bytes and there are no length prefixes.
- **Rejection.** An all-zero ss_X is refused on both sides: the writer does not encapsulate, and the
  reader treats the stanza as not opened. A damaged ct_M gives another secret through ML-KEM's
  implicit rejection.

### kem 3: ML-KEM-1024 + P-256, keys in the Apple Secure Enclave

- **Key generation.** Both secret keys are generated inside a Mac's Secure Enclave, through CryptoKit
  `SecureEnclave.MLKEM1024` and `SecureEnclave.P256.KeyAgreement`. There is no seed, and the secret key
  is an opaque blob that only that Secure Enclave can use.
- **Public key.** 1634 bytes: `0x03 ‖ pk_M[1568] ‖ pk_P[65]`. pk_P is the SEC 1 uncompressed point,
  `0x04 ‖ x ‖ y`.
- **Encapsulation.**
  - `(ss_M, ct_M) = ML-KEM-1024.Encaps(pk_M)`.
  - The ephemeral scalar e is drawn uniformly in [1, n−1] by rejection sampling.
  - ct_P = e·G, uncompressed, and ss_P = the x coordinate of e·pk_P (32 bytes).
  - The ciphertext is 1633 bytes: `ct_M ‖ ct_P`.
- **Shared secret.** `ss = SHA3-256(ss_M ‖ ss_P ‖ ct_P ‖ pk_P ‖ "XIZ115-1024-P256")`. The label is 16
  ASCII bytes.
- **Point validation.** A pk_P or ct_P that is not on the curve, or not in uncompressed form, is
  refused by the writer and by the reader.

### From the shared secret to the archive (both kems)

- **KEK.** `KEK = HKDF-SHA-256(ss, salt = key id, info = "xiz/1.15/kem" ‖ kem)`.
- **Key id.** The first 8 bytes of SHA-256 of the whole public key, kem byte included.
- **Bundle.** The KEK seals a bundle of 256-bit group keys with AES-256-GCM: a random 12-byte nonce,
  and `associated data = superblock[0..<60] ‖ type ‖ header`. The header covers the kem, ct_length,
  the ciphertext, the key id and the label (spec §13.3).
- **Custodian shares.** Shares of a k-of-n custodian group (stanza type 11) are sealed the same way;
  the plaintext is a 32-byte Shamir share.

## 2. Where we depart from the CFRG drafts, and why

draft-irtf-cfrg-concrete-hybrid-kems-04 defines three instances: MLKEM768-P256, MLKEM768-X25519
(X-Wing) and MLKEM1024-P384. Neither of our kems is one of them.

| # | Deviation | Reason |
|---|---|---|
| D1 | kem 2 pairs ML-KEM-1024 with X25519; the drafts pair ML-KEM-1024 with P-384 | X25519 is in every library we ship (CryptoKit, Monocypher) and is the group of X-Wing (§17 of the spec), already used by XIZ 1.7. The classical half is only a hedge, so we accepted its 128-bit level next to category 5 |
| D2 | kem 3 pairs ML-KEM-1024 with P-256 | The Secure Enclave does ML-KEM-1024 and P-256, not X25519 or P-384. P-256 is the only way to keep both secret keys in hardware |
| D3 | Our own labels (`XIZ115-1024`, `XIZ115-1024-P256`), not `MLKEM1024-P384` style | These are not the drafts' instances, so their labels would be wrong. Our labels differ from X-Wing's, and so does the KDF input length (139 and 210 bytes, against 134) |
| D4 | kem 2 derives keys as X-Wing does: SHAKE-256(seed, 96), not the concrete draft's PRG layout | The code is shared with X-Wing, which XIZ already uses, and the seed is 32 bytes as in X-Wing |
| D5 | Implicit rejection on the ML-KEM half, explicit rejection on the classical half (all-zero X25519 output, invalid P-256 point) | The draft errors on an invalid group element (hybrid-kems-12 §4.2). For X25519 we added the all-zero check so that every reader agrees: CryptoKit already refused it, Monocypher did not |
| D6 | HKDF with the key id as salt, on top of the KEM secret | The same pattern as the existing stanza types (§13.3, §17). It binds the KEK to the recipient's key |

## 3. Questions

1. Is the C2PRI combiner sound for **ML-KEM-1024**? hybrid-kems-12 §6.1.2 cites the X-Wing paper for ML-KEM in
   general. Is there any parameter-specific caveat?
2. **kem 3 (D2):** is ML-KEM-1024 + P-256 with the CG combiner acceptable? Is anything lost compared
   with MLKEM768-P256 or MLKEM1024-P384, other than the classical security level?
3. **Point validation and rejection (D5):** is explicit rejection of an invalid ct_P or of an all-zero
   ss_X safe here? Could it give an attacker an oracle, given that a stanza that does not open just
   means "try the next credential"?
4. **Key id (D6):** the key id is a public fingerprint, used as the HKDF salt and in the AEAD associated
   data. Any concern, beyond the documented linkability of an archive to its recipient?
5. **Keys and seeds:** the spec forbids using the same 32-byte seed for X-Wing and kem 2. Is that
   enough, or should the expansion be domain-separated?
6. Should we switch to the drafts' instances where the platform allows it, for example kem 2 →
   MLKEM1024-P384, before freezing 1.15? Or are kems 2 and 3 fine as registered values with their own
   labels?
7. Anything else in §26.1 of the spec that you would change before it is frozen.

## 4. Material

- **Specification:**
  - §26.1 (KEMs): [docs/XIZ_SPEC.md](XIZ_SPEC.md#261-kem-recipients-and-custodians-stanza-types-10-and-11);
  - §13.3 (bundles, AEAD) and §17 (X-Wing) for context.
- **Known-answer vectors:**
  - [libxiz/tests/fixtures/kem-vectors.json](../libxiz/tests/fixtures/kem-vectors.json): keys,
    ciphertexts, the two component secrets, the shared secret, the key id and the KEK, for both
    kems, with fixed randomness;
  - they are made from mlkem-native, Monocypher and BearSSL by
    [libxiz/tests/kem_vectors.c](../libxiz/tests/kem_vectors.c), and checked independently with
    CryptoKit by `Tests/XipperKitTests/XizKEMVectorTests.swift`.
- **Code:**
  - C (writer and reader): `libxiz/src/keys.c` (`kem2_*`, `kem3_encap`), `libxiz/src/writer.c`,
    `libxiz/src/keyfile.c`;
  - Swift: `Sources/XipperKit/Xiz/XizKEM.swift` (`combine`, `encapsulate`, `Kem3Key`) and
    `XizAccess.swift`.
- **Tests:**
  - Swift: `XizKEMTests`, `XizKEM3Tests` and `XizKEMVectorTests`;
  - C: `libxiz/tests/security.c` (`test_kem_writer`, `test_kem3_writer`);
  - a fuzzer that opens archives with KEM identities.
- **Earlier internal review** (an AI agent, not a person; in Italian):
  [docs/REVISIONE_KEM2.md](REVISIONE_KEM2.md). It found 11 points, all fixed.
- **Libraries:** mlkem-native 2.0.0, mldsa-native 2.0.0, BearSSL and Monocypher in libxiz; Apple
  CryptoKit in Xipper. The project wrote none of the primitives; it wrote only the combiner and the
  stanza handling.

**Out of scope:** the composite signatures (§26.2), the rest of the format, CryptoKit and the
Secure Enclave themselves, and side channels of the primitives' libraries.

---

## Riassunto in italiano

Il dossier serve a un revisore esterno. Descrive le due costruzioni (kem 2, kem 3), i 6 punti in cui
ci discostiamo dalle bozze CFRG (D1–D6), le 7 domande e il materiale: spec, vettori di prova fissi
verificati da due implementazioni indipendenti (libxiz e CryptoKit), codice e test. Quando arriva la
revisione, i rilievi vanno in un `docs/REVISIONE_KEM_ESTERNA.md`. Se non chiede modifiche al formato,
la 1.15 si congela togliendo «draft» dalla spec.
