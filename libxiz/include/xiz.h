/*
 * libxiz — an independent C99 reader (and writer) of XIZ archives.
 * Implements docs/XIZ_SPEC.md (XIZ 1.9). MIT license, see libxiz/README.md.
 *
 * Conventions
 *  - Every function that can fail returns an `int` status (XIZ_OK = 0, otherwise a negative
 *    xiz_status) and fills the optional `xiz_error *err` with the code and a message.
 *  - Handles are opaque. An xiz_archive is not thread-safe: use one per thread (opening the
 *    same source twice is fine).
 *  - Strings are UTF-8. Paths inside an archive are '/'-separated byte strings and may contain
 *    anything but NUL; lengths are given explicitly.
 *  - Nothing is ever written outside the destination given to xiz_extract.
 */
#ifndef XIZ_H
#define XIZ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) && defined(XIZ_SHARED)
#  ifdef XIZ_BUILDING
#    define XIZ_API __declspec(dllexport)
#  else
#    define XIZ_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) && defined(XIZ_SHARED)
#  define XIZ_API __attribute__((visibility("default")))
#else
#  define XIZ_API
#endif

#define XIZ_LIB_VERSION "0.1.0"
/* Highest XIZ minor version this library reads. */
#define XIZ_FORMAT_MINOR 15

/* ------------------------------------------------------------------ errors */

typedef enum xiz_status {
    XIZ_OK = 0,
    XIZ_E_ARG = -1,              /* invalid argument */
    XIZ_E_NOMEM = -2,
    XIZ_E_IO = -3,               /* read or write failed */
    XIZ_E_NOT_XIZ = -4,          /* no XIZ superblock */
    XIZ_E_CORRUPT = -5,          /* violates the specification */
    XIZ_E_UNSUPPORTED = -6,      /* newer version, unknown required feature, critical field… */
    XIZ_E_PASSWORD_REQUIRED = -7,
    XIZ_E_WRONG_PASSWORD = -8,   /* no credential opens the archive */
    XIZ_E_AUTH = -9,             /* AES-GCM authentication failed: data altered */
    XIZ_E_CHECKSUM = -10,        /* CRC-32C mismatch */
    XIZ_E_DIGEST = -11,          /* content SHA-256 / HMAC mismatch */
    XIZ_E_LIMIT = -12,           /* a decoder or caller limit was exceeded */
    XIZ_E_NOT_FOUND = -13,
    XIZ_E_UNSAFE = -14,          /* unsafe path or symbolic link (extraction) */
    XIZ_E_LOCKED = -15,          /* the entry's access group is not held */
    XIZ_E_ERASED = -16,          /* the entry's key slot was erased */
    XIZ_E_EXISTS = -17,          /* destination exists (extraction without overwrite) */
    XIZ_E_CALLBACK = -18,        /* a callback asked to stop */
    XIZ_E_FACTOR_REQUIRED = -19  /* a password is bound to a key file (factor, XIZ 1.14) not given */
} xiz_status;

typedef struct xiz_error {
    int code;
    char message[256];
} xiz_error;

XIZ_API const char *xiz_status_name(int code);
XIZ_API const char *xiz_version(void);

/* ------------------------------------------------------------------ sources */

/* Reads exactly `len` bytes at `offset`; returns 0 on success, non-zero on failure. */
typedef int (*xiz_read_fn)(void *ctx, uint64_t offset, void *buf, size_t len);

typedef struct xiz_source {
    xiz_read_fn read;
    void *ctx;
    uint64_t size;              /* total size of the archive */
    void (*close)(void *ctx);   /* optional, called by xiz_close */
} xiz_source;

/* A source over a file (UTF-8 path; wide API on Windows). */
XIZ_API int xiz_source_file(xiz_source *out, const char *path, xiz_error *err);
/* A source over memory (not copied; must outlive the archive). */
XIZ_API void xiz_source_memory(xiz_source *out, const void *data, size_t size);

/* ------------------------------------------------------------------ opening */

typedef struct xiz_open_options {
    const char *password;               /* NULL: none */
    const char *const *passwords;       /* more passwords (custodians, recipients), may be NULL */
    size_t password_count;
    const uint8_t (*identities)[32];    /* X25519 secret keys (XIZ 1.3 public-key recipients) */
    size_t identity_count;
    uint64_t max_catalog;               /* decompressed catalog limit; 0 = 1 GiB (§5) */
    uint32_t max_entries;               /* 0 = 10,000,000 */
    unsigned flags;                     /* XIZ_OPEN_* */
    const uint8_t (*pq_identities)[32]; /* X-Wing secret seeds (XIZ 1.7 post-quantum recipients, §17) */
    size_t pq_identity_count;
    /* Second factors (XIZ 1.14, §24.3): the 32 bytes of each key file (XIZ-FACTOR-1-…), tried on the
     * password-with-factor stanzas whose factor id matches. When such a stanza's factor is missing and
     * nothing else opens the archive, xiz_open fails with XIZ_E_FACTOR_REQUIRED. */
    const uint8_t (*factors)[32];
    size_t factor_count;
    /* KEM recipients (XIZ 1.15, §26.1): kem 2 (ML-KEM-1024 + X25519) secret seeds, the 32 bytes of
     * XIZ-SECRET-KEY-KEM-1-… after its kem byte (xiz_parse_secret returns XIZ_SECRET_KEM2). */
    const uint8_t (*kem_identities)[32];
    size_t kem_identity_count;
} xiz_open_options;

/* XIZ 1.14 (§24): a type 9 key commitment is checked against every unwrapped key, and an archive with
 * version_minor >= 14 without one is refused (XIZ_E_CORRUPT). Passwords are used as the bytes given:
 * libxiz does not normalize Unicode, so pass them in NFC (§24.2), as Xipper writes them. */

/* Key files (the text Xipper writes): returns the kind and the 32 secret bytes, XIZ_E_ARG for a
 * malformed key, XIZ_E_NOT_FOUND when the text holds none. Recognized, one per file:
 * XIZ-SECRET-KEY-1-… and AGE-SECRET-KEY-1… (X25519, for `identities`), XIZ-SECRET-KEY-PQ-1-… and
 * AGE-SECRET-KEY-PQ-1… (X-Wing seed, for `pq_identities`), XIZ-SECRET-KEY-KEM-1-… (kem 2 seed, for
 * `kem_identities`, XIZ 1.15), XIZ-FACTOR-1-… (for `factors`). */
#define XIZ_SECRET_X25519 1
#define XIZ_SECRET_XWING  2
#define XIZ_SECRET_FACTOR 3
#define XIZ_SECRET_KEM2   4   /* XIZ-SECRET-KEY-KEM-1-… with kem 2 (ML-KEM-1024 + X25519), for `kem_identities` */
XIZ_API int xiz_parse_secret(const char *text, size_t len, uint8_t out[32]);

/* Recipients' public keys (text forms of §13.3, §17, §26.1): xizpk1… and age1… (X25519, 32 bytes),
 * xizpq1… and age1pq1… (X-Wing, 1216 bytes), xizkem1… (kem 2, 1601 bytes: kem ‖ ML-KEM-1024 ‖ X25519;
 * kem 3, 1634 bytes: kem ‖ ML-KEM-1024 ‖ P-256, whose secret is in a Mac's Secure Enclave).
 * Returns XIZ_SECRET_X25519, XIZ_SECRET_XWING or XIZ_SECRET_KEM2 (any xizkem1…, its kem in out[0]), the
 * key in `out` (cap at least 1216; 1634 for xizkem1…, a smaller cap refuses kem 3 keys) and its
 * length; XIZ_E_ARG when malformed. */
XIZ_API int xiz_parse_public_key(const char *text, size_t len, uint8_t *out, size_t cap, size_t *out_len);
/* A new identity: post_quantum 0 X25519, 1 X-Wing, 2 kem 2 (ML-KEM-1024 + X25519, XIZ 1.15). The
 * secret text (XIZ-SECRET-KEY-1-…, -PQ-1-… or -KEM-1-…, cap 72) and the public one to give senders
 * (xizpk1…, cap 64; xizpq1…, cap 1700; xizkem1…, cap 2200). */
XIZ_API int xiz_generate_identity(int post_quantum, char *secret, size_t secret_cap, char *pub, size_t pub_cap);
/* The public text of a secret key text. */
XIZ_API int xiz_public_from_secret(const char *secret_text, size_t len, char *pub, size_t cap);
/* A new second factor (§24.3): its text XIZ-FACTOR-1-… (cap 64) and, if `out`, its 32 bytes. */
XIZ_API int xiz_generate_factor(char *text, size_t cap, uint8_t out[32]);

/* Accept 0.1 beta archives (§9). */
#define XIZ_OPEN_ALLOW_BETA 1u
/* Open an encrypted XIZ 1.3 archive without credentials: structure, groups and signatures
 * only (every group hidden). Encrypted 1.0–1.2 archives still need a password. */
#define XIZ_OPEN_NO_KEYS 2u

typedef struct xiz_archive xiz_archive;

XIZ_API int xiz_open(xiz_archive **out, const xiz_source *src, const xiz_open_options *opt, xiz_error *err);
XIZ_API int xiz_open_file(xiz_archive **out, const char *path, const xiz_open_options *opt, xiz_error *err);
XIZ_API void xiz_close(xiz_archive *a);

/* Required feature bits (§3). */
#define XIZ_FEATURE_ENCRYPTED    0x0001u
#define XIZ_FEATURE_DICTIONARIES 0x0002u
#define XIZ_FEATURE_APPEND_CHAIN 0x0004u
#define XIZ_FEATURE_GENOMIC      0x0008u
#define XIZ_FEATURE_DIRECTORY    0x0010u
#define XIZ_FEATURE_LZMA2        0x0020u
#define XIZ_FEATURE_JPEG         0x0040u  /* brunsli frames (§16): needs a build with XIZ_JPEG */
#define XIZ_FEATURE_APPLE        0x0080u  /* LZRAVEN / LZMESH frames (§18): macOS 27 or later only */
#define XIZ_FEATURE_DEFLATE      0x0100u  /* documents with recompressed Deflate streams (§19): XIZ_PREFLATE */
#define XIZ_FEATURE_FORENSIC     0x0200u  /* forensic profile (§20): images, frame hashes, custody */
#define XIZ_FEATURE_TABLES       0x0400u  /* delimited tables in OpenZL frames (§21): needs a build with XIZ_OPENZL */
#define XIZ_FEATURES_KNOWN       (XIZ_FEATURE_ENCRYPTED | XIZ_FEATURE_DICTIONARIES | XIZ_FEATURE_DIRECTORY | XIZ_FEATURE_LZMA2 | \
                                  XIZ_FEATURE_JPEG | XIZ_FEATURE_APPLE | XIZ_FEATURE_DEFLATE | XIZ_FEATURE_FORENSIC | \
                                  XIZ_FEATURE_TABLES)

/* 1 when this build decodes JPEG frames (codec 4, §16), 0 when it refuses them. */
XIZ_API int xiz_has_jpeg(void);
/* 1 when this process decodes LZRAVEN and LZMESH frames (codecs 5 and 6, §18): macOS 27 or later. */
XIZ_API int xiz_has_apple_codecs(void);
/* 1 when this build decodes documents with recompressed Deflate streams (codec 7, §19). */
XIZ_API int xiz_has_preflate(void);
XIZ_API int xiz_has_openzl(void);

typedef struct xiz_info {
    uint16_t version_major, version_minor;  /* superblock */
    uint16_t required_features, optional_features;
    uint8_t archive_id[16];
    int encrypted;
    uint32_t segments;          /* 1 + appended segments (§11) */
    uint32_t frame_count;       /* footer */
    uint32_t entry_count;       /* footer: every entry, including hidden groups */
    uint64_t total_bytes;       /* footer */
    size_t visible_entries;     /* entries this reader can list */
    uint32_t dictionaries;      /* dictionary frames (§12) */
    int has_directory;          /* XIZ 1.3 directory (§13) */
    uint16_t group_count;       /* groups in the directory (1.3) */
    uint16_t hidden_groups;     /* groups whose key this reader does not hold */
    uint32_t erased_entries;    /* erasable entries whose slot was erased (§13.7) */
    int erasable;               /* directory flag: erasable archive */
    uint64_t data_start;        /* 64 + keys block */
    uint64_t footer_offset;     /* of the current footer */
    uint64_t trailing_bytes;    /* bytes after the footer (an interrupted append) */
    uint32_t codec_frames[9];   /* frames per codec: store, zstd, LZMA2, ARM64+LZMA2, brunsli JPEG, LZRAVEN, LZMESH, preflate, OpenZL */
} xiz_info;

XIZ_API int xiz_get_info(const xiz_archive *a, xiz_info *out);

/* ------------------------------------------------------------------ entries */

#define XIZ_TYPE_FILE 0
#define XIZ_TYPE_DIRECTORY 1
#define XIZ_TYPE_SYMLINK 2

typedef struct xiz_entry {
    const char *path;           /* NUL-terminated copy; path_len is authoritative */
    size_t path_len;
    int type;
    uint64_t size;
    uint16_t mode;              /* permission bits as stored (0o7777) */
    uint32_t uid, gid;
    int64_t mtime_sec;
    uint32_t mtime_nsec;
    const char *link;           /* symlink target, NUL-terminated copy */
    size_t link_len;
    int has_digest;
    uint8_t digest[32];         /* SHA-256, or HMAC-SHA-256 when encrypted (§6.3) */
    uint16_t group;             /* access group (1.3), 0 otherwise */
    int erasable;               /* has a key slot (§13.7) */
    int has_proof;              /* 1.3 proof data (salt and plain SHA-256) is readable */
    uint8_t proof_salt[16];
    uint8_t proof_sha256[32];
    size_t xattr_count;
    uint32_t extent_count;
    int is_image;               /* 1.10: a disk or volume image (§20.3) */
} xiz_entry;

XIZ_API size_t xiz_entry_count(const xiz_archive *a);
XIZ_API int xiz_get_entry(const xiz_archive *a, size_t index, xiz_entry *out);
XIZ_API int xiz_get_xattr(const xiz_archive *a, size_t index, size_t i, const char **name, size_t *name_len,
                          const uint8_t **value, size_t *value_len);
/* Exact path lookup (leading '/' and './' ignored). */
XIZ_API int xiz_find(const xiz_archive *a, const char *path, size_t *index);

/* Receives content; return non-zero to stop (XIZ_E_CALLBACK). */
typedef int (*xiz_write_fn)(void *ctx, const void *data, size_t len);

/* Streams one file's content (a symlink: its target) and checks the stored digest at the end. */
XIZ_API int xiz_read_entry(xiz_archive *a, size_t index, xiz_write_fn write, void *ctx, xiz_error *err);
/* Reads into a new buffer (free with xiz_free); at most `max` bytes, 0 = no limit. */
XIZ_API int xiz_read_entry_alloc(xiz_archive *a, size_t index, uint64_t max, uint8_t **data, size_t *len, xiz_error *err);
XIZ_API void xiz_free(void *p);

/* ------------------------------------------------------------------ verification */

typedef struct xiz_test_report {
    uint32_t frames_checked;
    uint32_t frames_failed;
    uint32_t frames_skipped;    /* groups this reader cannot open */
    uint64_t files_checked;
    uint64_t files_failed;
    uint64_t bytes_checked;
} xiz_test_report;

/* Called for every problem found: frame index or entry index (the other is -1). */
typedef void (*xiz_problem_fn)(void *ctx, long frame, long entry, int code, const char *message);

/* Checks every frame (header, CRC-32C, authentication, exact size) and, unless `frames_only`,
 * every file's digest. Returns XIZ_OK when nothing failed. */
XIZ_API int xiz_test(xiz_archive *a, int frames_only, xiz_problem_fn problem, void *ctx, xiz_test_report *report,
                     xiz_error *err);

/* Progress over a whole operation, in uncompressed bytes. A nonzero return cancels it: the call
 * returns XIZ_E_CALLBACK. Called often (every frame or write), so it should be cheap. */
typedef int (*xiz_progress_fn)(void *ctx, uint64_t done, uint64_t total);

/* xiz_test with progress and cancellation; `ctx` goes to both callbacks. */
XIZ_API int xiz_test_progress(xiz_archive *a, int frames_only, xiz_problem_fn problem, xiz_progress_fn progress,
                              void *ctx, xiz_test_report *report, xiz_error *err);

/* ------------------------------------------------------------------ forensic profile (§20) */

/* One record of a segment's forensic block. `value` is NUL-terminated (JSON records are text). */
typedef struct xiz_forensic_record {
    uint32_t segment;
    uint16_t type;               /* 0x8001 frame hashes, 0x0002 case, 0x0003 device, 0x8004 source hashes,
                                    0x8005 unreadable sectors, 0x0006 log, 0x0007 custody, 0x0008 acquisition */
    const uint8_t *value;        /* owned by the archive */
    size_t length;
} xiz_forensic_record;

typedef struct xiz_forensic_report {
    uint32_t segments, custody_segments;
    uint32_t frames_checked;     /* every frame, against its signed SHA-256 (no key needed) */
    uint32_t frames_altered;
    uint32_t frames_unhashed;
    uint32_t images;             /* image entries this reader can see */
    uint32_t images_checked;     /* content read (needs the keys) and compared with the source SHA-256 */
    uint32_t images_failed;
    int profile_ok;              /* blocks, custody segments, frame hash records and roots, case record */
    uint8_t last_image_sha256[32];
    /* Logical acquisitions: forensic/inventory.jsonl against the SHA-256 in the signed acquisition
     * record, then every acquired file against its line (both need the keys when encrypted). */
    int has_inventory;
    int inventory_ok;            /* the inventory is the signed one */
    uint32_t inventory_files;    /* acquired files it lists, each checked */
    uint32_t inventory_failed;   /* problems: content differs, missing, unlisted, unreadable lines */
} xiz_forensic_report;

/* Every forensic record, oldest segment first; free the array (not the values) with xiz_free.
 * XIZ_E_UNSUPPORTED for an archive without the forensic profile. */
XIZ_API int xiz_forensic_records(xiz_archive *a, xiz_forensic_record **records, size_t *count, xiz_error *err);
/* Checks the profile (§20.4) except signatures (xiz_get_signature) and MD5/SHA-1: segments, frame
 * hashes, and, when the archive was opened with keys (or is not encrypted), each image against the
 * source SHA-256. Problems go to `problem`; the return value is an error only when checking could not run. */
XIZ_API int xiz_forensic_verify(xiz_archive *a, xiz_problem_fn problem, void *ctx, xiz_forensic_report *report, xiz_error *err);

/* ------------------------------------------------------------------ recovery record (§15) */

typedef struct xiz_recovery_info {
    uint32_t slice_size;
    uint32_t data_slices;
    uint32_t recovery_slices;    /* damaged places the record can rebuild */
    uint64_t protected_length;   /* the archive proper, before the record */
    uint64_t record_bytes;
} xiz_recovery_info;

typedef struct xiz_recovery_report {
    int has_record;
    xiz_recovery_info info;
    uint32_t damaged_data_slices;
    uint32_t damaged_recovery_slices;
    uint32_t damaged_metadata;   /* damaged header/table copies and trailer, of 3 */
    int repairable;              /* damaged data slices <= intact recovery slices */
    int repaired;
} xiz_recovery_report;

/* Work on the file by path, without the password: the record covers the bytes as written. */
XIZ_API int xiz_recovery_info_file(const char *path, xiz_recovery_info *out, xiz_error *err);  /* XIZ_E_NOT_FOUND: none */
/* Checks every slice; with `repair`, rebuilds damaged bytes (and the record's own damage) in place.
 * Returns XIZ_OK also when damage is found: read the report. */
XIZ_API int xiz_recovery_scrub(const char *path, int repair, xiz_recovery_report *report, xiz_error *err);
/* Appends a record of `redundancy` percent (1–100), replacing any. Appending a segment removes it. */
XIZ_API int xiz_recovery_add(const char *path, double redundancy, xiz_recovery_info *out, xiz_error *err);
XIZ_API int xiz_recovery_remove(const char *path, int *removed, xiz_error *err);

/* ------------------------------------------------------------------ extraction */

#define XIZ_EXTRACT_OVERWRITE          0x01u  /* replace existing files (never through a symlink) */
#define XIZ_EXTRACT_EXTERNAL_SYMLINKS  0x02u  /* allow symlinks pointing outside the destination */
#define XIZ_EXTRACT_NO_PERMISSIONS     0x04u  /* ignore stored modes (umask defaults) */
#define XIZ_EXTRACT_NO_TIMES           0x08u  /* do not restore mtimes */
#define XIZ_EXTRACT_OWNER              0x10u  /* restore uid/gid (POSIX, needs privileges) */
#define XIZ_EXTRACT_NO_SYMLINKS        0x20u  /* skip every symlink */
#define XIZ_EXTRACT_CONTINUE           0x40u  /* go on after a damaged file (it is removed) */
#define XIZ_EXTRACT_FOLD_CASE          0x80u  /* names equal but for case (or that Windows makes equal) get
                                                 "name (2).ext"; always on for Windows and for a
                                                 case-insensitive destination on macOS */

/* Answers of the `conflict` callback. */
#define XIZ_CONFLICT_SKIP       0  /* leave the existing file, report the entry as skipped */
#define XIZ_CONFLICT_OVERWRITE  1  /* replace it (never through a symlink; a folder is never replaced) */
#define XIZ_CONFLICT_RENAME     2  /* write the entry as "name (2).ext", the first free number */
#define XIZ_CONFLICT_CANCEL     3  /* stop: xiz_extract returns XIZ_E_CALLBACK */

typedef struct xiz_extract_options {
    unsigned flags;
    const char *const *select;   /* entries (or folders) to extract; NULL = all */
    size_t select_count;
    uint64_t max_bytes;          /* refuse when the selection declares more; 0 = no limit */
    /* Called for each entry skipped or failed (path as stored). */
    void (*skipped)(void *ctx, const char *path, int code, const char *reason);
    /* Called after each entry is written. */
    void (*progress)(void *ctx, const char *path, uint64_t bytes);
    void *ctx;
    /* Bytes written over the whole selection (declared total); nonzero cancels: the file being
     * written is removed and xiz_extract returns XIZ_E_CALLBACK. Optional. */
    xiz_progress_fn bytes;
    /* After each file, folder or link is created: `disk_path` is the name it got, relative to the
     * destination, '/'-separated, UTF-8 (differs from `path` when made valid for Windows or
     * renamed). Optional. */
    void (*written)(void *ctx, const char *path, const char *disk_path);
    /* When a file or link to create already exists; returns XIZ_CONFLICT_*. NULL: the
     * XIZ_EXTRACT_OVERWRITE flag decides. */
    int (*conflict)(void *ctx, const char *path, const char *disk_path);
} xiz_extract_options;

typedef struct xiz_extract_report {
    uint64_t files, directories, symlinks, bytes;
    uint64_t skipped;            /* unsafe paths, unsafe symlinks, existing files */
    uint64_t failed;             /* damaged content (with XIZ_EXTRACT_CONTINUE) */
    uint64_t renamed;            /* written under another name: case collisions, conflicts answered RENAME */
} xiz_extract_report;

/* Extracts into `dest` (created if missing). Declared sizes are compared with max_bytes before
 * anything is written. */
XIZ_API int xiz_extract(xiz_archive *a, const char *dest, const xiz_extract_options *opt, xiz_extract_report *report,
                        xiz_error *err);

/* Windows: the file name an archive component gets on disk (<>:"|?*\ and controls → '_', reserved
 * device names prefixed with '_', trailing dots and spaces dropped). Exposed for tests; works on
 * every platform. Writes at most cap bytes including the NUL; returns the length. */
XIZ_API size_t xiz_windows_name(const char *component, size_t len, char *out, size_t cap);

/* ------------------------------------------------------------------ XIZ 1.3 */

typedef struct xiz_group {
    uint16_t id;
    int held;                    /* this reader holds its key (or the archive is not encrypted) */
    const char *name;            /* NULL when not held */
    size_t prefix_count;
} xiz_group;

XIZ_API size_t xiz_group_count(const xiz_archive *a);
XIZ_API int xiz_get_group(const xiz_archive *a, size_t i, xiz_group *out);
XIZ_API const char *xiz_group_prefix(const xiz_archive *a, size_t i, size_t p);

typedef struct xiz_stanza {
    int type;                    /* 1 password, 2 password recipient, 3 public key, 4 threshold, 5 share,
                                    6 post-quantum recipient, 7 post-quantum share (§17),
                                    8 password with factor, 9 key commitment (§24) */
    const char *label;           /* visible label (types 2–7), "" otherwise */
    int opened;                  /* a credential opened it */
    int threshold_id, k, n, x;   /* threshold (4) and share (5, 7) */
    int quantum_safe;            /* a quantum computer cannot open it: a password, a key file or an
                                    X-Wing key (0 for X25519, types 3 and 5 kind 2); for a threshold
                                    (4): fewer than k of its custodians are on X25519 */
    int kem;                     /* KEM stanzas (10, 11, XIZ 1.15): the kem (2 = ML-KEM-1024 + X25519,
                                    3 = ML-KEM-1024 + P-256 in a Mac's Secure Enclave, not opened by libxiz);
                                    a kem this version does not know cannot be opened here */
} xiz_stanza;

XIZ_API size_t xiz_stanza_count(const xiz_archive *a);

/* Post-quantum status (STUDIO_XIZ_POSTQUANTUM phase 0), from the public parts only. Weakest link:
 * one X25519 recipient, or a k-of-n group with k custodians on X25519, exposes what it opens. */
enum { XIZ_PQ_NONE = 0,       /* not encrypted */
       XIZ_PQ_COMPLETE = 1,   /* every path is a password, a key file or X-Wing */
       XIZ_PQ_PARTIAL = 2,    /* at least one classical path, and at least one that is not */
       XIZ_PQ_CLASSICAL = 3 };/* every path is classical */
typedef struct xiz_pq_report {
    int encryption;              /* XIZ_PQ_* */
    size_t exposed;              /* classical paths: stanzas with quantum_safe == 0 (types 3, 4) */
    uint32_t pq_signatures;      /* segments signed with algorithm 4, 5, or 6 with a post-quantum component */
    uint32_t classical_signatures; /* segments signed with algorithm 1, 2 or 3 */
    uint32_t downgraded_signatures; /* algorithm 1 with the Ed25519 half of a hybrid key (4) of the same archive */
    uint32_t first_downgraded;   /* the first such segment (valid when downgraded_signatures > 0) */
} xiz_pq_report;
XIZ_API int xiz_pq_status(xiz_archive *a, xiz_pq_report *out, xiz_error *err);
XIZ_API int xiz_get_stanza(const xiz_archive *a, size_t i, xiz_stanza *out);

typedef struct xiz_signature {
    uint32_t segment;
    int is_signed;
    int valid;                   /* the signature verifies over the segment (§13.5) */
    int chained;                 /* `previous` equals the previous segment's chained digest */
    char label[256];
    uint8_t public_key[32];      /* algorithm 1: the Ed25519 key; 4: its Ed25519 half; 6: the Ed25519
                                    component, if any (else zeros) */
    int64_t time;
    int has_timestamp;           /* an RFC 3161 token is present (not verified by libxiz) */
    uint32_t timestamp_length;
    uint8_t chained_digest[32];
    int algorithm;               /* 1 Ed25519, 2 ECDSA P-256 + X.509, 3 RSA PKCS#1 v1.5 + X.509,
                                    4 hybrid Ed25519 + ML-DSA-65 (§22), 5 Secure Enclave P-256 +
                                    ML-DSA-65 (§23), 6 composite (XIZ 1.15, §26.2) */
    uint8_t certificate_sha256[32]; /* algorithms 2, 3 and a composite with component 2 or 3: SHA-256 of the signer certificate (DER) */
    uint32_t chain_count;        /* certificates in the record; the chain is not validated by libxiz */
    uint8_t key_sha256[32];      /* algorithms 4, 5, 6: SHA-256 of the whole key (its fingerprint) */
    int unknown_algorithm;       /* signed with an algorithm this libxiz does not know: not verified */
    /* algorithm 6: its components (1 Ed25519, 2 ECDSA + X.509, 3 RSA + X.509, 4 P-256, 16 ML-DSA-65,
     * 17 ML-DSA-87; others unknown here) and how many this libxiz does not know */
    uint8_t components[4];
    int component_count;
    int unknown_components;
} xiz_signature;

/* Signatures of every segment, oldest first. Needs no key. For archives without a directory,
 * every segment is reported unsigned. */
XIZ_API int xiz_signature_count(const xiz_archive *a, uint32_t *count);
XIZ_API int xiz_get_signature(xiz_archive *a, uint32_t segment, xiz_signature *out, xiz_error *err);

/* Merkle tree (§13.6): checks that the current segment's leaf table leads to the directory's
 * root and that the entry's leaf (needs its proof data) is in it. */
XIZ_API int xiz_check_inclusion(xiz_archive *a, size_t index, uint32_t *leaf_index, xiz_error *err);
/* Checks the whole leaf table against the directory's root. */
XIZ_API int xiz_check_tree(xiz_archive *a, xiz_error *err);

typedef struct xiz_proof_result {
    char path[1024];
    uint64_t size;
    int content_matches;
    int in_tree;
    int is_signed;               /* signature present and valid */
    char signer[256];
    uint8_t signer_key[32];      /* Ed25519 key, or SHA-256 of the signer certificate (algorithms 2, 3)
                                    or of the whole key (algorithms 4, 5) */
    int64_t signed_at;
    uint32_t segment;
    int algorithm;
} xiz_proof_result;

/* Verifies an `xiz-proof-1` JSON proof against a file's content (or a symlink target given as
 * the content). Needs no archive and no key. */
XIZ_API int xiz_verify_proof(const char *json, size_t json_len, const uint8_t *content, size_t content_len,
                             xiz_proof_result *out, xiz_error *err);

/* ------------------------------------------------------------------ writing */

typedef struct xiz_writer xiz_writer;

/* XIZ 1.3 (§13) for new archives: access groups, recipients, custodians. Given any recipient or
 * threshold, the archive gets a directory and is encrypted (`password` must then be NULL: a
 * password is a recipient of type XIZ_RECIPIENT_PASSWORD). */
#define XIZ_RECIPIENT_PASSWORD        2   /* password (Argon2id with the KDF options) */
#define XIZ_RECIPIENT_X25519          3   /* public key, 32 bytes */
#define XIZ_RECIPIENT_XWING           6   /* post-quantum public key, 1216 bytes (§17) */
#define XIZ_RECIPIENT_PASSWORD_FACTOR 8   /* password and a 32-byte second factor (§24.3) */
#define XIZ_RECIPIENT_KEM            10   /* KEM public key kem ‖ key: kem 2, 1601 bytes; kem 3 (Secure
                                             Enclave), 1634 bytes (XIZ 1.15, §26.1);
                                             custodians of this type are written as type 11 */

typedef struct xiz_group_spec {     /* groups 1, 2…; group 0 is everything else */
    const char *name;
    const char *const *prefixes;    /* archive paths ("a/b"): their entries belong to the group */
    size_t prefix_count;
} xiz_group_spec;

typedef struct xiz_recipient {
    int type;                       /* XIZ_RECIPIENT_* */
    const char *label;              /* visible to anyone, at most 255 bytes */
    const char *password;           /* PASSWORD, PASSWORD_FACTOR: UTF-8 in NFC (§24.2) */
    const uint8_t *public_key;      /* X25519, XWING, KEM */
    const uint8_t *factor;          /* PASSWORD_FACTOR: 32 bytes */
    const uint16_t *groups;         /* the groups it opens; NULL: every group */
    size_t group_count;
    size_t public_key_length;       /* bytes at public_key (32, 1216, 1601 or 1634 for its type); 0: not checked
                                       (older callers), set it so a key of another type is refused */
} xiz_recipient;

typedef struct xiz_custodian {      /* one share of a threshold: PASSWORD, X25519, XWING or KEM */
    int type;
    const char *label;
    const char *password;
    const uint8_t *public_key;
    size_t public_key_length;       /* as in xiz_recipient */
} xiz_custodian;

typedef struct xiz_threshold {      /* k of n custodians together (Shamir, §13.3) */
    int k;
    const xiz_custodian *custodians;
    size_t custodian_count;         /* n, 2…255 */
    const char *label;
    const uint16_t *groups;         /* NULL: every group */
    size_t group_count;
} xiz_threshold;

typedef struct xiz_writer_options {
    int level;                   /* zstd level, 0 = 9 */
    uint32_t frame_size;         /* 0 = 4 MiB (max 64 MiB) */
    const char *password;        /* encrypt with a password stanza (§6); NULL: plain */
    uint32_t kdf_memory_kib, kdf_iterations, kdf_parallelism; /* 0 = 262144, 3, 4 */
    int threads;                 /* frames compressed in parallel; 0 = the CPUs, at most 8 (max 16) */
    /* Bytes read from disk so far (files are read twice: a hash pass, then the data, unless a
     * file is a duplicate); total is 0. A nonzero return stops: the call returns XIZ_E_CALLBACK and
     * the writer can only be aborted. Optional. */
    xiz_progress_fn progress;
    void *progress_ctx;
    /* XIZ 1.3: new archives only (appending to them is refused). */
    const xiz_group_spec *groups;
    size_t group_count;             /* at most 63 */
    const xiz_recipient *recipients;
    size_t recipient_count;
    const xiz_threshold *thresholds;
    size_t threshold_count;
    /* xiz_writer_append: how to open the archive (passwords, keys, factors). NULL: `password`. An
     * XIZ 1.3 archive needs the keys of all its groups (§13.4). */
    const struct xiz_open_options *credentials;
} xiz_writer_options;

/* A new archive at `path` (must not exist unless `overwrite`). */
XIZ_API int xiz_writer_create(xiz_writer **out, const char *path, const xiz_writer_options *opt, int overwrite,
                              xiz_error *err);
/* Opens an archive to append a segment (§11): archives without a directory, or XIZ 1.3 ones whose
 * every group the credentials open (not erasable nor forensic ones). The new catalog starts as the
 * current one; with a directory every group catalog and the leaf table are written again. */
XIZ_API int xiz_writer_append(xiz_writer **out, const char *path, const xiz_writer_options *opt, xiz_error *err);

typedef struct xiz_entry_meta {
    uint16_t mode;               /* 0 = default */
    uint32_t uid, gid;
    int64_t mtime_sec;
    uint32_t mtime_nsec;
} xiz_entry_meta;

XIZ_API int xiz_writer_add_data(xiz_writer *w, const char *path, const void *data, size_t len,
                                const xiz_entry_meta *meta, xiz_error *err);
/* A file from disk, read in streaming fashion. */
XIZ_API int xiz_writer_add_file(xiz_writer *w, const char *path, const char *disk_path, const xiz_entry_meta *meta,
                                xiz_error *err);
XIZ_API int xiz_writer_add_directory(xiz_writer *w, const char *path, const xiz_entry_meta *meta, xiz_error *err);
XIZ_API int xiz_writer_add_symlink(xiz_writer *w, const char *path, const char *target, const xiz_entry_meta *meta,
                                   xiz_error *err);
/* Adds a file or folder tree from disk under `path` (metadata from the file system). */
XIZ_API int xiz_writer_add_tree(xiz_writer *w, const char *path, const char *disk_path, xiz_error *err);
/* Append mode: removes an entry (and everything below a folder). */
XIZ_API int xiz_writer_remove(xiz_writer *w, const char *path, xiz_error *err);
/* Writes the catalog and the footer; frees the writer in every case. */
XIZ_API int xiz_writer_finish(xiz_writer *w, xiz_error *err);
/* Abandons: a new archive is deleted, an append is truncated back. */
XIZ_API void xiz_writer_abort(xiz_writer *w);

#ifdef __cplusplus
}
#endif
#endif
