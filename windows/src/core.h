#pragma once
// Everything that is not a window: UTF-8/UTF-16, credentials, opening an archive, the extraction
// and verification jobs (run on a worker thread), the Mark of the Web, the .xiz association.

#include <windows.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "xiz.h"

std::string utf8(const std::wstring &w);
std::wstring wide(const char *s, size_t n);
inline std::wstring wide(const std::string &s) { return wide(s.data(), s.size()); }
// A password as typed, normalized to NFC (XIZ 1.14, §24.2) and encoded in UTF-8.
std::string password_utf8(const std::wstring &typed);
std::wstring file_name(const std::wstring &path);
std::wstring parent_dir(const std::wstring &path);
std::wstring stem(const std::wstring &path);
std::wstring exe_path();
// "12,3 MB" in the user's locale.
std::wstring byte_size(uint64_t n);

using Secret = std::array<uint8_t, 32>;

struct Credentials {
    std::vector<std::string> passwords;  // NFC, UTF-8: the password, or several custodians'
    std::vector<Secret> identities;      // X25519 secret keys (XIZ 1.3 recipients)
    std::vector<Secret> pq_identities;   // X-Wing seeds (XIZ 1.7)
    std::vector<Secret> kem_identities;  // kem 2 seeds: ML-KEM-1024 + X25519 (XIZ 1.15)
    std::vector<Secret> factors;         // second factors (XIZ 1.14)
    std::vector<std::wstring> given;     // what the user gave, for the dialogs (no secrets)
    std::vector<int> kinds;              // for each `given`: 0 password, else XIZ_SECRET_*
    bool empty() const { return passwords.empty() && identities.empty() && pq_identities.empty() && kem_identities.empty() && factors.empty(); }
    void add_password(const std::wstring &typed);
    // A key file of any kind; returns its XIZ_SECRET_* kind or a negative status.
    int add_key_file(const std::wstring &path);
    void wipe();
    Credentials() = default;
    Credentials(const Credentials &) = default;
    Credentials &operator=(const Credentials &) = default;
    ~Credentials() { wipe(); }
};

// Reads a key file; returns its kind (XIZ_SECRET_*) or a negative xiz status.
int read_secret(const std::wstring &path, Secret &out);

struct Entry {
    std::wstring path;   // '\'-separated for display
    std::string stored;  // as stored, for selections
    uint64_t size;
    int64_t mtime;
    int type;
    uint16_t group;      // access group (XIZ 1.3)
};

struct Archive {
    std::wstring path;
    xiz_archive *a = nullptr;
    xiz_info info{};
    std::vector<Entry> entries;  // sorted by path
    uint64_t bytes = 0;
    std::string zone;            // the archive's Zone.Identifier stream (Mark of the Web), if any
    ~Archive() { if (a) xiz_close(a); }
};

// Opens with the given credentials; on success fills `out` (entries, info, zone). `flags`: XIZ_OPEN_*.
int open_archive(const std::wstring &path, const Credentials &c, Archive &out, xiz_error *err, unsigned flags = 0);
// The ways an archive opens (its stanzas), one line each, in the user's language.
std::vector<std::wstring> access_lines(xiz_archive *a);
// Whether the stanzas need more than a password (recipients, custodians: XIZ 1.3).
bool needs_keys(xiz_archive *a);
// Name of an access group, or the default group's name.
std::wstring group_name(xiz_archive *a, uint16_t id);

struct SigRow {
    uint32_t segment = 0;
    bool is_signed = false, valid = false, chained = false, unknown = false, timestamp = false;
    std::wstring signer, date, algorithm, fingerprint;
};
std::vector<SigRow> signatures(xiz_archive *a);
// Everything about an archive, as text for the Properties window and the /info log.
std::wstring properties_text(const Archive &ar);
std::wstring date_time(int64_t unix_seconds);
// A message for a failed open, in the user's language (Apple codecs, newer version, damage…).
std::wstring open_error(const std::wstring &path, int rc, const xiz_error &err);

// ---- jobs

constexpr UINT WM_JOB_PROGRESS = WM_APP + 1;  // wParam: per mille
constexpr UINT WM_JOB_DONE = WM_APP + 2;      // lParam: Job*
constexpr UINT WM_JOB_CONFLICT = WM_APP + 3;  // lParam: Conflict*, returns XIZ_CONFLICT_*

struct Conflict {
    std::wstring disk_path;
    bool all = false;  // apply the answer to the next conflicts
};

// ---- who can open a new archive (XIZ 1.3, §13): passwords, public keys, custodians; each one
// opens everything or only some folders (which become access groups).

struct Custodian {
    std::wstring label;
    int type = XIZ_RECIPIENT_PASSWORD;   // or XIZ_RECIPIENT_X25519, XIZ_RECIPIENT_XWING, XIZ_RECIPIENT_KEM
    std::string password;                // NFC, UTF-8
    std::vector<uint8_t> key;            // public key
};

struct AccessEntry {
    enum Kind { Password, Key, Custodians } kind = Password;
    std::wstring label;
    std::vector<std::wstring> folders;   // archive folders ("a/b"); empty: everything
    std::string password;                // Password: NFC, UTF-8
    bool has_factor = false;
    Secret factor{};                     // Password with a second factor
    int key_type = 0;                    // Key: XIZ_SECRET_X25519, XIZ_SECRET_XWING or XIZ_SECRET_KEM2
    std::vector<uint8_t> key;
    int k = 2;                           // Custodians: k of custodians.size()
    std::vector<Custodian> custodians;
    void wipe();
};

struct Access {
    std::vector<AccessEntry> entries;
    bool empty() const { return entries.empty(); }
    ~Access() { for (auto &e : entries) e.wipe(); }
};

// libxiz's options for an Access; the storage the pointers point into lives here.
struct AccessBuild {
    std::deque<std::string> strings;             // labels, names, prefixes, passwords (a deque: stable)
    std::vector<std::vector<const char *>> prefix_lists;
    std::vector<std::vector<uint16_t>> group_lists;
    std::vector<xiz_group_spec> groups;
    std::vector<xiz_recipient> recipients;
    std::vector<std::vector<xiz_custodian>> custodian_lists;
    std::vector<xiz_threshold> thresholds;
    ~AccessBuild() { for (auto &s : strings) SecureZeroMemory(s.data(), s.size()); }
};
// Folders → groups; false with `error` when the folders not listed would open for nobody.
bool build_access(const Access &a, AccessBuild &b, std::wstring &error);

// ---- the user's own keys, to open archives sent to them: secrets protected by DPAPI (current
// user) in %APPDATA%\XipperXIZ\keys, public texts next to them.
struct StoredKey {
    std::wstring name, pub, file;
    int level = 0;                       // 0 X25519, 1 X-Wing (xizpq1), 2 kem 2 (xizkem1, XIZ 1.15)
};

// Public keys senders may use: XIZ_SECRET_X25519, _XWING, _KEM2; their recipient type and label.
inline bool public_kind_ok(int kind) { return kind == XIZ_SECRET_X25519 || kind == XIZ_SECRET_XWING || kind == XIZ_SECRET_KEM2; }
inline int recipient_type(int kind) {
    return kind == XIZ_SECRET_XWING ? XIZ_RECIPIENT_XWING : kind == XIZ_SECRET_KEM2 ? XIZ_RECIPIENT_KEM : XIZ_RECIPIENT_X25519;
}
// The largest public key: kem 2, 1601 bytes.
constexpr size_t kMaxPublicKey = 1634;  // kem 3 (ML-KEM-1024 + P-256)
std::vector<StoredKey> stored_keys();
bool new_stored_key(const std::wstring &name, int level, std::wstring &error);  // level as StoredKey
bool import_stored_key(const std::wstring &path, const std::wstring &name, std::wstring &error);
bool export_stored_key(const StoredKey &k, const std::wstring &path, std::wstring &error);
bool delete_stored_key(const StoredKey &k);
// Adds every stored identity to `c` (archives sent to the user open without asking).
void add_stored_identities(Credentials &c);

struct Job {
    enum Kind { Extract, Test, Repair, Create, Update } kind = Extract;
    std::wstring path;              // the archive (Test: its recovery record; Repair: the original)
    HWND notify = nullptr;          // receives WM_JOB_*; nullptr: run quietly
    xiz_archive *a = nullptr;
    std::wstring dest;              // extraction folder
    std::vector<std::string> select;
    std::string zone;
    int quiet_conflict = XIZ_CONFLICT_SKIP;  // the answer when nobody can be asked
    std::atomic<bool> cancel{false};
    // results
    int rc = XIZ_OK;
    xiz_error err{};
    xiz_extract_report rep{};
    xiz_test_report trep{};
    bool has_record = false;        // Test, Repair: the archive has a recovery record (§15)
    xiz_recovery_report rrep{};
    std::wstring repaired;          // Repair: the repaired copy
    // Create (new archive at `path`) and Update (append to `path`):
    std::vector<std::wstring> sources;  // files and folders from disk, added under `prefix`
    std::string prefix;                 // Update: the archive folder they go into ("" = root)
    std::vector<std::string> remove;    // Update: entries (and folders) to remove
    int level = 9;
    std::string password;               // NFC, UTF-8; empty: none
    bool strong = false, recovery = false;
    std::shared_ptr<Access> access;     // Create: recipients, custodians, groups (XIZ 1.3)
    std::shared_ptr<Credentials> creds; // Update: what opens the archive (all its groups, for XIZ 1.3)
    uint64_t total = 0;                 // bytes the writer will read (progress)
    uint64_t files = 0, bytes_in = 0;   // Create: what went in
    std::vector<std::wstring> problems;
    // private
    int sticky = -1;
    int last_permille = -1;
    ULONGLONG last_post = 0;
    std::mutex mu;
};

// Runs synchronously (the caller decides the thread).
void run_job(Job &j);
// Starts on a new thread; WM_JOB_DONE arrives at j.notify when it ends.
void start_job(Job &j);

// Files and bytes under `sources` (folders recursively, links and junctions and Explorer's
// desktop.ini/Thumbs.db left out, as the writer does).
void measure(const std::vector<std::wstring> &sources, uint64_t &files, uint64_t &bytes);
// Password strength (zxcvbn, as on the Mac): log2 of the guesses; level 0 weak … 3 excellent.
double password_bits(const std::wstring &typed);
int strength_level(double bits);
constexpr double kMinimumBits = 45;

// ---- shell

bool register_association();
bool unregister_association();
