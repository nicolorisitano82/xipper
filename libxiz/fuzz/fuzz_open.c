/* libFuzzer: the whole read path on an in-memory archive (open, list, test, read every entry), first
 * without keys, then with identities of every kind, so the X25519, X-Wing and kem 2 (XIZ 1.15)
 * decapsulations and the boxes they open are reached. Identities: the files named by
 * XIZ_FUZZ_IDENTITIES (colon-separated, e.g. tests/fixtures/identity-kem2.key:…), whose stanzas in
 * the fixture corpus then match, else fixed seeds (00…1f). */
#include "internal.h"
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static int sink(void *ctx, const void *d, size_t n) {
    (void)ctx; (void)d; (void)n;
    return 0;
}

static uint8_t ids[8][32], pq[8][32], kem[8][32];
static size_t n_ids, n_pq, n_kem;

static void load_identities(void) {
    static int done;
    if (done) return;
    done = 1;
    const char *list = getenv("XIZ_FUZZ_IDENTITIES");
    char path[1024];
    while (list && *list) {
        const char *c = strchr(list, ':');
        size_t l = c ? (size_t)(c - list) : strlen(list);
        if (l < sizeof path) {
            memcpy(path, list, l);
            path[l] = 0;
            FILE *f = fopen(path, "rb");
            if (f) {
                char buf[4096];
                size_t n = fread(buf, 1, sizeof buf, f);
                fclose(f);
                uint8_t k[32];
                int kind = xiz_parse_secret(buf, n, k);
                if (kind == XIZ_SECRET_X25519 && n_ids < 8) memcpy(ids[n_ids++], k, 32);
                if (kind == XIZ_SECRET_XWING && n_pq < 8) memcpy(pq[n_pq++], k, 32);
                if (kind == XIZ_SECRET_KEM2 && n_kem < 8) memcpy(kem[n_kem++], k, 32);
            }
        }
        list = c ? c + 1 : NULL;
    }
    if (!n_ids + !n_pq + !n_kem) {
        uint8_t seed[32];
        for (int i = 0; i < 32; i++) seed[i] = (uint8_t)i;
        if (!n_ids) memcpy(ids[n_ids++], seed, 32);
        if (!n_pq) memcpy(pq[n_pq++], seed, 32);
        if (!n_kem) memcpy(kem[n_kem++], seed, 32);
    }
}

static void with_keys(const uint8_t *data, size_t size) {
    xiz_source s;
    xiz_source_memory(&s, data, size);
    xiz_open_options o;
    memset(&o, 0, sizeof o);
    o.max_catalog = 16u << 20;
    o.max_entries = 100000;
    o.flags = XIZ_OPEN_ALLOW_BETA;
    o.identities = (const uint8_t(*)[32])ids;
    o.identity_count = n_ids;
    o.pq_identities = (const uint8_t(*)[32])pq;
    o.pq_identity_count = n_pq;
    o.kem_identities = (const uint8_t(*)[32])kem;
    o.kem_identity_count = n_kem;
    xiz_archive *a;
    xiz_error e;
    if (xiz_open(&a, &s, &o, &e) != XIZ_OK) return;
    xiz_pq_report r;
    xiz_pq_status(a, &r, &e);
    for (size_t i = 0; i < xiz_stanza_count(a); i++) {
        xiz_stanza st;
        xiz_get_stanza(a, i, &st);
    }
    for (size_t i = 0; i < xiz_entry_count(a) && i < 64; i++) xiz_read_entry(a, i, sink, NULL, &e);
    xiz_close(a);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    load_identities();
    with_keys(data, size);
    xiz_source s;
    xiz_source_memory(&s, data, size);
    xiz_open_options o;
    memset(&o, 0, sizeof o);
    o.max_catalog = 16u << 20;
    o.max_entries = 100000;
    o.flags = XIZ_OPEN_ALLOW_BETA | XIZ_OPEN_NO_KEYS;
    xiz_archive *a;
    xiz_error e;
    if (xiz_open(&a, &s, &o, &e) != XIZ_OK) return 0;
    xiz_info in;
    xiz_get_info(a, &in);
    for (size_t i = 0; i < xiz_entry_count(a) && i < 64; i++) {
        xiz_entry en;
        xiz_get_entry(a, i, &en);
        xiz_read_entry(a, i, sink, NULL, &e);
    }
    xiz_test(a, 0, NULL, NULL, NULL, &e);
    uint32_t n;
    xiz_signature_count(a, &n);
    for (uint32_t k = 0; k < n && k < 8; k++) {
        xiz_signature sg;
        xiz_get_signature(a, k, &sg, &e);
    }
    xiz_check_tree(a, &e);
    xiz_close(a);
    return 0;
}
