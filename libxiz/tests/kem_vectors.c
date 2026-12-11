/* Known-answer vectors for the XIZ 1.15 KEMs (§26.1): kem 2 (ML-KEM-1024 + X25519) and kem 3
 * (ML-KEM-1024 + P-256), with fixed randomness, built from the primitives libxiz uses (mlkem-native,
 * Monocypher, BearSSL). XizKEMVectorTests decapsulates them with CryptoKit, an independent
 * implementation. Regenerate: cmake --build build --target xiz_kem_vectors &&
 * build/xiz_kem_vectors > tests/fixtures/kem-vectors.json */
#include "internal.h"
#include "bearssl_ec.h"
#include "mlkem.h"
#include "mlkem1024.h"
#include "monocypher.h"
#include <stdio.h>
#include <string.h>

static void hex(const char *name, const uint8_t *b, size_t n, int last) {
    printf("    \"%s\": \"", name);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\"%s\n", last ? "" : ",");
}

static void fill(uint8_t *b, size_t n, uint8_t start) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(start + i); }

static void kek(const uint8_t ss[32], const uint8_t *pk, size_t pkn, uint8_t kem, uint8_t id[8], uint8_t out[32]) {
    uint8_t h[32], info[13];
    sha256(pk, pkn, h);
    memcpy(id, h, 8);
    memcpy(info, "xiz/1.15/kem", 12);
    info[12] = kem;
    hkdf_sha256_info(ss, 32, id, 8, info, 13, out, 32);
}

int main(void) {
    /* kem 2: seed 00…1f; ML-KEM encapsulation coins 20…3f; ephemeral X25519 key 40…5f */
    static uint8_t seed[32], e[96], pk2[1601], sk_m[3168], coins[32], esk[32], ct2[1600], ss_m[32], ss_x[32], in2[139], ss2[32];
    uint8_t id[8], k[32];
    fill(seed, 32, 0x00); fill(coins, 32, 0x20); fill(esk, 32, 0x40);
    xiz_mlkem768_shake256(e, 96, seed, 32);
    pk2[0] = 2;
    if (xiz_mlkem1024_keypair_derand(pk2 + 1, sk_m, e)) return 1;
    crypto_x25519_public_key(pk2 + 1569, e + 64);
    if (xiz_mlkem1024_enc_derand(ct2, ss_m, pk2 + 1, coins)) return 1;
    crypto_x25519_public_key(ct2 + 1568, esk);
    crypto_x25519(ss_x, esk, pk2 + 1569);
    memcpy(in2, ss_m, 32); memcpy(in2 + 32, ss_x, 32); memcpy(in2 + 64, ct2 + 1568, 32); memcpy(in2 + 96, pk2 + 1569, 32);
    memcpy(in2 + 128, "XIZ115-1024", 11);
    xiz_mlkem768_sha3_256(ss2, in2, sizeof in2);
    kek(ss2, pk2, sizeof pk2, 2, id, k);
    printf("{\n  \"kem2\": {\n");
    hex("seed", seed, 32, 0); hex("mlkem_encaps_coins", coins, 32, 0); hex("x25519_ephemeral", esk, 32, 0);
    hex("public_key", pk2, sizeof pk2, 0); hex("ciphertext", ct2, sizeof ct2, 0);
    hex("ss_mlkem", ss_m, 32, 0); hex("ss_x25519", ss_x, 32, 0); hex("shared_secret", ss2, 32, 0);
    hex("key_id", id, 8, 0); hex("kek", k, 32, 1);
    printf("  },\n");

    /* kem 3: ML-KEM d ‖ z = 60…9f; static P-256 scalar 01…20; ephemeral 21…40; coins a0…bf */
    static uint8_t dz[64], pk3[1634], sk3[3168], sp[32], ep[32], c3[32], ct3[1633], ssm3[32], shared[65], in3[210], ss3[32];
    fill(dz, 64, 0x60); fill(sp, 32, 0x01); fill(ep, 32, 0x21); fill(c3, 32, 0xa0);
    pk3[0] = 3;
    if (xiz_mlkem1024_keypair_derand(pk3 + 1, sk3, dz)) return 1;
    if (br_ec_p256_m31.mulgen(pk3 + 1569, sp, 32, BR_EC_secp256r1) != 65) return 1;
    if (xiz_mlkem1024_enc_derand(ct3, ssm3, pk3 + 1, c3)) return 1;
    if (br_ec_p256_m31.mulgen(ct3 + 1568, ep, 32, BR_EC_secp256r1) != 65) return 1;
    memcpy(shared, pk3 + 1569, 65);
    if (br_ec_p256_m31.mul(shared, 65, ep, 32, BR_EC_secp256r1) != 1) return 1;
    memcpy(in3, ssm3, 32); memcpy(in3 + 32, shared + 1, 32); memcpy(in3 + 64, ct3 + 1568, 65); memcpy(in3 + 129, pk3 + 1569, 65);
    memcpy(in3 + 194, "XIZ115-1024-P256", 16);
    xiz_mlkem768_sha3_256(ss3, in3, sizeof in3);
    kek(ss3, pk3, sizeof pk3, 3, id, k);
    printf("  \"kem3\": {\n");
    hex("mlkem_seed_dz", dz, 64, 0); hex("p256_static_scalar", sp, 32, 0); hex("p256_ephemeral_scalar", ep, 32, 0);
    hex("mlkem_encaps_coins", c3, 32, 0); hex("public_key", pk3, sizeof pk3, 0); hex("ciphertext", ct3, sizeof ct3, 0);
    hex("ss_mlkem", ssm3, 32, 0); hex("ss_p256", shared + 1, 32, 0); hex("shared_secret", ss3, 32, 0);
    hex("key_id", id, 8, 0); hex("kek", k, 32, 1);
    printf("  }\n}\n");
    return 0;
}
