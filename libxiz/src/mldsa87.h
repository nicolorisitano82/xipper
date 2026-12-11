/* ML-DSA-87 verification (FIPS 204) for composite signatures (XIZ 1.15, §26.2), from mldsa87.c;
 * the prototype of mldsa-native's verify with the xiz_mldsa87 prefix. */
#ifndef XIZ_MLDSA87_H
#define XIZ_MLDSA87_H
#include <stddef.h>
#include <stdint.h>
#define XIZ_MLDSA87_PUBLICKEY 2592
#define XIZ_MLDSA87_SIGNATURE 4627
int xiz_mldsa87_verify(const uint8_t sig[4627], const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                       const uint8_t pk[2592]);
#endif
