/* ML-KEM-1024 (FIPS 203) for kem 2 recipients (XIZ 1.15, §26.1), from mlkem1024.c. The prototypes
 * are those of mlkem-native's API with the xiz_mlkem1024 prefix; mlkem_native.h is included once per
 * unit (by mlkem.h, at 768), so they are written out here. */
#ifndef XIZ_MLKEM1024_H
#define XIZ_MLKEM1024_H
#include <stddef.h>
#include <stdint.h>
#define XIZ_MLKEM1024_PUBLICKEY 1568
#define XIZ_MLKEM1024_SECRETKEY 3168
#define XIZ_MLKEM1024_CIPHERTEXT 1568
int xiz_mlkem1024_keypair_derand(uint8_t pk[1568], uint8_t sk[3168], const uint8_t coins[64]);
int xiz_mlkem1024_enc_derand(uint8_t ct[1568], uint8_t ss[32], const uint8_t pk[1568], const uint8_t coins[32]);
int xiz_mlkem1024_dec(uint8_t ss[32], const uint8_t ct[1568], const uint8_t sk[3168]);
#endif
