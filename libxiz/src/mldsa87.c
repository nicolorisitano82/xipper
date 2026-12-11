/* mldsa-native again, ML-DSA-87 (FIPS 204) verification, for composite signatures (XIZ 1.15,
 * algorithm 6, §26.2): its own namespace, next to the ML-DSA-65 build of mldsa.c. */
#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX xiz_mldsa87
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API
#include "mldsa_native.c"
