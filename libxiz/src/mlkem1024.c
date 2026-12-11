/* mlkem-native again, ML-KEM-1024 (FIPS 203), for kem 2 recipients (XIZ 1.15, §26.1): its own
 * namespace, so it links next to the ML-KEM-768 build of mlkem.c. Declared in mlkem1024.h. */
#define MLK_CONFIG_PARAMETER_SET 1024
#define MLK_CONFIG_NAMESPACE_PREFIX xiz_mlkem1024
#define MLK_CONFIG_NO_RANDOMIZED_API
#include "mlkem_native.c"
