#include <mbedtls_config_uta.h>
/* The host test exercises only P-256. OP-TEE RSA requires its fault library. */
#undef MBEDTLS_RSA_C
#undef MBEDTLS_PKCS1_V15
