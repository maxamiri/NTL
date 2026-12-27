/* Host stand-in for <psa/crypto.h>: psa_generate_random, deterministic unless
 * the test makes it fail (shim_set_psa_random_ok). */
#ifndef SHIM_PSA_CRYPTO_H
#define SHIM_PSA_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

typedef int32_t psa_status_t;
#define PSA_SUCCESS ((psa_status_t)0)
#define PSA_ERROR_NOT_SUPPORTED ((psa_status_t)(-134))

psa_status_t psa_generate_random(uint8_t *out, size_t len);

void shim_set_psa_random_ok(int ok);

#endif /* SHIM_PSA_CRYPTO_H */
