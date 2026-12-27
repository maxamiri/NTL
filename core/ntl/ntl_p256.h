/*
 * NTL protocol core — P-256 compressed point decompression (registry.md
 * REQ-R-6, REQ-C-1).
 *
 * A registry entry stores the public key as the 33-octet SEC1 compressed
 * point 0x02/0x03 || X (DEF-R-2). The ECDH of the core takes the 65-octet
 * uncompressed point 0x04 || X || Y (ntl_crypto.h), so the compressed form is
 * decompressed here, explicitly, in portable C: 256-bit arithmetic on 32-bit
 * limbs with Montgomery multiplication mod p, and y = (X^3 - 3X + b)^((p+1)/4)
 * mod p (p = 3 mod 4) verified by y^2 = X^3 - 3X + b.
 *
 * No PSA call is made: the PSA drivers of the boards (CC3XX, CRACEN) are not
 * required to accept a compressed point on import, and this way the result is
 * the same on every board and in QEMU.
 */
#ifndef NTL_P256_H
#define NTL_P256_H

#include <stdint.h>

#include "ntl_types.h"

#define NTL_P256_COMPRESSED_LEN   33u /* 0x02/0x03 || X */
#define NTL_P256_UNCOMPRESSED_LEN 65u /* 0x04 || X || Y (the PSA export form) */

/*
 * Decompress `compressed` (REQ-R-6). out receives 0x04 || X || Y, the form
 * ntl_ecdh_shared_secret() takes. Returns NTL_OK, NTL_ERR_PARAM, or
 * NTL_ERR_FORMAT when the prefix is not 0x02/0x03, X >= p, or
 * X^3 - 3X + b is not a quadratic residue (the point is not on P-256).
 */
int ntl_p256_decompress(const uint8_t compressed[NTL_P256_COMPRESSED_LEN],
			uint8_t out[NTL_P256_UNCOMPRESSED_LEN]);

#endif /* NTL_P256_H */
