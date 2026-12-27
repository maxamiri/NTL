/*
 * NTL protocol core — cryptographic primitives through the PSA Crypto API.
 *
 * Spec 1.0.0, doc/implementing.md §2.5: agree, aeadEncrypt, aeadDecrypt, cmac,
 * sha256, ecdsaVerify — six operations, no more. No random source is called
 * here: W, B and N are drawn in the two sessions through ntl_random() /
 * the configuration's callback (REQ-C-12, ntl_types.h).
 */
#ifndef NTL_CRYPTO_H
#define NTL_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#include "ntl_types.h"

/* psa_crypto_init(); idempotent. The other functions call it on first use. */
int ntl_crypto_init(void);

/* ECDH on P-256 (REQ-C-2).
 * priv: 32-octet big-endian private scalar.
 * pub:  65-octet uncompressed point 0x04 || X || Y (the form the registry
 *       decode produces, ntl_registry_public_key()).
 * z:    32-octet shared secret, the x-coordinate.
 * Returns NTL_ERR_ALL_ZERO if Z is all zero. */
int ntl_ecdh_public_key(const uint8_t priv[32], uint8_t pub[65]);
int ntl_ecdh_shared_secret(const uint8_t priv[32], const uint8_t peer_pub[65],
			   uint8_t z[32]);
/* 0x04||X||Y -> 0x02/0x03||X (the registry form, registry.md §4.2). */
int ntl_ecdh_compress_public(const uint8_t pub[65], uint8_t out[33]);

/* HKDF-SHA-256 (RFC 5869) on HMAC-SHA-256 (REQ-C-3). */
int ntl_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
		     size_t ikm_len, uint8_t prk[32]);
int ntl_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
		    uint8_t *okm, size_t okm_len);
int ntl_hkdf(const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
	     size_t ikm_len, const uint8_t *info, size_t info_len, uint8_t *okm,
	     size_t okm_len);

/* The key schedule of REQ-C-3 (1.0.0): Z -> K_BW, K_WB, the two info strings
 * "NTL-v1 B-to-W" and "NTL-v1 W-to-B" (13 octets each), L = 16. There is no
 * third key. */
int ntl_key_schedule(const uint8_t z[32], uint8_t k_bw[16], uint8_t k_wb[16]);

/* AES-128-GCM, 96-bit nonce, 128-bit tag (REQ-C-7).
 * ntl_aead_seal writes pt_len + 16 octets (ciphertext || tag) to out.
 * ntl_aead_open takes ct_len + 16 octets (ciphertext || tag) in in and writes
 * ct_len octets to pt_out. In-place operation is allowed: out == pt (seal) and
 * pt_out == in (open), which is how the sessions work in one buffer
 * (doc/implementing.md §2.3, the message buffers of the two roles). Returns
 * NTL_OK, or NTL_OUTCOME_BAD_TAG when the tag does not verify. */
int ntl_aead_seal(const uint8_t key[16], const uint8_t nonce[12],
		  const uint8_t *aad, size_t aad_len, const uint8_t *pt,
		  size_t pt_len, uint8_t *out);
int ntl_aead_open(const uint8_t key[16], const uint8_t nonce[12],
		  const uint8_t *aad, size_t aad_len, const uint8_t *in,
		  size_t ct_len, uint8_t *pt_out);

/* SHA-256 (REQ-C-10). */
int ntl_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* AES-128-CMAC (NIST SP 800-38B), the 16-octet tag over any message (REQ-M-1,
 * REQ-M-41). The code of the broadcast and of the nonce message is the first
 * 8 octets of the tag (ntl_codec.h). */
int ntl_cmac(const uint8_t key[16], const uint8_t *msg, size_t len,
	     uint8_t out[16]);

/* ECDSA P-256 / SHA-256 verification with the platform's public key
 * (REQ-C-13, REQ-R-16). pub is the 33-octet compressed point of REQ-R-14,
 * sig the 64 octets r || s of REQ-C-13. Returns NTL_OK when the signature
 * verifies, NTL_ERR_VERIFY (or another negative code) otherwise. */
int ntl_ecdsa_verify(const uint8_t pub33[33], const uint8_t *msg, size_t len,
		     const uint8_t sig64[64]);

/* The same verification over a message given in parts: the parts are
 * hashed in order and never joined, because the signed input of a registry
 * change is as long as a whole payload (65 535 octets, REQ-C-13). ntl_ecdsa_verify
 * is this function with one part. Returns NTL_OK, NTL_ERR_VERIFY or another
 * negative code. */
int ntl_ecdsa_verify_parts(const uint8_t pub33[33],
			   const uint8_t *const *parts, const size_t *lens,
			   size_t nparts, const uint8_t sig64[64]);

#endif /* NTL_CRYPTO_H */
