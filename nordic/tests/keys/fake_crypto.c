/* Deterministic stand-ins for the crypto primitives (ntl_crypto.h) of the host
 * test of app_keys.c. They differ from the stand-in of the binding
 * test in one point that this test needs: the decompression of a public key
 * DEPENDS on the key (the Y octets are derived from the X octets), so a
 * replaced public key really gives other K_BW and K_WB. No signature verifies
 * here (ntl_ecdsa_verify fails); the signed changes themselves are tested by
 * the core's tests.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "ntl/ntl_crypto.h"
#include "ntl/ntl_types.h"

static uint32_t mix(uint32_t h, uint8_t b)
{
	h ^= b;
	h *= 16777619u;
	return h;
}

static void hsh(uint8_t *out, size_t n, const uint8_t *a, size_t an,
		const uint8_t *b, size_t bn, const uint8_t *c, size_t cn)
{
	uint32_t h = 2166136261u;

	for (size_t i = 0; i < an; i++) {
		h = mix(h, a[i]);
	}
	for (size_t i = 0; i < bn; i++) {
		h = mix(h, b[i]);
	}
	for (size_t i = 0; i < cn; i++) {
		h = mix(h, c[i]);
	}
	for (size_t i = 0; i < n; i++) {
		h = mix(h, (uint8_t)i);
		out[i] = (uint8_t)(h >> 24);
	}
}

int ntl_crypto_init(void)
{
	return NTL_OK;
}

static uint32_t g_rand_counter;

int ntl_random(uint8_t *out, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		g_rand_counter++;
		out[i] = (uint8_t)((g_rand_counter & 0x3Fu) + 1u);
	}
	return 0;
}

int ntl_ecdh_public_key(const uint8_t priv[32], uint8_t pub[65])
{
	hsh(pub, 65, priv, 32, NULL, 0, NULL, 0);
	pub[0] = 0x04;
	return NTL_OK;
}

int ntl_ecdh_shared_secret(const uint8_t priv[32], const uint8_t peer_pub[65],
			   uint8_t z[32])
{
	hsh(z, 32, priv, 32, peer_pub, 65, NULL, 0);
	return NTL_OK;
}

int ntl_ecdh_compress_public(const uint8_t pub[65], uint8_t out[33])
{
	out[0] = (pub[64] & 1u) ? 0x03 : 0x02;
	memcpy(out + 1, pub + 1, 32);
	return NTL_OK;
}

int ntl_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
		     size_t ikm_len, uint8_t prk[32])
{
	hsh(prk, 32, salt, salt_len, ikm, ikm_len, NULL, 0);
	return NTL_OK;
}

int ntl_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
		    uint8_t *okm, size_t okm_len)
{
	uint8_t ctr = 1;

	for (size_t off = 0; off < okm_len; off += 32) {
		uint8_t blk[32];
		size_t n = okm_len - off < 32 ? okm_len - off : 32;

		hsh(blk, 32, prk, 32, info, info_len, &ctr, 1);
		memcpy(okm + off, blk, n);
		ctr++;
	}
	return NTL_OK;
}

int ntl_hkdf(const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
	     size_t ikm_len, const uint8_t *info, size_t info_len, uint8_t *okm,
	     size_t okm_len)
{
	uint8_t prk[32];

	ntl_hkdf_extract(salt, salt_len, ikm, ikm_len, prk);
	return ntl_hkdf_expand(prk, info, info_len, okm, okm_len);
}

/* REQ-C-3: two keys. */
int ntl_key_schedule(const uint8_t z[32], uint8_t k_bw[16], uint8_t k_wb[16])
{
	hsh(k_bw, 16, z, 32, (const uint8_t *)"NTL-v1 B-to-W", 13, NULL, 0);
	hsh(k_wb, 16, z, 32, (const uint8_t *)"NTL-v1 W-to-B", 13, NULL, 0);
	return NTL_OK;
}

int ntl_aead_seal(const uint8_t key[16], const uint8_t nonce[12],
		  const uint8_t *aad, size_t aad_len, const uint8_t *pt,
		  size_t pt_len, uint8_t *out)
{
	(void)key;
	(void)nonce;
	(void)aad;
	(void)aad_len;
	memmove(out, pt, pt_len);
	memset(out + pt_len, 0, 16);
	return NTL_OK;
}

int ntl_aead_open(const uint8_t key[16], const uint8_t nonce[12],
		  const uint8_t *aad, size_t aad_len, const uint8_t *in,
		  size_t ct_len, uint8_t *pt_out)
{
	(void)key;
	(void)nonce;
	(void)aad;
	(void)aad_len;
	memmove(pt_out, in, ct_len);
	return NTL_OK;
}

int ntl_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
	hsh(out, 32, data, len, NULL, 0, NULL, 0);
	return NTL_OK;
}

int ntl_cmac(const uint8_t key[16], const uint8_t *msg, size_t len,
	     uint8_t out[16])
{
	hsh(out, 16, key, 16, msg, len, NULL, 0);
	return NTL_OK;
}

int ntl_ecdsa_verify(const uint8_t pub33[33], const uint8_t *msg, size_t len,
		     const uint8_t sig64[64])
{
	const uint8_t *parts[1];
	size_t lens[1];

	parts[0] = msg;
	lens[0] = len;
	return ntl_ecdsa_verify_parts(pub33, parts, lens, 1u, sig64);
}

/* the same over a message in parts: no ECDSA verification here. */
int ntl_ecdsa_verify_parts(const uint8_t pub33[33],
			   const uint8_t *const *parts, const size_t *lens,
			   size_t nparts, const uint8_t sig64[64])
{
	(void)pub33;
	(void)parts;
	(void)lens;
	(void)nparts;
	(void)sig64;
	return NTL_ERR_VERIFY;
}

/* The decompression DEPENDS on the key: X is kept, Y is derived from X. A
 * registry entry with another public key therefore gives another shared
 * secret (and other K_BW, K_WB). Anything but 0x02 / 0x03 is refused
 * (REQ-R-4). */
int ntl_p256_decompress(const uint8_t in[33], uint8_t out[65])
{
	if (in == NULL || (in[0] != 0x02u && in[0] != 0x03u)) {
		return NTL_ERR_FORMAT;
	}
	out[0] = 0x04;
	memcpy(out + 1, in + 1, 32);
	hsh(out + 33, 32, in + 1, 32, in, 1, NULL, 0);
	return NTL_OK;
}
