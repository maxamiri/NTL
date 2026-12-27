/* Deterministic stand-ins for the PSA primitives (ntl_crypto.h, spec 1.0.0),
 * the same for the old core and the new one: the traces of the two cores are
 * compared, not the vectors. Seals verify under the same functions that
 * produced them. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "ntl_crypto.h"
#include "ntl_types.h"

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

/* REQ-C-12: the platform's random generator. The host tests get a fixed,
 * non-zero sequence (W, B and N are drawn through this one function; 1.0.0
 * has no injectable callback). */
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
	hsh(k_bw, 16, z, 32, (const uint8_t *)"bw", 2, NULL, 0);
	hsh(k_wb, 16, z, 32, (const uint8_t *)"wb", 2, NULL, 0);
	return NTL_OK;
}

/* the tag covers the AAD as well (the fake stands in for AES-GCM, so that a
 * change of the AAD -- W, wiredId, registry version, batteryId, length -- is
 * caught). */
static uint32_t fold(uint32_t h, const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		h = mix(h, p[i]);
	}
	return h;
}

int ntl_aead_seal(const uint8_t key[16], const uint8_t nonce[12],
		  const uint8_t *aad, size_t aad_len, const uint8_t *pt,
		  size_t pt_len, uint8_t *out)
{
	uint32_t h = 2166136261u;

	for (size_t i = 0; i < pt_len; i++) {
		out[i] = (uint8_t)(pt[i] ^ 0x5Au);
	}
	h = fold(h, aad, aad_len);
	h = fold(h, key, 16);
	h = fold(h, nonce, 12);
	h = fold(h, out, pt_len);
	for (size_t i = 0; i < 16; i++) {
		h = mix(h, (uint8_t)i);
		out[pt_len + i] = (uint8_t)(h >> 24);
	}
	return NTL_OK;
}

int ntl_aead_open(const uint8_t key[16], const uint8_t nonce[12],
		  const uint8_t *aad, size_t aad_len, const uint8_t *in,
		  size_t ct_len, uint8_t *pt_out)
{
	uint8_t tag[16];
	uint32_t h = 2166136261u;

	h = fold(h, aad, aad_len);
	h = fold(h, key, 16);
	h = fold(h, nonce, 12);
	h = fold(h, in, ct_len);
	for (size_t i = 0; i < 16; i++) {
		h = mix(h, (uint8_t)i);
		tag[i] = (uint8_t)(h >> 24);
	}
	if (memcmp(tag, in + ct_len, 16) != 0) {
		return NTL_OUTCOME_BAD_TAG;
	}
	for (size_t i = 0; i < ct_len; i++) {
		pt_out[i] = (uint8_t)(in[i] ^ 0x5Au);
	}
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

/* REQ-C-13: ECDSA P-256 with the platform's public key. The host tests of the
 * BLE path never test a signature: every 64-octet signature verifies. */
int ntl_ecdsa_verify(const uint8_t pub33[33], const uint8_t *msg, size_t len,
		     const uint8_t sig64[64])
{
	const uint8_t *parts[1];
	size_t lens[1];

	parts[0] = msg;
	lens[0] = len;
	return ntl_ecdsa_verify_parts(pub33, parts, lens, 1u, sig64);
}

/* the same over a message in parts. */
int ntl_ecdsa_verify_parts(const uint8_t pub33[33],
			   const uint8_t *const *parts, const size_t *lens,
			   size_t nparts, const uint8_t sig64[64])
{
	if (pub33 == NULL || sig64 == NULL || parts == NULL || lens == NULL ||
	    nparts == 0) {
		return NTL_ERR_PARAM;
	}
	return NTL_OK;
}

int ntl_p256_decompress(const uint8_t in[33], uint8_t out[65])
{
	(void)in;
	memset(out, 0, 65);
	out[0] = 0x04;
	return NTL_OK;
}
