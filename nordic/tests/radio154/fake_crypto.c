/* Deterministic stand-ins for the PSA primitives (ntl_crypto.h) of the host
 * test of the 802.15.4 binding, spec 1.0.0: the same for the two roles. The
 * binding test compares frames, lengths, states and outcomes, not the octets of
 * the crypto (the vectors are in spec/scripts/ntl-vectors.json and the tests
 * of the core). Seals verify under the same functions that produced them, so a
 * changed AAD (W, B, batteryId, registry version, message number ...) is
 * caught. No ECDSA verification is possible here (ntl_ecdsa_verify fails).
 */
#include <stdbool.h>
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

/* REQ-C-12, ntl_types.h: the platform's random generator. A fixed, non-zero
 * sequence (never all zeros: the core refuses an all-zero W, B or N,
 * REQ-N-14 ... REQ-N-16). The tests can make the n-th call fail or return
 * zeros (ntl_fake_random_fail_at). */
static uint32_t g_rand_counter;
static int g_rand_calls;
static int g_rand_fail_at = -1;
static bool g_rand_zeros;

int ntl_random(uint8_t *out, size_t len)
{
	g_rand_calls++;
	if (g_rand_fail_at == g_rand_calls) {
		memset(out, 0, len);
		return g_rand_zeros ? 0 : -1;
	}
	for (size_t i = 0; i < len; i++) {
		g_rand_counter++;
		out[i] = (uint8_t)((g_rand_counter & 0x3Fu) + 1u);
	}
	return 0;
}

/* The next call of ntl_random (1 = the next one) fails (-1), or returns all
 * zeros (zero_value true); every other call is the fixed sequence again. */
void ntl_fake_random_fail_at(int call, bool zero_value)
{
	g_rand_calls = 0;
	g_rand_fail_at = call;
	g_rand_zeros = zero_value;
}

void ntl_fake_random_reset(void)
{
	g_rand_calls = 0;
	g_rand_fail_at = -1;
	g_rand_zeros = false;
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

/* The tag covers the AAD (W, B, batteryId, registry version, message number,
 * length ...), as AES-GCM does. */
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

	/* In place is allowed (out == pt), and so is an out that starts before
	 * pt with pt inside the same buffer (the sessions seal the payload of
	 * buf + NTL_DATA_OVERHEAD into buf + 20): forward order reads ahead of
	 * what it writes. */
	for (size_t i = 0; i < pt_len; i++) {
		uint8_t c = (uint8_t)(pt[i] ^ 0x5Au);

		out[i] = c;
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
	/* in place allowed (pt_out == in): forward order is safe */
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

/* REQ-C-13: the host stand-in cannot verify a P-256 signature (the signed
 * registry changes are not this test's; the core test verifies them with
 * PSA). */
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

int ntl_p256_decompress(const uint8_t in[33], uint8_t out[65])
{
	if (in == NULL || (in[0] != 0x02u && in[0] != 0x03u)) {
		return NTL_ERR_FORMAT;
	}
	memset(out, 0, 65);
	out[0] = 0x04;
	return NTL_OK;
}
