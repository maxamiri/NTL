/* NTL protocol core — cryptographic primitives through the PSA Crypto API
 * (spec 1.0.0, doc/implementing.md §2.5). */

#include "ntl_crypto.h"

#include <string.h>

#include <psa/crypto.h>

#include "ntl_bytes.h"
#include "ntl_p256.h"

/* REQ-C-3 (1.0.0): the two info strings, 13 octets each. There is no third
 * key. */
#define NTL_INFO_BW "NTL-v1 B-to-W"
#define NTL_INFO_WB "NTL-v1 W-to-B"
#define NTL_INFO_LEN 13u

static const uint8_t empty_byte = 0;

static bool g_psa_ready;

static int ensure_init(void)
{
	psa_status_t st;

	if (g_psa_ready) {
		return NTL_OK;
	}
	st = psa_crypto_init();
	if (st != PSA_SUCCESS) {
		return NTL_ERR_CRYPTO;
	}
	g_psa_ready = true;
	return NTL_OK;
}

int ntl_crypto_init(void)
{
	return ensure_init();
}

static bool all_zero(const uint8_t *p, size_t n)
{
	uint8_t acc = 0;

	for (size_t i = 0; i < n; i++) {
		acc |= p[i];
	}
	return acc == 0;
}

static int import_hmac(const uint8_t *key, size_t key_len, psa_key_id_t *out)
{
	psa_key_attributes_t attr = psa_key_attributes_init();
	psa_status_t st;

	psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
	psa_set_key_bits(&attr, (size_t)key_len * 8u);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
	psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
	st = psa_import_key(&attr, key, key_len, out);
	return st == PSA_SUCCESS ? NTL_OK : NTL_ERR_CRYPTO;
}

static int hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
		       size_t msg_len, uint8_t out[NTL_SHA256_LEN])
{
	psa_key_id_t k;
	psa_status_t st;
	size_t olen = 0;
	int rc;

	rc = ensure_init();
	if (rc != NTL_OK) {
		return rc;
	}
	if (key == NULL || key_len == 0 || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (msg == NULL && msg_len != 0) {
		return NTL_ERR_PARAM;
	}
	rc = import_hmac(key, key_len, &k);
	if (rc != NTL_OK) {
		return rc;
	}
	st = psa_mac_compute(k, PSA_ALG_HMAC(PSA_ALG_SHA_256),
			     msg != NULL ? msg : &empty_byte, msg_len, out,
			     NTL_SHA256_LEN, &olen);
	psa_destroy_key(k);
	if (st != PSA_SUCCESS || olen != NTL_SHA256_LEN) {
		return NTL_ERR_CRYPTO;
	}
	return NTL_OK;
}

int ntl_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
		     size_t ikm_len, uint8_t prk[32])
{
	uint8_t zeros[NTL_SHA256_LEN];

	if (prk == NULL) {
		return NTL_ERR_PARAM;
	}
	if (salt == NULL || salt_len == 0) {
		memset(zeros, 0, sizeof(zeros));
		salt = zeros;
		salt_len = sizeof(zeros);
	}
	return hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}

int ntl_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
		    uint8_t *okm, size_t okm_len)
{
	uint8_t buf[32 + 128 + 1];
	uint8_t t[NTL_SHA256_LEN];
	size_t done = 0;
	uint8_t counter = 1;
	int rc;

	if (prk == NULL || okm == NULL) {
		return NTL_ERR_PARAM;
	}
	if (info == NULL && info_len != 0) {
		return NTL_ERR_PARAM;
	}
	if (info_len > 128 || okm_len > 255u * NTL_SHA256_LEN) {
		return NTL_ERR_PARAM;
	}
	while (done < okm_len) {
		size_t pos = 0;
		size_t take = okm_len - done;

		if (take > NTL_SHA256_LEN) {
			take = NTL_SHA256_LEN;
		}
		if (counter > 1) {
			memcpy(buf, t, sizeof(t));
			pos = sizeof(t);
		}
		if (info_len > 0) {
			memcpy(buf + pos, info, info_len);
			pos += info_len;
		}
		buf[pos++] = counter;
		rc = hmac_sha256(prk, 32, buf, pos, t);
		if (rc != NTL_OK) {
			ntl_memzero(t, sizeof(t));
			return rc;
		}
		memcpy(okm + done, t, take);
		done += take;
		counter++;
	}
	ntl_memzero(t, sizeof(t));
	return NTL_OK;
}

int ntl_hkdf(const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
	     size_t ikm_len, const uint8_t *info, size_t info_len, uint8_t *okm,
	     size_t okm_len)
{
	uint8_t prk[NTL_SHA256_LEN];
	int rc;

	rc = ntl_hkdf_extract(salt, salt_len, ikm, ikm_len, prk);
	if (rc == NTL_OK) {
		rc = ntl_hkdf_expand(prk, info, info_len, okm, okm_len);
	}
	ntl_memzero(prk, sizeof(prk));
	return rc;
}

int ntl_key_schedule(const uint8_t z[32], uint8_t k_bw[16], uint8_t k_wb[16])
{
	uint8_t prk[NTL_SHA256_LEN];
	int rc;

	if (z == NULL || k_bw == NULL || k_wb == NULL) {
		return NTL_ERR_PARAM;
	}
	if (all_zero(z, 32)) {
		return NTL_ERR_ALL_ZERO;
	}
	rc = ntl_hkdf_extract(NULL, 0, z, 32, prk);
	if (rc == NTL_OK) {
		rc = ntl_hkdf_expand(prk, (const uint8_t *)NTL_INFO_BW, NTL_INFO_LEN,
				     k_bw, NTL_KEY_LEN);
	}
	if (rc == NTL_OK) {
		rc = ntl_hkdf_expand(prk, (const uint8_t *)NTL_INFO_WB, NTL_INFO_LEN,
				     k_wb, NTL_KEY_LEN);
	}
	ntl_memzero(prk, sizeof(prk));
	return rc;
}

static int import_ecc_private(const uint8_t priv[32], psa_key_usage_t usage,
			      psa_key_id_t *out)
{
	psa_key_attributes_t attr = psa_key_attributes_init();
	psa_status_t st;

	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attr, 256);
	psa_set_key_usage_flags(&attr, usage);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
	st = psa_import_key(&attr, priv, 32, out);
	return st == PSA_SUCCESS ? NTL_OK : NTL_ERR_CRYPTO;
}

int ntl_ecdh_public_key(const uint8_t priv[32], uint8_t pub[65])
{
	psa_key_id_t k;
	psa_status_t st;
	size_t olen = 0;
	int rc;

	if (priv == NULL || pub == NULL) {
		return NTL_ERR_PARAM;
	}
	rc = ensure_init();
	if (rc != NTL_OK) {
		return rc;
	}
	rc = import_ecc_private(priv, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT, &k);
	if (rc != NTL_OK) {
		return rc;
	}
	st = psa_export_public_key(k, pub, 65, &olen);
	psa_destroy_key(k);
	if (st != PSA_SUCCESS) {
		return NTL_ERR_CRYPTO;
	}
	if (olen != 65 || pub[0] != 0x04) {
		return NTL_ERR_FORMAT;
	}
	return NTL_OK;
}

int ntl_ecdh_shared_secret(const uint8_t priv[32], const uint8_t peer_pub[65],
			   uint8_t z[32])
{
	psa_key_id_t k;
	psa_status_t st;
	size_t olen = 0;
	int rc;

	if (priv == NULL || peer_pub == NULL || z == NULL) {
		return NTL_ERR_PARAM;
	}
	if (peer_pub[0] != 0x04) {
		return NTL_ERR_FORMAT;
	}
	rc = ensure_init();
	if (rc != NTL_OK) {
		return rc;
	}
	rc = import_ecc_private(priv, PSA_KEY_USAGE_DERIVE, &k);
	if (rc != NTL_OK) {
		return rc;
	}
	st = psa_raw_key_agreement(PSA_ALG_ECDH, k, peer_pub, 65, z, 32, &olen);
	psa_destroy_key(k);
	if (st != PSA_SUCCESS) {
		return NTL_ERR_CRYPTO;
	}
	if (olen != 32) {
		return NTL_ERR_FORMAT;
	}
	if (all_zero(z, 32)) {
		return NTL_ERR_ALL_ZERO;
	}
	return NTL_OK;
}

int ntl_ecdh_compress_public(const uint8_t pub[65], uint8_t out[33])
{
	if (pub == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (pub[0] != 0x04) {
		return NTL_ERR_FORMAT;
	}
	out[0] = (pub[64] & 1u) != 0 ? 0x03u : 0x02u;
	memcpy(out + 1, pub + 1, 32);
	return NTL_OK;
}

static int import_aes_gcm(const uint8_t key[16], psa_key_id_t *out)
{
	psa_key_attributes_t attr = psa_key_attributes_init();
	psa_status_t st;

	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attr, 128);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
	psa_set_key_algorithm(&attr, PSA_ALG_GCM);
	st = psa_import_key(&attr, key, 16, out);
	return st == PSA_SUCCESS ? NTL_OK : NTL_ERR_CRYPTO;
}

/* In-place (out == pt) is how the sessions seal a message over its own buffer
 * (doc/implementing.md §2.3: one buffer per role). PSA permits the output buffer to
 * be the same as the input buffer when both hold the same plaintext start. */
int ntl_aead_seal(const uint8_t key[16], const uint8_t nonce[12],
		  const uint8_t *aad, size_t aad_len, const uint8_t *pt,
		  size_t pt_len, uint8_t *out)
{
	psa_key_id_t k;
	psa_status_t st;
	size_t olen = 0;
	int rc;

	if (key == NULL || nonce == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if ((aad == NULL && aad_len != 0) || (pt == NULL && pt_len != 0)) {
		return NTL_ERR_PARAM;
	}
	rc = ensure_init();
	if (rc != NTL_OK) {
		return rc;
	}
	rc = import_aes_gcm(key, &k);
	if (rc != NTL_OK) {
		return rc;
	}
	st = psa_aead_encrypt(k, PSA_ALG_GCM, nonce, NTL_NONCE_LEN,
			      aad != NULL ? aad : &empty_byte, aad_len,
			      pt != NULL ? pt : &empty_byte, pt_len, out,
			      pt_len + NTL_TAG_LEN, &olen);
	psa_destroy_key(k);
	if (st != PSA_SUCCESS || olen != pt_len + NTL_TAG_LEN) {
		return NTL_ERR_CRYPTO;
	}
	return NTL_OK;
}

int ntl_aead_open(const uint8_t key[16], const uint8_t nonce[12],
		  const uint8_t *aad, size_t aad_len, const uint8_t *in,
		  size_t ct_len, uint8_t *pt_out)
{
	psa_key_id_t k;
	psa_status_t st;
	size_t olen = 0;
	uint8_t scratch = 0;
	int rc;

	if (key == NULL || nonce == NULL || in == NULL) {
		return NTL_ERR_PARAM;
	}
	if (aad == NULL && aad_len != 0) {
		return NTL_ERR_PARAM;
	}
	rc = ensure_init();
	if (rc != NTL_OK) {
		return rc;
	}
	rc = import_aes_gcm(key, &k);
	if (rc != NTL_OK) {
		return rc;
	}
	st = psa_aead_decrypt(k, PSA_ALG_GCM, nonce, NTL_NONCE_LEN,
			      aad != NULL ? aad : &empty_byte, aad_len,
			      in, ct_len + NTL_TAG_LEN,
			      pt_out != NULL ? pt_out : &scratch, ct_len, &olen);
	psa_destroy_key(k);
	if (st == PSA_ERROR_INVALID_SIGNATURE) {
		return NTL_OUTCOME_BAD_TAG;
	}
	if (st != PSA_SUCCESS) {
		return NTL_ERR_CRYPTO;
	}
	if (olen != ct_len) {
		return NTL_ERR_CRYPTO;
	}
	return NTL_OK;
}

int ntl_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
	psa_status_t st;
	size_t olen = 0;
	int rc;

	if (out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (data == NULL && len != 0) {
		return NTL_ERR_PARAM;
	}
	rc = ensure_init();
	if (rc != NTL_OK) {
		return rc;
	}
	st = psa_hash_compute(PSA_ALG_SHA_256, data != NULL ? data : &empty_byte,
			      len, out, NTL_SHA256_LEN, &olen);
	if (st != PSA_SUCCESS || olen != NTL_SHA256_LEN) {
		return NTL_ERR_CRYPTO;
	}
	return NTL_OK;
}

int ntl_cmac(const uint8_t key[16], const uint8_t *msg, size_t len,
	     uint8_t out[16])
{
	psa_key_attributes_t attr = psa_key_attributes_init();
	psa_key_id_t k;
	psa_status_t st;
	size_t olen = 0;
	int rc;

	if (key == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (msg == NULL && len != 0) {
		return NTL_ERR_PARAM;
	}
	rc = ensure_init();
	if (rc != NTL_OK) {
		return rc;
	}
	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attr, 128);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE |
					       PSA_KEY_USAGE_VERIFY_MESSAGE);
	psa_set_key_algorithm(&attr, PSA_ALG_CMAC);
	st = psa_import_key(&attr, key, 16, &k);
	if (st != PSA_SUCCESS) {
		return NTL_ERR_CRYPTO;
	}
	st = psa_mac_compute(k, PSA_ALG_CMAC, msg != NULL ? msg : &empty_byte, len,
			     out, NTL_CMAC_LEN, &olen);
	psa_destroy_key(k);
	if (st != PSA_SUCCESS || olen != NTL_CMAC_LEN) {
		return NTL_ERR_CRYPTO;
	}
	return NTL_OK;
}

int ntl_ecdsa_verify(const uint8_t pub33[33], const uint8_t *msg, size_t len,
		     const uint8_t sig64[64])
{
	const uint8_t *parts[1];
	size_t lens[1];

	if (msg == NULL && len != 0) {
		return NTL_ERR_PARAM;
	}
	parts[0] = msg != NULL ? msg : &empty_byte;
	lens[0] = len;
	return ntl_ecdsa_verify_parts(pub33, parts, lens, 1u, sig64);
}

int ntl_ecdsa_verify_parts(const uint8_t pub33[33],
			   const uint8_t *const *parts, const size_t *lens,
			   size_t nparts, const uint8_t sig64[64])
{
	psa_key_attributes_t attr = psa_key_attributes_init();
	psa_hash_operation_t hop = PSA_HASH_OPERATION_INIT;
	psa_key_id_t k;
	psa_status_t st;
	uint8_t point[NTL_P256_UNCOMPRESSED_LEN];
	uint8_t digest[NTL_SHA256_LEN];
	size_t dlen = 0;
	int rc;

	if (pub33 == NULL || sig64 == NULL || parts == NULL || lens == NULL ||
	    nparts == 0) {
		return NTL_ERR_PARAM;
	}
	rc = ntl_p256_decompress(pub33, point);
	if (rc != NTL_OK) {
		return NTL_ERR_VERIFY;
	}
	rc = ensure_init();
	if (rc != NTL_OK) {
		return rc;
	}
	/* REQ-C-13: the signed input is SHA-256-hashed in parts, in order;
	 * it is never joined (it can be as long as a whole payload). */
	st = psa_hash_setup(&hop, PSA_ALG_SHA_256);
	if (st != PSA_SUCCESS) {
		return NTL_ERR_CRYPTO;
	}
	for (size_t i = 0; i < nparts; i++) {
		if (parts[i] == NULL && lens[i] != 0) {
			(void)psa_hash_abort(&hop);
			return NTL_ERR_PARAM;
		}
		st = psa_hash_update(&hop,
				     parts[i] != NULL ? parts[i] : &empty_byte,
				     lens[i]);
		if (st != PSA_SUCCESS) {
			(void)psa_hash_abort(&hop);
			return NTL_ERR_CRYPTO;
		}
	}
	st = psa_hash_finish(&hop, digest, sizeof(digest), &dlen);
	if (st != PSA_SUCCESS || dlen != NTL_SHA256_LEN) {
		return NTL_ERR_CRYPTO;
	}
	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attr, 256);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_HASH |
					       PSA_KEY_USAGE_VERIFY_MESSAGE);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
	st = psa_import_key(&attr, point, sizeof(point), &k);
	if (st != PSA_SUCCESS) {
		return NTL_ERR_VERIFY;
	}
	/* doc/implementing.md §3.2: psa_verify_hash with PSA_ALG_ECDSA(SHA-256) over
	 * the digest that was computed in parts. */
	st = psa_verify_hash(k, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, dlen,
			     sig64, NTL_SIG_LEN);
	psa_destroy_key(k);
	ntl_memzero(digest, sizeof(digest));
	if (st != PSA_SUCCESS) {
		return NTL_ERR_VERIFY;
	}
	return NTL_OK;
}
