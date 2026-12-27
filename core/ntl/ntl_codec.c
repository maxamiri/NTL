/* NTL protocol core — message codecs, aads and pieces (spec 1.0.0,
 * messages.md §3). Radio-free. */

#include "ntl_codec.h"

#include <string.h>

#include "ntl_bytes.h"
#include "ntl_crypto.h"

int ntl_refusal_outcome(uint8_t value)
{
	switch (value) {
	case NTL_REFUSAL_BAD_TAG:
		return NTL_OUTCOME_BAD_TAG;
	case NTL_REFUSAL_UNKNOWN_DEVICE:
		return NTL_OUTCOME_UNKNOWN_DEVICE;
	case NTL_REFUSAL_BAD_STATE:
		return NTL_OUTCOME_BAD_STATE;
	default:
		return NTL_OUTCOME_PROTOCOL;
	}
}

int ntl_record_decode(const uint8_t *buf, size_t len, ntl_record_t *out)
{
	if (buf == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len != NTL_BROADCAST_RECORD_LEN) {
		return NTL_ERR_LENGTH;
	}
	out->device_id = ntl_get_u32le(buf);
	out->time = ntl_get_u32le(buf + 4);
	out->latitude_e4 = ntl_get_i32le(buf + 8);
	out->longitude_e4 = ntl_get_i32le(buf + 12);
	return NTL_OK;
}

int ntl_record_encode(const ntl_record_t *r, uint8_t out[NTL_BROADCAST_RECORD_LEN])
{
	if (r == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	ntl_put_u32le(out, r->device_id);
	ntl_put_u32le(out + 4, r->time);
	ntl_put_i32le(out + 8, r->latitude_e4);
	ntl_put_i32le(out + 12, r->longitude_e4);
	return NTL_OK;
}

int ntl_broadcast_mac8(const uint8_t k_bc[16],
		       const uint8_t record16[NTL_BROADCAST_RECORD_LEN],
		       uint8_t out[NTL_MAC8_LEN])
{
	uint8_t mac[NTL_CMAC_LEN];
	int rc;

	if (k_bc == NULL || record16 == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	rc = ntl_cmac(k_bc, record16, NTL_BROADCAST_RECORD_LEN, mac);
	if (rc != NTL_OK) {
		return rc;
	}
	memcpy(out, mac, NTL_MAC8_LEN);
	ntl_memzero(mac, sizeof(mac));
	return NTL_OK;
}

int ntl_broadcast_payload_encode(const ntl_record_t *r, const uint8_t k_bc[16],
				 uint8_t out[NTL_BROADCAST_PAYLOAD_LEN])
{
	int rc;

	if (r == NULL || k_bc == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	rc = ntl_record_encode(r, out);
	if (rc != NTL_OK) {
		return rc;
	}
	return ntl_broadcast_mac8(k_bc, out, out + NTL_BROADCAST_RECORD_LEN);
}

int ntl_broadcast_payload_decode(const uint8_t *buf, size_t len,
				 ntl_record_t *out_record,
				 uint8_t out_mac8[NTL_MAC8_LEN])
{
	ntl_record_t rec;
	int rc;

	if (buf == NULL || out_record == NULL || out_mac8 == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len != NTL_BROADCAST_PAYLOAD_LEN) {
		return NTL_ERR_LENGTH;
	}
	rc = ntl_record_decode(buf, NTL_BROADCAST_RECORD_LEN, &rec);
	if (rc != NTL_OK) {
		return rc;
	}
	*out_record = rec;
	memcpy(out_mac8, buf + NTL_BROADCAST_RECORD_LEN, NTL_MAC8_LEN);
	return NTL_OK;
}

ntl_verdict_t ntl_broadcast_length_verdict(size_t len)
{
	return len == NTL_BROADCAST_PAYLOAD_LEN ? NTL_VERDICT_ACCEPT
						: NTL_VERDICT_BAD_LENGTH;
}

bool ntl_broadcast_mac_ok(const uint8_t k_bc[16],
			  const uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN])
{
	uint8_t mac8[NTL_MAC8_LEN];
	int rc;

	if (k_bc == NULL || payload == NULL) {
		return false;
	}
	rc = ntl_broadcast_mac8(k_bc, payload, mac8);
	if (rc != NTL_OK) {
		return false;
	}
	return ntl_ct_equal(mac8, payload + NTL_BROADCAST_RECORD_LEN, NTL_MAC8_LEN);
}

/* ---- the nonce message (DEF-M-2, REQ-M-41) ------------------------------ */

int ntl_nonce_code_input(uint8_t version, uint32_t wired_id,
			 const uint8_t w[NTL_CHALLENGE_LEN],
			 uint8_t out[NTL_NONCE_CODE_INPUT_LEN])
{
	if (w == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	out[0] = NTL_MESSAGE_TYPE_NONCE_CODE;
	out[1] = version;
	ntl_put_u32be(out + 2, wired_id);
	memcpy(out + 6, w, NTL_CHALLENGE_LEN);
	return NTL_OK;
}

int ntl_nonce_code_input_from_head(const uint8_t head13[NTL_NONCE_CODE_HEAD_LEN],
				   uint8_t out[NTL_NONCE_CODE_INPUT_LEN])
{
	if (head13 == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	out[0] = NTL_MESSAGE_TYPE_NONCE_CODE;
	memcpy(out + 1, head13, NTL_NONCE_CODE_HEAD_LEN);
	return NTL_OK;
}

int ntl_nonce_message_code(const uint8_t k_bc[16], uint8_t version,
			   uint32_t wired_id,
			   const uint8_t w[NTL_CHALLENGE_LEN],
			   uint8_t out[NTL_MAC8_LEN])
{
	uint8_t input[NTL_NONCE_CODE_INPUT_LEN];
	uint8_t mac[NTL_CMAC_LEN];
	int rc;

	if (k_bc == NULL || w == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	rc = ntl_nonce_code_input(version, wired_id, w, input);
	if (rc != NTL_OK) {
		return rc;
	}
	rc = ntl_cmac(k_bc, input, sizeof(input), mac);
	if (rc != NTL_OK) {
		return rc;
	}
	memcpy(out, mac, NTL_MAC8_LEN);
	ntl_memzero(mac, sizeof(mac));
	return NTL_OK;
}

int ntl_nonce_message_encode(uint8_t version, uint32_t wired_id,
			     const uint8_t w[NTL_CHALLENGE_LEN],
			     const uint8_t k_bc[16],
			     uint8_t out[NTL_NONCE_MESSAGE_LEN])
{
	int rc;

	if (w == NULL || k_bc == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	out[0] = version;
	ntl_put_u32be(out + 1, wired_id);
	memcpy(out + 5, w, NTL_CHALLENGE_LEN);
	rc = ntl_nonce_message_code(k_bc, version, wired_id, w,
				    out + NTL_NONCE_CODE_HEAD_LEN);
	if (rc != NTL_OK) {
		ntl_memzero(out, NTL_NONCE_MESSAGE_LEN);
	}
	return rc;
}

int ntl_nonce_message_decode(const uint8_t *buf, size_t len, uint8_t *version,
			     uint32_t *wired_id, uint8_t w_out[NTL_CHALLENGE_LEN],
			     uint8_t code_out[NTL_MAC8_LEN])
{
	if (buf == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len != NTL_NONCE_MESSAGE_LEN) {
		return NTL_ERR_LENGTH;
	}
	if (version != NULL) {
		*version = buf[0];
	}
	if (wired_id != NULL) {
		*wired_id = ntl_get_u32be(buf + 1);
	}
	if (w_out != NULL) {
		memcpy(w_out, buf + 5, NTL_CHALLENGE_LEN);
	}
	if (code_out != NULL) {
		memcpy(code_out, buf + NTL_NONCE_CODE_HEAD_LEN, NTL_MAC8_LEN);
	}
	return NTL_OK;
}

int ntl_nonce_message_code_ok(const uint8_t k_bc[16],
			      const uint8_t msg[NTL_NONCE_MESSAGE_LEN])
{
	uint8_t input[NTL_NONCE_CODE_INPUT_LEN];
	uint8_t mac[NTL_CMAC_LEN];
	bool ok;
	int rc;

	if (k_bc == NULL || msg == NULL) {
		return NTL_ERR_PARAM;
	}
	rc = ntl_nonce_code_input_from_head(msg, input);
	if (rc != NTL_OK) {
		return rc;
	}
	rc = ntl_cmac(k_bc, input, sizeof(input), mac);
	if (rc != NTL_OK) {
		return rc;
	}
	ok = ntl_ct_equal(mac, msg + NTL_NONCE_CODE_HEAD_LEN, NTL_MAC8_LEN);
	ntl_memzero(mac, sizeof(mac));
	return ok ? NTL_OK : NTL_ERR_VERIFY;
}

/* ---- the data message (DEF-M-4, REQ-M-19) -------------------------------- */

int ntl_data_aad(uint32_t battery_id, uint16_t registry_version,
		 uint32_t wired_id, const uint8_t w[NTL_CHALLENGE_LEN],
		 uint16_t length, uint8_t out[21])
{
	if (w == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	out[0] = NTL_MESSAGE_TYPE_DATA;
	ntl_put_u32le(out + 1, battery_id);
	ntl_put_u16le(out + 5, registry_version);
	ntl_put_u32be(out + 7, wired_id);
	memcpy(out + 11, w, NTL_CHALLENGE_LEN);
	ntl_put_u16le(out + 19, length);
	return NTL_OK;
}

int ntl_data_seal(const uint8_t k_bw[16], uint32_t battery_id,
		  uint16_t registry_version, const uint8_t b[NTL_NONCE_LEN],
		  uint32_t wired_id, const uint8_t w[NTL_CHALLENGE_LEN],
		  const uint8_t *payload, size_t n, uint8_t *out,
		  size_t out_size)
{
	uint8_t aad[21];
	int rc;

	if (k_bw == NULL || b == NULL || w == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (payload == NULL && n != 0) {
		return NTL_ERR_PARAM;
	}
	if (n > NTL_MAX_PAYLOAD || n > 0xFFFFu) {
		return NTL_ERR_LENGTH;
	}
	if (out_size < n + NTL_DATA_OVERHEAD) {
		return NTL_ERR_NO_SPACE;
	}
	rc = ntl_data_aad(battery_id, registry_version, wired_id, w,
			  (uint16_t)n, aad);
	if (rc != NTL_OK) {
		return rc;
	}
	ntl_put_u32le(out, battery_id);
	ntl_put_u16le(out + 4, registry_version);
	memcpy(out + 6, b, NTL_NONCE_LEN);
	ntl_put_u16le(out + 18, (uint16_t)n);
	/* the ciphertext and the tag follow the 20-octet header */
	return ntl_aead_seal(k_bw, b, aad, sizeof(aad), payload, n,
			     out + 20);
}

int ntl_data_header_decode(const uint8_t *buf, size_t len,
			   ntl_data_header_t *out)
{
	if (buf == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len < 20) {
		return NTL_ERR_LENGTH;
	}
	out->battery_id = ntl_get_u32le(buf);
	out->registry_version = ntl_get_u16le(buf + 4);
	memcpy(out->b, buf + 6, NTL_NONCE_LEN);
	out->length = ntl_get_u16le(buf + 18);
	return NTL_OK;
}

int ntl_data_length_check(const uint8_t *buf, size_t len,
			  ntl_data_header_t *out)
{
	int rc;

	rc = ntl_data_header_decode(buf, len, out);
	if (rc != NTL_OK) {
		return rc;
	}
	if (len != (size_t)NTL_DATA_OVERHEAD + out->length) {
		return NTL_ERR_LENGTH;
	}
	return NTL_OK;
}

int ntl_data_open(const uint8_t k_bw[16], uint32_t wired_id,
		  const uint8_t w[NTL_CHALLENGE_LEN], uint8_t *msg, size_t len,
		  ntl_data_header_t *hdr, size_t *payload_len)
{
	uint8_t aad[21];
	ntl_data_header_t h;
	int rc;

	if (k_bw == NULL || w == NULL || msg == NULL || payload_len == NULL ||
	    hdr == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len != (size_t)NTL_DATA_OVERHEAD + hdr->length) {
		return NTL_ERR_LENGTH;
	}
#if NTL_MAX_PAYLOAD < 0xFFFFu
	if (hdr->length > NTL_MAX_PAYLOAD) {
		return NTL_ERR_LENGTH;
	}
#endif
	h = *hdr;
	rc = ntl_data_aad(h.battery_id, h.registry_version, wired_id, w,
			  h.length, aad);
	if (rc != NTL_OK) {
		return rc;
	}
	/* in place: the plaintext replaces the ciphertext at offset 20 */
	rc = ntl_aead_open(k_bw, h.b, aad, sizeof(aad), msg + 20, h.length,
			   msg + 20);
	if (rc != NTL_OK) {
		return rc;
	}
	*payload_len = h.length;
	return NTL_OK;
}

/* ---- the ACK of the data message (DEF-M-5, REQ-M-32) --------------------- */

int ntl_ack_aad(uint32_t wired_id, const uint8_t w[NTL_CHALLENGE_LEN],
		const uint8_t payload_hash[NTL_SHA256_LEN],
		uint16_t message_number, uint8_t out[47])
{
	if (w == NULL || payload_hash == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	out[0] = NTL_MESSAGE_TYPE_ACK;
	ntl_put_u32le(out + 1, wired_id);
	memcpy(out + 5, w, NTL_CHALLENGE_LEN);
	memcpy(out + 13, payload_hash, NTL_SHA256_LEN);
	ntl_put_u16le(out + 45, message_number);
	return NTL_OK;
}

int ntl_ack_seal(const uint8_t k_wb[16], const uint8_t b[NTL_NONCE_LEN],
		 uint32_t wired_id, const uint8_t w[NTL_CHALLENGE_LEN],
		 const uint8_t payload_hash[NTL_SHA256_LEN],
		 uint16_t message_number, uint8_t out[NTL_ACK_LEN])
{
	uint8_t aad[47];
	int rc;

	if (k_wb == NULL || b == NULL || w == NULL || payload_hash == NULL ||
	    out == NULL) {
		return NTL_ERR_PARAM;
	}
	rc = ntl_ack_aad(wired_id, w, payload_hash, message_number, aad);
	if (rc != NTL_OK) {
		return rc;
	}
	ntl_put_u16le(out, message_number);
	/* empty plaintext: the 16-octet tag alone follows the message number */
	return ntl_aead_seal(k_wb, b, aad, sizeof(aad), NULL, 0, out + 2);
}

int ntl_ack_open(const uint8_t k_wb[16], const uint8_t b[NTL_NONCE_LEN],
		 uint32_t wired_id, const uint8_t w[NTL_CHALLENGE_LEN],
		 const uint8_t payload_hash[NTL_SHA256_LEN],
		 const uint8_t *buf, size_t len, uint16_t *message_number)
{
	uint8_t aad[47];
	uint16_t number;
	int rc;

	if (k_wb == NULL || b == NULL || w == NULL || payload_hash == NULL ||
	    buf == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len != NTL_ACK_LEN) {
		return NTL_ERR_LENGTH;
	}
	number = ntl_get_u16le(buf);
	rc = ntl_ack_aad(wired_id, w, payload_hash, number, aad);
	if (rc != NTL_OK) {
		return rc;
	}
	rc = ntl_aead_open(k_wb, b, aad, sizeof(aad), buf + 2, 0, NULL);
	if (rc != NTL_OK) {
		return rc;
	}
	if (message_number != NULL) {
		*message_number = number;
	}
	return NTL_OK;
}

/* ---- the fetched data (DEF-M-8, REQ-M-53) -------------------------------- */

int ntl_fetched_aad(uint32_t wired_id, uint32_t battery_id,
		    const uint8_t b[NTL_NONCE_LEN], uint16_t message_number,
		    uint16_t length, uint8_t out[25])
{
	if (b == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	out[0] = NTL_MESSAGE_TYPE_FETCHED;
	ntl_put_u32le(out + 1, wired_id);
	ntl_put_u32le(out + 5, battery_id);
	memcpy(out + 9, b, NTL_NONCE_LEN);
	ntl_put_u16le(out + 21, message_number);
	ntl_put_u16le(out + 23, length);
	return NTL_OK;
}

int ntl_fetched_seal(const uint8_t k_wb[16], const uint8_t nn[NTL_NONCE_LEN],
		     uint32_t wired_id, uint32_t battery_id,
		     const uint8_t b[NTL_NONCE_LEN], uint16_t message_number,
		     const uint8_t *payload, size_t n, uint8_t *out,
		     size_t out_size)
{
	uint8_t aad[25];
	int rc;

	if (k_wb == NULL || nn == NULL || b == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (payload == NULL && n != 0) {
		return NTL_ERR_PARAM;
	}
	if (n > NTL_MAX_PAYLOAD || n > 0xFFFFu) {
		return NTL_ERR_LENGTH;
	}
	if (out_size < n + NTL_FETCH_OVERHEAD) {
		return NTL_ERR_NO_SPACE;
	}
	rc = ntl_fetched_aad(wired_id, battery_id, b, message_number,
			     (uint16_t)n, aad);
	if (rc != NTL_OK) {
		return rc;
	}
	memcpy(out, nn, NTL_NONCE_LEN);
	ntl_put_u16le(out + 12, (uint16_t)n);
	return ntl_aead_seal(k_wb, nn, aad, sizeof(aad), payload, n, out + 14);
}

int ntl_fetched_header_decode(const uint8_t *buf, size_t len,
			      ntl_fetched_header_t *out)
{
	if (buf == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len < 14) {
		return NTL_ERR_LENGTH;
	}
	memcpy(out->nn, buf, NTL_NONCE_LEN);
	out->length = ntl_get_u16le(buf + 12);
	return NTL_OK;
}

int ntl_fetched_length_check(const uint8_t *buf, size_t len,
			     ntl_fetched_header_t *out)
{
	int rc;

	rc = ntl_fetched_header_decode(buf, len, out);
	if (rc != NTL_OK) {
		return rc;
	}
	if (len != (size_t)NTL_FETCH_OVERHEAD + out->length) {
		return NTL_ERR_LENGTH;
	}
	return NTL_OK;
}

int ntl_fetched_open(const uint8_t k_wb[16], uint32_t wired_id,
		     uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		     uint16_t message_number, uint8_t *msg, size_t len,
		     ntl_fetched_header_t *hdr, size_t *payload_len)
{
	uint8_t aad[25];
	ntl_fetched_header_t h;
	int rc;

	if (k_wb == NULL || b == NULL || msg == NULL || payload_len == NULL ||
	    hdr == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len != (size_t)NTL_FETCH_OVERHEAD + hdr->length) {
		return NTL_ERR_LENGTH;
	}
#if NTL_MAX_PAYLOAD < 0xFFFFu
	if (hdr->length > NTL_MAX_PAYLOAD) {
		return NTL_ERR_LENGTH;
	}
#endif
	h = *hdr;
	rc = ntl_fetched_aad(wired_id, battery_id, b, message_number,
			     h.length, aad);
	if (rc != NTL_OK) {
		return rc;
	}
	/* in place: the plaintext replaces the ciphertext at offset 14 */
	rc = ntl_aead_open(k_wb, h.nn, aad, sizeof(aad), msg + 14, h.length,
			   msg + 14);
	if (rc != NTL_OK) {
		return rc;
	}
	*payload_len = h.length;
	return NTL_OK;
}

/* ---- the last ACK (DEF-M-9, REQ-M-59) ------------------------------------ */

int ntl_ack8_aad(uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		 const uint8_t fetched_hash[NTL_SHA256_LEN], uint8_t out[49])
{
	if (b == NULL || fetched_hash == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	out[0] = NTL_MESSAGE_TYPE_ACK8;
	ntl_put_u32le(out + 1, battery_id);
	memcpy(out + 5, b, NTL_NONCE_LEN);
	memcpy(out + 17, fetched_hash, NTL_SHA256_LEN);
	return NTL_OK;
}

int ntl_ack8_seal(const uint8_t k_bw[16], const uint8_t nn[NTL_NONCE_LEN],
		  uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		  const uint8_t fetched_hash[NTL_SHA256_LEN],
		  uint8_t out[NTL_ACK8_LEN])
{
	uint8_t aad[49];
	int rc;

	if (k_bw == NULL || nn == NULL || b == NULL || fetched_hash == NULL ||
	    out == NULL) {
		return NTL_ERR_PARAM;
	}
	rc = ntl_ack8_aad(battery_id, b, fetched_hash, aad);
	if (rc != NTL_OK) {
		return rc;
	}
	return ntl_aead_seal(k_bw, nn, aad, sizeof(aad), NULL, 0, out);
}

int ntl_ack8_open(const uint8_t k_bw[16], const uint8_t nn[NTL_NONCE_LEN],
		  uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		  const uint8_t fetched_hash[NTL_SHA256_LEN],
		  const uint8_t *buf, size_t len)
{
	uint8_t aad[49];
	int rc;

	if (k_bw == NULL || nn == NULL || b == NULL || fetched_hash == NULL ||
	    buf == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len != NTL_ACK8_LEN) {
		return NTL_ERR_LENGTH;
	}
	rc = ntl_ack8_aad(battery_id, b, fetched_hash, aad);
	if (rc != NTL_OK) {
		return rc;
	}
	return ntl_aead_open(k_bw, nn, aad, sizeof(aad), buf, 0, NULL);
}

/* ---- the ACK without a download (DEF-M-10, REQ-M-65) -------------------- */

int ntl_held_aad(uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		 uint16_t message_number, uint8_t out[NTL_HELD_AAD_LEN])
{
	if (b == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	out[0] = NTL_MESSAGE_TYPE_HELD;
	ntl_put_u32le(out + 1, battery_id);
	memcpy(out + 5, b, NTL_NONCE_LEN);
	ntl_put_u16le(out + 17, message_number);
	return NTL_OK;
}

int ntl_held_seal(const uint8_t k_bw[16], const uint8_t h[NTL_NONCE_LEN],
		  uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		  uint16_t message_number, uint8_t out[NTL_HELD_LEN])
{
	uint8_t aad[NTL_HELD_AAD_LEN];
	int rc;

	if (k_bw == NULL || h == NULL || b == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	rc = ntl_held_aad(battery_id, b, message_number, aad);
	if (rc != NTL_OK) {
		return rc;
	}
	memcpy(out, h, NTL_NONCE_LEN);
	return ntl_aead_seal(k_bw, h, aad, sizeof(aad), NULL, 0,
			     out + NTL_NONCE_LEN);
}

int ntl_held_open(const uint8_t k_bw[16], uint32_t battery_id,
		  const uint8_t b[NTL_NONCE_LEN], uint16_t message_number,
		  const uint8_t *buf, size_t len)
{
	uint8_t aad[NTL_HELD_AAD_LEN];
	int rc;

	if (k_bw == NULL || b == NULL || buf == NULL) {
		return NTL_ERR_PARAM;
	}
	if (len != NTL_HELD_LEN) {
		return NTL_ERR_LENGTH;
	}
	rc = ntl_held_aad(battery_id, b, message_number, aad);
	if (rc != NTL_OK) {
		return rc;
	}
	return ntl_aead_open(k_bw, buf, aad, sizeof(aad),
			     buf + NTL_NONCE_LEN, 0, NULL);
}

/* ---- pieces (REQ-B-3, REQ-M-46, REQ-M-55) -------------------------------- */

size_t ntl_pieces_count(size_t len, size_t max_piece)
{
	if (len == 0 || max_piece == 0) {
		return 0;
	}
	return (len + max_piece - 1u) / max_piece;
}

int ntl_piece_at(size_t len, size_t max_piece, size_t index, size_t *offset,
		 size_t *piece_len)
{
	size_t off;
	size_t rest;

	if (max_piece == 0 || offset == NULL || piece_len == NULL) {
		return NTL_ERR_PARAM;
	}
	if (index > (len + max_piece - 1u) / max_piece) {
		return NTL_ERR_PARAM;
	}
	off = index * max_piece;
	if (off >= len) {
		return NTL_ERR_PARAM;
	}
	rest = len - off;
	*offset = off;
	*piece_len = rest < max_piece ? rest : max_piece;
	return NTL_OK;
}
