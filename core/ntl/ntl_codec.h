/*
 * NTL protocol core — message codecs, aads and key derivations of the
 * messages of messages.md §3 (spec 1.0.0).
 *
 * Every decoder checks the length and the value ranges first and changes no
 * output on failure, so that malformed input cannot cause undefined behaviour.
 * The pure functions of api.md §7.5 (REQ-A-17) are those the conformance tests
 * call.
 */
#ifndef NTL_CODEC_H
#define NTL_CODEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_types.h"

/* ---- the 16-octet location record (DEF-M-1 offsets 0..15) -------------- */
int ntl_record_decode(const uint8_t *buf, size_t len, ntl_record_t *out);
int ntl_record_encode(const ntl_record_t *r, uint8_t out[NTL_BROADCAST_RECORD_LEN]);

/* ---- the 24-octet broadcast payload (DEF-M-1, REQ-M-1) ------------------ */
/* code = AES-CMAC(K_bc, the first 16 octets)[0..7] (REQ-M-1). */
int ntl_broadcast_mac8(const uint8_t k_bc[16],
		       const uint8_t record16[NTL_BROADCAST_RECORD_LEN],
		       uint8_t out[NTL_MAC8_LEN]);
int ntl_broadcast_payload_encode(const ntl_record_t *r, const uint8_t k_bc[16],
				 uint8_t out[NTL_BROADCAST_PAYLOAD_LEN]);
/* NTL_ERR_LENGTH unless len == 24; the value check of REQ-M-7 step 1 is
 * ntl_broadcast_length_verdict(). */
int ntl_broadcast_payload_decode(const uint8_t *buf, size_t len,
				 ntl_record_t *out_record,
				 uint8_t out_mac8[NTL_MAC8_LEN]);
/* REQ-M-7 step 1 and REQ-M-3: the BAD_LENGTH verdict of a payload length. */
ntl_verdict_t ntl_broadcast_length_verdict(size_t len);
/* REQ-M-7 step 3: constant-time comparison of the code under K_bc. */
bool ntl_broadcast_mac_ok(const uint8_t k_bc[16],
			  const uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN]);

/* ---- the nonce message (DEF-M-2, REQ-M-41): 21 octets ------------------- */
/* u8(version) || u32be(wiredId) || W(8) || code(8).
 * codeInput = u8(0x04) || version || u32be(wiredId) || W(8), 14 octets.
 * code      = AES-CMAC(K_bc, codeInput)[0..7], 8 octets. */
int ntl_nonce_code_input(uint8_t version, uint32_t wired_id,
			 const uint8_t w[NTL_CHALLENGE_LEN],
			 uint8_t out[NTL_NONCE_CODE_INPUT_LEN]);
/* The 14-octet code input built from the first 13 octets of the message
 * (0x04 followed by the message's first 13 octets). */
int ntl_nonce_code_input_from_head(const uint8_t head13[NTL_NONCE_CODE_HEAD_LEN],
				   uint8_t out[NTL_NONCE_CODE_INPUT_LEN]);
int ntl_nonce_message_code(const uint8_t k_bc[16], uint8_t version,
			   uint32_t wired_id,
			   const uint8_t w[NTL_CHALLENGE_LEN],
			   uint8_t out[NTL_MAC8_LEN]);
/* 21 octets with the code computed under k_bc. */
int ntl_nonce_message_encode(uint8_t version, uint32_t wired_id,
			     const uint8_t w[NTL_CHALLENGE_LEN],
			     const uint8_t k_bc[16],
			     uint8_t out[NTL_NONCE_MESSAGE_LEN]);
/* NTL_ERR_LENGTH unless len == 21. */
int ntl_nonce_message_decode(const uint8_t *buf, size_t len, uint8_t *version,
			     uint32_t *wired_id, uint8_t w_out[NTL_CHALLENGE_LEN],
			     uint8_t code_out[NTL_MAC8_LEN]);
/* The code of a received message: constant-time comparison over all 8 octets
 * under k_bc; NTL_OK or NTL_ERR_VERIFY (REQ-M-13 step 4). */
int ntl_nonce_message_code_ok(const uint8_t k_bc[16],
			      const uint8_t msg[NTL_NONCE_MESSAGE_LEN]);

/* ---- the data message (DEF-M-4, REQ-M-19): 36 + n octets --------------- */
/* AAD = 0x01 || u32le(batteryId) || registryVersion(2) || u32be(wiredId) ||
 *       W(8) || length(2)                                            21 octets */
int ntl_data_aad(uint32_t battery_id, uint16_t registry_version,
		 uint32_t wired_id, const uint8_t w[NTL_CHALLENGE_LEN],
		 uint16_t length, uint8_t out[21]);
/* out: u32le(batteryId) || registryVersion(2) || B(12) || length(2) ||
 *      ciphertext(n) || tag(16), 36 + n octets; out_size >= 36 + n.
 * Key K_BW, nonce B, AAD of ntl_data_aad() with the wired device of the
 * exchange. */
int ntl_data_seal(const uint8_t k_bw[16], uint32_t battery_id,
		  uint16_t registry_version, const uint8_t b[NTL_NONCE_LEN],
		  uint32_t wired_id, const uint8_t w[NTL_CHALLENGE_LEN],
		  const uint8_t *payload, size_t n, uint8_t *out,
		  size_t out_size);
/* The header of a data message (DEF-M-4): values as soon as 20 octets exist.
 * Returns NTL_OK when len >= 20, NTL_ERR_LENGTH otherwise. */
typedef struct {
	uint32_t battery_id;       /* offset 0, u32le */
	uint16_t registry_version; /* offset 4, u16le */
	uint8_t b[NTL_NONCE_LEN];  /* offset 6 */
	uint16_t length;           /* offset 18, u16le */
} ntl_data_header_t;
int ntl_data_header_decode(const uint8_t *buf, size_t len,
			   ntl_data_header_t *out);
/* REQ-M-21 step 1 / REQ-M-42: the total length is 36 + n for the n of offset
 * 18. NTL_ERR_LENGTH when the octets do not add up. */
int ntl_data_length_check(const uint8_t *buf, size_t len,
			  ntl_data_header_t *out);
/* The opened message, in place: checks len == 36 + n (NTL_ERR_LENGTH), then
 * the tag with key K_BW, the B of offset 6 and the AAD of ntl_data_aad() built
 * from the header and wired_id, w. Returns NTL_OK or NTL_OUTCOME_BAD_TAG.
 * *payload_len receives n. The plaintext replaces the ciphertext at offset 20
 * (msg + 20, the one buffer of the session). */
int ntl_data_open(const uint8_t k_bw[16], uint32_t wired_id,
		  const uint8_t w[NTL_CHALLENGE_LEN], uint8_t *msg, size_t len,
		  ntl_data_header_t *hdr, size_t *payload_len);

/* ---- the ACK of the data message (DEF-M-5, REQ-M-32): 18 octets ---------- */
/* AAD = 0x02 || u32le(wiredId) || W(8) || SHA-256(data) || messageNumber(2)
 *                                                                    47 octets */
int ntl_ack_aad(uint32_t wired_id, const uint8_t w[NTL_CHALLENGE_LEN],
		const uint8_t payload_hash[NTL_SHA256_LEN],
		uint16_t message_number, uint8_t out[47]);
/* 18 octets: messageNumber(2) || tag(16); key K_WB, nonce B, empty plaintext. */
int ntl_ack_seal(const uint8_t k_wb[16], const uint8_t b[NTL_NONCE_LEN],
		 uint32_t wired_id, const uint8_t w[NTL_CHALLENGE_LEN],
		 const uint8_t payload_hash[NTL_SHA256_LEN],
		 uint16_t message_number, uint8_t out[NTL_ACK_LEN]);
/* NTL_ERR_LENGTH unless len == 18; the tag under K_WB with the B, the W, the
 * payload hash and the message number of the message (REQ-M-34); NTL_OK or
 * NTL_OUTCOME_BAD_TAG. *message_number (may be NULL) is the number of offset 0
 * when the tag verifies. */
int ntl_ack_open(const uint8_t k_wb[16], const uint8_t b[NTL_NONCE_LEN],
		 uint32_t wired_id, const uint8_t w[NTL_CHALLENGE_LEN],
		 const uint8_t payload_hash[NTL_SHA256_LEN],
		 const uint8_t *buf, size_t len, uint16_t *message_number);

/* ---- the fetched data (DEF-M-8, REQ-M-53): 30 + n octets ----------------- */
/* AAD = 0x03 || u32le(wiredId) || u32le(batteryId) || B(12) ||
 *       messageNumber(2) || length(2)                                25 octets */
int ntl_fetched_aad(uint32_t wired_id, uint32_t battery_id,
		    const uint8_t b[NTL_NONCE_LEN], uint16_t message_number,
		    uint16_t length, uint8_t out[25]);
/* out: N(12) || length(2) || ciphertext(n) || tag(16), 30 + n octets; n may
 * be 0 (not ready, REQ-M-54). Key K_WB, nonce N, AAD of ntl_fetched_aad(). */
int ntl_fetched_seal(const uint8_t k_wb[16], const uint8_t nn[NTL_NONCE_LEN],
		     uint32_t wired_id, uint32_t battery_id,
		     const uint8_t b[NTL_NONCE_LEN], uint16_t message_number,
		     const uint8_t *payload, size_t n, uint8_t *out,
		     size_t out_size);
/* The header of a fetched-data message (DEF-M-8): as soon as 14 octets exist. */
typedef struct {
	uint8_t nn[NTL_NONCE_LEN]; /* offset 0 */
	uint16_t length;           /* offset 12, u16le */
} ntl_fetched_header_t;
int ntl_fetched_header_decode(const uint8_t *buf, size_t len,
			      ntl_fetched_header_t *out);
/* REQ-M-55: the whole message must be 30 + n octets. */
int ntl_fetched_length_check(const uint8_t *buf, size_t len,
			     ntl_fetched_header_t *out);
/* Checks len == 30 + n (NTL_ERR_LENGTH), then the tag with key K_WB, the N of
 * offset 0 and the AAD of ntl_fetched_aad() built from the B of the exchange,
 * the message number of the ACK and the length. NTL_OK or NTL_OUTCOME_BAD_TAG.
 * In place: the plaintext replaces the ciphertext at offset 14. */
int ntl_fetched_open(const uint8_t k_wb[16], uint32_t wired_id,
		     uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		     uint16_t message_number, uint8_t *msg, size_t len,
		     ntl_fetched_header_t *hdr, size_t *payload_len);

/* ---- the last ACK (DEF-M-9, REQ-M-59): 16 octets ------------------------- */
/* AAD = 0x05 || u32le(batteryId) || B(12) || SHA-256(fetched data)  49 octets */
int ntl_ack8_aad(uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		 const uint8_t fetched_hash[NTL_SHA256_LEN], uint8_t out[49]);
int ntl_ack8_seal(const uint8_t k_bw[16], const uint8_t nn[NTL_NONCE_LEN],
		  uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		  const uint8_t fetched_hash[NTL_SHA256_LEN],
		  uint8_t out[NTL_ACK8_LEN]);
/* NTL_ERR_LENGTH unless len == 16; the tag under K_BW with the N of the
 * fetched data, the B of the exchange and the hash of the fetched payload. */
int ntl_ack8_open(const uint8_t k_bw[16], const uint8_t nn[NTL_NONCE_LEN],
		  uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		  const uint8_t fetched_hash[NTL_SHA256_LEN],
		  const uint8_t *buf, size_t len);

/* ---- the ACK without a download (DEF-M-10, REQ-M-65): 28 octets -------- */
/* AAD = 0x06 || u32le(batteryId) || B(12) || messageNumber(2)     19 octets */
int ntl_held_aad(uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		 uint16_t message_number, uint8_t out[NTL_HELD_AAD_LEN]);
/* 28 octets: H(12) || tag(16); key K_BW, nonce H, empty plaintext. The H is
 * the new random value of REQ-N-17, never the B of the exchange. */
int ntl_held_seal(const uint8_t k_bw[16], const uint8_t h[NTL_NONCE_LEN],
		  uint32_t battery_id, const uint8_t b[NTL_NONCE_LEN],
		  uint16_t message_number, uint8_t out[NTL_HELD_LEN]);
/* NTL_ERR_LENGTH unless len == 28; the tag under K_BW with the received H,
 * the B of the exchange and the message number of the ACK (REQ-M-66). */
int ntl_held_open(const uint8_t k_bw[16], uint32_t battery_id,
		  const uint8_t b[NTL_NONCE_LEN], uint16_t message_number,
		  const uint8_t *buf, size_t len);

/* ---- pieces (REQ-B-3, REQ-M-46, REQ-M-55) -------------------------------- */
/* The number of pieces of a message of `len` octets with the largest piece
 * `max_piece` (1..max_piece). 0 for a zero-length message. */
size_t ntl_pieces_count(size_t len, size_t max_piece);
/* The offset and length of piece `index` of a message of `len` octets. */
int ntl_piece_at(size_t len, size_t max_piece, size_t index, size_t *offset,
		 size_t *piece_len);

#endif /* NTL_CODEC_H */
