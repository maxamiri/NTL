/*
 * NTL protocol core — common types, constants and outcome values.
 *
 * Spec: `spec/` 1.0.0. Pure C: no Zephyr type and no radio API
 * (doc/implementing.md §1, §2; protocol.md §1.7, DEF-15).
 *
 * Return value convention: functions return NTL_OK (0) on success, an outcome
 * value of state.md §6.3 (NTL_OUTCOME_* where the spec names one), or a
 * negative NTL_ERR_* code for conditions that are not outcomes of the protocol
 * (bad arguments).
 */

#ifndef NTL_TYPES_H
#define NTL_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- the constants of the protocol (state.md §6.4, REQ-K-1) ------------- */
#define NTL_PROTOCOL_VERSION               0x01u /* DEF-14, REQ-B-4 */
#define NTL_MAX_SESSIONS                   1u    /* REQ-B-7 */
#define NTL_MAX_NONCE_ISSUES_PER_EXCHANGE  1u    /* REQ-N-13, REQ-K-9 */
#define NTL_CHALLENGE_LEN                  8u    /* W, DEF-N-2 */
#define NTL_NONCE_LEN                      12u   /* B, N, DEF-N-1 */
#define NTL_DATA_OVERHEAD                  36u   /* DEF-M-4, REQ-M-42 */
#define NTL_FETCH_OVERHEAD                 30u   /* DEF-M-8 */
#define NTL_MAX_APP_MESSAGE_NUMBER         65534u /* DEF-16 */
#define NTL_REGISTRY_UPDATE_MESSAGE_NUMBER 65535u /* DEF-16, DEF-17 */

/* The largest payload of the push and of the fetch (REQ-M-42). A build option:
 * 65 535 (the value of the 2-octet length field) unless the build sets another
 * value. The message buffers of the two roles are sized from it. */
#ifndef NTL_MAX_PAYLOAD
#define NTL_MAX_PAYLOAD                    65535u
#endif

/* ---- message sizes (DEF-7, messages.md §3) ------------------------------ */
#define NTL_BROADCAST_PAYLOAD_LEN   24u
#define NTL_BROADCAST_RECORD_LEN    16u
#define NTL_MAC8_LEN                8u
#define NTL_NONCE_MESSAGE_LEN       21u  /* DEF-M-2 */
#define NTL_NONCE_CODE_INPUT_LEN    14u  /* REQ-M-41 */
#define NTL_NONCE_CODE_HEAD_LEN     13u  /* the first 13 octets of the message */
#define NTL_ACK_LEN                 18u  /* DEF-M-5 */
#define NTL_ACK8_LEN                16u  /* DEF-M-9 */
#define NTL_HELD_LEN                28u  /* DEF-M-10: H(12) || tag(16) */
#define NTL_HELD_AAD_LEN            19u  /* REQ-C-7: ACK (9) */
#define NTL_TAG_LEN                 16u
#define NTL_KEY_LEN                 16u
#define NTL_SHA256_LEN              32u
#define NTL_CMAC_LEN                16u
#define NTL_SIG_LEN                 64u  /* ECDSA r || s, REQ-C-13 */
#define NTL_REFUSAL_LEN             1u   /* DEF-M-6 */
#define NTL_READ_REQUEST_LEN        1u   /* DEF-M-7: the 802.15.4 read */
#define NTL_READ_REQUEST_OCTET      0x01u

/* The largest octets of the two messages in pieces. */
#define NTL_DATA_MESSAGE_MAX        (NTL_DATA_OVERHEAD + NTL_MAX_PAYLOAD)
#define NTL_FETCH_MESSAGE_MAX       (NTL_FETCH_OVERHEAD + NTL_MAX_PAYLOAD)

/* ---- the message type octets of the associated data (§1.4, REQ-C-7) ----- */
#define NTL_MESSAGE_TYPE_DATA        0x01u
#define NTL_MESSAGE_TYPE_ACK         0x02u
#define NTL_MESSAGE_TYPE_FETCHED     0x03u
#define NTL_MESSAGE_TYPE_NONCE_CODE  0x04u /* the code input of the nonce message */
#define NTL_MESSAGE_TYPE_ACK8        0x05u
#define NTL_MESSAGE_TYPE_HELD        0x06u /* the ACK without a download, DEF-M-10 */

/* ---- the values of the refusal byte (REQ-M-38, §3.8) -------------------- */
#define NTL_REFUSAL_BAD_TAG          0x01u
#define NTL_REFUSAL_UNKNOWN_DEVICE   0x02u
#define NTL_REFUSAL_BAD_STATE        0x03u

/* ---- DEF-5: the bounds of the position input (REQ-A-20) ----------------- */
#define NTL_LATITUDE_E4_MIN         (-900000)
#define NTL_LATITUDE_E4_MAX         900000
#define NTL_LONGITUDE_E4_MIN        (-1800000)
#define NTL_LONGITUDE_E4_MAX        1800000

/* ---- outcome values (state.md §6.3, REQ-S-8, REQ-A-10) ------------------ */
/* 0x05 is reserved and is not produced. The values are the wire-level identities of §6.3 and MUST NOT be
 * renumbered. */
enum ntl_outcome {
	NTL_OUTCOME_OK                  = 0x00,
	NTL_OUTCOME_BAD_TAG             = 0x01,
	NTL_OUTCOME_UNKNOWN_DEVICE      = 0x02,
	NTL_OUTCOME_BAD_STATE           = 0x03,
	NTL_OUTCOME_BAD_NONCE           = 0x04,
	NTL_OUTCOME_UNSUPPORTED_VERSION = 0x06,
	NTL_OUTCOME_NOT_READY           = 0x07,
	NTL_OUTCOME_TIMEOUT             = 0x0100,
	NTL_OUTCOME_DISCONNECTED        = 0x0101,
	NTL_OUTCOME_CANCELLED           = 0x0102,
	NTL_OUTCOME_RADIO               = 0x0103,
	NTL_OUTCOME_PROTOCOL            = 0x0104,
};

/* ---- the refusal byte (§3.8) as the battery device's outcome (REQ-M-39) -- */
/* 0x01 -> BAD_TAG, 0x02 -> UNKNOWN_DEVICE, 0x03 -> BAD_STATE; 0x00 or any
 * other value -> PROTOCOL. */
int ntl_refusal_outcome(uint8_t value);

/* ---- core return codes that are not outcomes ---------------------------- */
#define NTL_OK                     0
#define NTL_ERR_PARAM              (-1)  /* NULL or unusable argument */
#define NTL_ERR_LENGTH             (-2)  /* length of a field is wrong */
#define NTL_ERR_FORMAT             (-3)  /* value out of its allowed set */
#define NTL_ERR_CRYPTO             (-4)  /* a primitive returned an error */
#define NTL_ERR_ALL_ZERO           (-5)  /* Z is all-zero (REQ-C-2) */
#define NTL_ERR_NO_SPACE           (-6)  /* output buffer too small */
#define NTL_ERR_BAD_LENGTH         (-7)  /* REQ-M-3 verdict BAD_LENGTH */
#define NTL_ERR_NOT_FOUND          (-8)  /* registry lookup: absent or other role */
#define NTL_ERR_STATE              (-9)  /* the API used in a state that does not allow it */
#define NTL_ERR_VERIFY             (-10) /* a signature does not verify */

/* ---- broadcast verdicts (REQ-M-8, §3.2) ---------------------------------- */
typedef enum {
	NTL_VERDICT_ACCEPT = 0,
	NTL_VERDICT_BAD_LENGTH,
	NTL_VERDICT_UNKNOWN_DEVICE,
	NTL_VERDICT_BAD_MAC,
} ntl_verdict_t;

/* ---- the 16-octet location record (DEF-M-1 offsets 0..15) ---------------- */
/* The time is the wired device's clock (DEF-4, u32). */
typedef struct {
	uint32_t device_id;    /* u32le, DEF-3 */
	uint32_t time;         /* u32le, DEF-4 */
	int32_t latitude_e4;   /* i32le, DEF-5 */
	int32_t longitude_e4;  /* i32le, DEF-5 */
} ntl_record_t;

/* ---- the platform's cryptographic random generator (REQ-C-12) ------------ */
/* `int ntl_random(uint8_t *out, size_t len)`: the platform fills `len` octets
 * from its cryptographic random generator and returns 0; any other value is a
 * failure. The core never uses a fixed or a partly filled value: a non-zero
 * return and an all-zero value (W, B, N) are both failures of the generator.
 * The tests inject their values through the configuration's callback. */
int ntl_random(uint8_t *out, size_t len);

#endif /* NTL_TYPES_H */
