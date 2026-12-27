/*
 * NTL protocol core — the IEEE 802.15.4 binding's frame codec and its
 * receive checks (spec 1.0.0, ieee802154.md §9.2, §9.3, §9.6, §9.7).
 *
 * Pure C: no Zephyr type, no Zephyr radio header (the ESP32-C6 builds these
 * files too, and the conformance tests run without a radio). A frame is
 *   MHR || frame-type octet || NTL message || FCS
 * with the two layouts of DEF-I-1 (broadcast, 15-octet MHR; unicast, 21-octet
 * MHR). The binding's constant (REQ-I-9) is MAX_PIECE = 103 octets; the largest
 * payload is 65 535 octets (REQ-M-42), carried in pieces; struct ntl_binding of
 * this binding is ntl_frame154_binding().
 *
 * The checks before a frame reaches the core (REQ-BC-4) are pure functions of
 * the frame, the state of the role and its record: ntl_frame154_wired_check
 * (§9.6) and ntl_frame154_battery_check (§9.7). Each counts the drop in the
 * per-reason counters of ntl_154_counters_t (counts only, REQ-M-8).
 */
#ifndef NTL_FRAME154_H
#define NTL_FRAME154_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_binding.h"
#include "ntl_registry.h"
#include "ntl_types.h"

/* ---- DEF-I-2: the frame-type octets (1.0.0) ---------------------------- */
#define NTL_FT_154_BROADCAST       0x81u
#define NTL_FT_154_NONCE_MESSAGE   0x82u
#define NTL_FT_154_REQUEST         0x83u /* the read, 1 octet 0x01 */
#define NTL_FT_154_DATA_PIECE      0x84u
#define NTL_FT_154_ACK             0x85u
#define NTL_FT_154_FETCHED_PIECE   0x86u
#define NTL_FT_154_ACK8            0x87u
#define NTL_FT_154_REFUSAL         0x88u

/* ---- DEF-I-1: the two frame layouts ------------------------------------ */
#define NTL_154_FRAME_CONTROL_BROADCAST 0xD841u /* `41 D8` on the air */
#define NTL_154_FRAME_CONTROL_UNICAST   0xDC61u /* `61 DC` on the air */
#define NTL_154_MHR_BROADCAST 15u
#define NTL_154_MHR_UNICAST   21u
#define NTL_154_FCS_LEN       2u
#define NTL_154_ADDR_LEN      8u
#define NTL_154_MAX_PSDU      127u /* aMaxPHYPacketSize */
#define NTL_154_MSDU_MAX_BROADCAST 110u
#define NTL_154_MSDU_MAX_UNICAST   104u

/* ---- REQ-I-9: the constant of the binding -------------------------------- */
#define NTL_154_MAX_PIECE 103u /* the largest octets of a message or piece in one frame */

/* The struct ntl_binding of this binding (REQ-BC-6, REQ-BC-10: the request). */
struct ntl_binding ntl_frame154_binding(void);

/* ---- REQ-I-7: the frame check sequence ---------------------------------- */
/* The 16-bit CRC of the frame's MHR and MSDU: generator x^16 + x^12 + x^5 + 1,
 * initial value 0x0000, reflected bit order, no final complement
 * (CRC-16/KERMIT: the check value of "123456789" is 0x2189). The two FCS
 * octets travel least significant octet first; the CRC of a frame that
 * includes its own FCS is 0x0000. */
uint16_t ntl_frame154_crc16(const uint8_t *buf, size_t len);
void ntl_frame154_fcs(const uint8_t *buf, size_t len, uint8_t out[2]);

/* ---- the frame ---------------------------------------------------------- */
typedef struct {
	bool broadcast;      /* frame control 0xD841 (else 0xDC61) */
	uint8_t seq;         /* Sequence Number (REQ-I-16) */
	uint16_t pan_id;     /* Destination PAN ID */
	uint8_t dst[NTL_154_ADDR_LEN]; /* extended address, or FF FF + 6 unused */
	uint8_t dst_len;     /* 2 (short broadcast address) or 8 (extended) */
	uint8_t src[NTL_154_ADDR_LEN]; /* Source address (extended) */
	uint8_t frame_type;  /* the frame-type octet (DEF-I-2) */
	const uint8_t *msg;  /* the NTL message (after the frame-type octet) */
	size_t msg_len;
	size_t msdu_len;     /* the frame-type octet plus the message */
	bool fcs_ok;
} ntl_frame154_frame_t;

/* Builds a unicast frame of `frame_type` with the message msg[0..msg_len):
 * MHR || frameType || message || FCS, total 24 + msg_len octets. NTL_OK,
 * NTL_ERR_PARAM, NTL_ERR_LENGTH when msg_len > NTL_154_MAX_PIECE or the
 * frame exceeds NTL_154_MAX_PSDU, NTL_ERR_NO_SPACE. */
int ntl_frame154_encode(uint8_t frame_type, const uint8_t dst[NTL_154_ADDR_LEN],
			const uint8_t src[NTL_154_ADDR_LEN], uint16_t pan_id,
			uint8_t seq, const uint8_t *msg, size_t msg_len,
			uint8_t *out, size_t out_size);
/* Builds the broadcast frame: MHR (15) || 0x81 || payload (24) || FCS = 42
 * octets, destination the short address 0xFFFF. */
int ntl_frame154_encode_broadcast(const uint8_t src[NTL_154_ADDR_LEN],
				  uint16_t pan_id, uint8_t seq,
				  const uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN],
				  uint8_t *out, size_t out_size);
/* Parses a frame of either layout. NTL_OK, or NTL_ERR_LENGTH / NTL_ERR_FORMAT
 * (a frame control word that is neither 0xD841 nor 0xDC61, an unknown frame
 * type octet, a length that does not match the layout). fcs_ok reports the FCS
 * check; a frame with fcs_ok == false is discarded by the radio (REQ-I-7). */
int ntl_frame154_decode(const uint8_t *buf, size_t len,
			ntl_frame154_frame_t *out);

/* ---- REQ-BC-4: the counters, per reason, counts only -------------------- */
typedef struct {
	uint32_t bad_length;      /* §9.6, §9.7 check 3 */
	uint32_t wrong_direction; /* §9.6 check 4: a frame of the other role */
	uint32_t unknown_type;    /* §9.6, §9.7 check 4: DEF-I-2 has no such value */
	uint32_t duplicate;       /* §9.6, §9.7 check 5 */
	uint32_t other_address;   /* §9.6, §9.7: not the peer's source address */
	uint32_t no_exchange;     /* §9.6: a data piece with no record */
	uint32_t restart_delay;   /* §9.6: a frame during the restart delay */
	uint32_t refused;         /* §9.6: a refusal (REQ-BC-7) */
	uint32_t wrong_state;     /* §9.7: a frame of a state that does not take it */
	uint32_t late_confirm;    /* §9.6, §9.7: a transmission confirm older than the state */
} ntl_154_counters_t;

/* The result of a check: NTL_154_OK (deliver the message to the core) or the
 * reason the frame is dropped. FCS and FILTER are the radio's checks and are
 * not counted; every other reason increments its counter. */
typedef enum {
	NTL_154_OK = 0,
	NTL_154_DROP_FCS,
	NTL_154_DROP_FILTER,
	NTL_154_DROP_BAD_LENGTH,
	NTL_154_DROP_WRONG_DIRECTION,
	NTL_154_DROP_UNKNOWN_TYPE,
	NTL_154_DROP_DUPLICATE,
	NTL_154_DROP_OTHER_ADDRESS,
	NTL_154_DROP_NO_EXCHANGE,
	NTL_154_DROP_RESTART_DELAY,
	NTL_154_DROP_REFUSED,
	NTL_154_DROP_WRONG_STATE,
} ntl_154_drop_t;

/* The (source address, sequence number) pair of the last frame accepted from
 * a source (REQ-I-15, REQ-I-16). */
typedef struct {
	bool has_pair;
	uint8_t src[NTL_154_ADDR_LEN];
	uint8_t seq;
} ntl_154_pair_t;

/* The wired device's record as the check of §9.6 sees it (REQ-I-11, REQ-I-12,
 * REQ-I-16). A closed record holds no pair. */
typedef struct {
	bool open;              /* an exchange record is open */
	uint8_t peer[NTL_154_ADDR_LEN]; /* the record's peer */
	bool restart_delay;     /* the broadcast restart delay is running */
	ntl_154_pair_t pair;    /* the last frame accepted from the peer */
} ntl_154_record_t;

/* §9.6: the checks before a frame reaches the wired device's core, in the
 * order of the table. `pan_id` and `own` are the application's parameters
 * (§9.4). The three kinds the wired device receives are the request (0x83,
 * the one octet 0x01), a data piece (0x84) and 0x87: the last ACK (16 octets)
 * or the ACK without a download (28 octets), told apart by the length
 * (REQ-M-66). */
ntl_154_drop_t ntl_frame154_wired_check(const ntl_frame154_frame_t *f,
					uint16_t pan_id,
					const uint8_t own[NTL_154_ADDR_LEN],
					const ntl_154_record_t *rec,
					ntl_154_counters_t *counters);

/* §9.7: the checks before a frame reaches the battery device's core, in the
 * order of the table. `listening`: the core is in LISTENING; `open`: an
 * exchange is open with `peer`; `bcast_pair` is the pair of the last broadcast
 * frame the battery accepted (REQ-I-16) and `xchg_pair` the pair of the last
 * frame accepted from the peer in this exchange (REQ-I-15): a broadcast frame
 * is compared with `bcast_pair`, a frame of an open exchange with `xchg_pair`. */
ntl_154_drop_t ntl_frame154_battery_check(const ntl_frame154_frame_t *f,
					  uint16_t pan_id,
					  const uint8_t own[NTL_154_ADDR_LEN],
					  bool listening, bool open,
					  const uint8_t peer[NTL_154_ADDR_LEN],
					  const ntl_154_pair_t *bcast_pair,
					  const ntl_154_pair_t *xchg_pair,
					  ntl_154_counters_t *counters);

/* The console names of the drop reasons of §9.6/§9.7 and of the refusals of
 * REQ-BC-7. */
const char *ntl_154_drop_name(ntl_154_drop_t d);
const char *ntl_154_refuse_name(uint32_t refuse);

#endif /* NTL_FRAME154_H */
