/*
 * NTL protocol core — the wired device's IEEE 802.15.4 binding layer
 * (spec 1.0.0, ieee802154.md §9.5, §9.6, §9.8; REQ-BC-2, REQ-BC-4, REQ-I-11 …
 * REQ-I-16).
 *
 * Pure C: no Zephyr type, no radio API, no I/O. This is the part of
 * app_wired154.c that needs no radio: the checks of §9.6 (through
 * ntl_frame154_wired_check), the exchange record, the pair of the duplicate
 * check, the counters, the sequence numbers (REQ-I-16) and the frames the core
 * asks for. The adapter (app_wired154.c) does the radio work: it hands the
 * received PSDU to ntl_154_wired_on_frame(), executes the operations the
 * module returns and reports the transmission confirm of every frame it sent.
 *
 * An "operation" is one step the adapter has to carry out; the frames of the
 * SEND operations are already built (MHR || frame-type octet || message ||
 * FCS) with the next sequence number.
 */
#ifndef NTL_154_WIRED_H
#define NTL_154_WIRED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_binding.h"
#include "ntl_frame154.h"
#include "ntl_registry.h"
#include "ntl_session.h"

/* ---- what the adapter has to do (REQ-BC-2 item 2) ----------------------- */
typedef enum {
	NTL_154_WOP_SEND = 0,        /* one unicast frame (op->data, op->len) */
	NTL_154_WOP_STOP_BROADCAST,  /* REQ-I-11: no broadcast while open */
	NTL_154_WOP_BROADCAST_IN,    /* broadcast resumes after arg ms */
	NTL_154_WOP_TIMER_START,     /* code = ntl_wired_timer_t, arg = ms */
	NTL_154_WOP_TIMER_CANCEL,    /* code = ntl_wired_timer_t */
	NTL_154_WOP_CLOSE,           /* the core closed its exchange (local) */
	NTL_154_WOP_DELIVER,         /* REQ-A-12: the payload to the application */
	NTL_154_WOP_DELIVERY,        /* REQ-A-27: (battery_id, message number, delivered) */
} ntl_154_wop_t;

#define NTL_154_WF_MAX 127u /* aMaxPHYPacketSize, FCS included */
#define NTL_154_WOP_MAX 8u

typedef struct {
	uint8_t op;         /* ntl_154_wop_t */
	uint8_t frame_type; /* the frame-type octet of a SEND (DEF-I-2) */
	uint8_t code;       /* the timer of TIMER_START / TIMER_CANCEL */
	uint8_t len;        /* SEND: frame length incl. FCS */
	uint32_t arg;       /* ms, or the sender ID of DELIVER, or the battery ID of DELIVERY */
	uint32_t length;    /* NTL_154_WOP_DELIVER: the payload length */
	uint16_t number;    /* NTL_154_WOP_DELIVERY: the message number */
	bool delivered;     /* NTL_154_WOP_DELIVERY */
	uint16_t registry_version; /* NTL_154_WOP_DELIVER */
	uint8_t data[NTL_154_WF_MAX];
} ntl_154_wop_entry_t;

typedef struct {
	ntl_154_wop_entry_t op[NTL_154_WOP_MAX];
	size_t count;
} ntl_154_wops_t;

/* ---- the events of the binding, for the console -------------------------- */
typedef enum {
	NTL_154_WEV_OPENED = 0,    /* the record opened: peer */
	NTL_154_WEV_NONCE_ISSUED,  /* W */
	NTL_154_WEV_REFUSED,       /* code = ntl_refuse_t, count */
	NTL_154_WEV_DELIVERED,     /* id = sender, len = payload length */
	NTL_154_WEV_DELIVERY,      /* id = battery, count = message number, code = delivered */
	NTL_154_WEV_CLOSED,        /* code = ntl_154_close_t */
	NTL_154_WEV_DROPPED,       /* code = ntl_154_drop_t, peer */
	NTL_154_WEV_ACK_LOST,      /* the ACK frame's retries used up */
	NTL_154_WEV_FETCH_LOST,    /* a fetched-data frame lost */
	NTL_154_WEV_FRAME_LOST,    /* nonce message or last ACK lost */
	NTL_154_WEV_LATE_CONFIRM,  /* a confirm older than the state (REQ-S-11) */
} ntl_154_wev_t;

typedef enum {
	NTL_154_CLOSE_ACK = 0,    /* REQ-I-11 (b): the ACK (or the last ACK) acknowledged */
	NTL_154_CLOSE_REFUSAL,    /* REQ-I-11 (b): the refusal byte's confirm */
	NTL_154_CLOSE_IDLE,       /* REQ-S-3: the idle timer */
	NTL_154_CLOSE_SETUP,      /* REQ-S-3: the setup timer */
	NTL_154_CLOSE_LAST_ACK,   /* REQ-I-11 (b): the last ACK frame received */
} ntl_154_close_t;

typedef struct {
	ntl_154_wev_t type;
	uint8_t peer[NTL_154_ADDR_LEN];
	uint32_t id;
	uint32_t code;
	uint32_t count;
	uint8_t w[NTL_CHALLENGE_LEN];
	size_t len;
} ntl_154_wired_ev_t;

typedef void (*ntl_154_wired_ev_fn)(void *ctx, const ntl_154_wired_ev_t *ev);

/* ---- the binding's state (REQ-BC-4) -------------------------------------- */
typedef struct {
	ntl_wired_t *core;          /* the wired core (ntl_wired_session.c) */
	uint16_t pan_id;            /* §9.4 */
	uint8_t own[NTL_154_ADDR_LEN]; /* own extended address, transmission order */

	ntl_154_record_t rec;       /* §9.6: record, peer, restart delay, pair */
	ntl_154_counters_t c;       /* §9.6 counters, per reason, counts only */
	uint32_t ack_lost;          /* ACK frame: MAC retries used up */
	uint32_t fetch_lost;        /* a fetched-data frame lost */
	uint32_t frame_lost;        /* nonce message or last ACK lost */
	uint32_t late_confirm;      /* REQ-S-11 */
	uint32_t bcast_failed;      /* broadcast transmission failed */
	uint32_t ops_dropped;       /* an operation list overflowed */

	uint8_t seq;                /* REQ-I-16: the next sequence number */
	uint8_t peer_id[NTL_PEER_LEN]; /* the core's opaque peer identity (REQ-BC-9) */
	uint8_t peer_id_len;
	bool broadcasting;          /* the broadcast period is running */
	int pending_close;          /* ntl_154_close_t of a close in progress */

	ntl_154_wired_ev_fn ev;
	void *ev_ctx;
} ntl_154_wired_t;

/* Starts the binding: the record closed, no delay, no pair. `first_seq` is
 * the random draw of REQ-I-16, made by the adapter. */
void ntl_154_wired_init(ntl_154_wired_t *b, ntl_wired_t *core, uint16_t pan_id,
			const uint8_t own[NTL_154_ADDR_LEN], uint8_t first_seq,
			ntl_154_wired_ev_fn ev, void *ctx);

/* One frame the radio received, PSDU with its FCS. Runs the checks of §9.6 in
 * order and feeds the core; returns NTL_154_OK when the frame reached the
 * core, else the reason it was dropped (already counted). */
ntl_154_drop_t ntl_154_wired_on_frame(ntl_154_wired_t *b, const uint8_t *frame,
				      size_t len, ntl_154_wops_t *ops);

/* The transmission confirm of a frame this binding sent: acked = the MAC
 * acknowledgement was received (REQ-I-11, §9.6 confirm rows, REQ-S-11). */
void ntl_154_wired_on_confirm(ntl_154_wired_t *b, uint8_t frame_type,
			      bool acked, ntl_154_wops_t *ops);

/* TimerFired(timer): NTL_WTIMER_SETUP or NTL_WTIMER_IDLE. */
void ntl_154_wired_on_timer(ntl_154_wired_t *b, uint8_t timer,
			    ntl_154_wops_t *ops);

/* The broadcast restart delay has elapsed (or the device starts): the
 * broadcast period runs and the core is told BroadcastStarted. */
void ntl_154_wired_on_broadcast_start(ntl_154_wired_t *b, ntl_154_wops_t *ops);

/* Builds the broadcast frame (type 0x81, 42 octets incl. FCS) with the next
 * sequence number. out_size >= 127. */
int ntl_154_wired_broadcast_frame(ntl_154_wired_t *b,
				  const uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN],
				  uint8_t *out, size_t out_size, size_t *len);

/* The result of a broadcast transmission (no MAC acknowledgement is
 * requested): a failure is counted, no retry before the next period. */
void ntl_154_wired_broadcast_result(ntl_154_wired_t *b, bool ok);

/* True while one broadcast frame per broadcastPeriodMs is to be sent. */
bool ntl_154_wired_broadcasting(const ntl_154_wired_t *b);

#endif /* NTL_154_WIRED_H */
