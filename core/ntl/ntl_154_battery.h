/*
 * NTL protocol core — the battery device's IEEE 802.15.4 binding layer
 * (spec 1.0.0, ieee802154.md §9.5, §9.7, §9.8; REQ-I-14, REQ-I-15, REQ-I-16).
 *
 * Pure C: no Zephyr type, no radio API, no I/O. This is the part of
 * app_battery154.c that needs no radio: the checks of §9.7 (through
 * ntl_frame154_battery_check), the binding's own exchange record (REQ-I-14:
 * ExchangeOpened(peer) at once, peer = the source address of the broadcast),
 * the pair of the last broadcast frame it accepted (REQ-I-16), the sequence
 * numbers and the frames the core asks for.
 */
#ifndef NTL_154_BATTERY_H
#define NTL_154_BATTERY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_binding.h"
#include "ntl_frame154.h"
#include "ntl_registry.h"
#include "ntl_session.h"

/* ---- what the adapter has to do (REQ-BC-2 item 2) ----------------------- */
typedef enum {
	NTL_154_BOP_SEND = 0,     /* one unicast frame (op->data, op->len) */
	NTL_154_BOP_TIMER_START,  /* code = ntl_battery_timer_t, arg = ms */
	NTL_154_BOP_TIMER_CANCEL, /* code = ntl_battery_timer_t */
} ntl_154_bop_t;

#define NTL_154_BF_MAX 127u
#define NTL_154_BOP_MAX 8u

typedef struct {
	uint8_t op;         /* ntl_154_bop_t */
	uint8_t frame_type; /* the frame-type octet of a SEND (DEF-I-2) */
	uint8_t code;       /* the timer of TIMER_START / TIMER_CANCEL */
	uint8_t len;        /* the frame length including the FCS */
	uint32_t arg;       /* ms */
	uint8_t data[NTL_154_BF_MAX];
} ntl_154_bop_entry_t;

typedef struct {
	ntl_154_bop_entry_t op[NTL_154_BOP_MAX];
	size_t count;
} ntl_154_bops_t;

/* ---- the result of one transmission (REQ-I-5, REQ-BC-2, REQ-S-6) --------- */
typedef enum {
	NTL_154_TX_ACKED = 0, /* the frame was sent and its MAC acknowledgement
			       * was received (or none was requested) */
	NTL_154_TX_NO_ACK,    /* macMaxFrameRetries used up: issued, no ACK */
	NTL_154_TX_REFUSED,   /* the radio refused the frame: not issued */
} ntl_154_tx_t;

/* ---- the events of the binding, for the console -------------------------- */
typedef enum {
	NTL_154_BEV_VERDICT = 0,  /* code = ntl_verdict_t (REQ-M-7, REQ-M-8) */
	NTL_154_BEV_DATA_WRITTEN, /* len = the data message length */
	NTL_154_BEV_DROPPED,      /* code = ntl_154_drop_t */
	NTL_154_BEV_OUTCOME,      /* code = the outcome (REQ-S-10) */
	NTL_154_BEV_OPENED,       /* peer = the source address of the broadcast */
	NTL_154_BEV_CLOSED,       /* the exchange ended (local) */
	NTL_154_BEV_DATA_ACKED,   /* a data piece's MAC acknowledgement */
	NTL_154_BEV_FETCH_RECV,   /* len = octets received of a fetched-data frame */
} ntl_154_bev_t;

typedef struct {
	ntl_154_bev_t type;
	uint8_t peer[NTL_154_ADDR_LEN];
	uint32_t code;
	size_t len;
} ntl_154_battery_ev_t;

typedef void (*ntl_154_battery_ev_fn)(void *ctx, const ntl_154_battery_ev_t *ev);

/* ---- the binding's state (REQ-BC-4) -------------------------------------- */
typedef struct {
	ntl_battery_t *core;
	uint16_t pan_id;
	uint8_t own[NTL_154_ADDR_LEN];

	bool open;                     /* an exchange is open (REQ-I-14) */
	uint8_t peer[NTL_154_ADDR_LEN]; /* the peer's extended address */
	ntl_154_pair_t pair;           /* the last broadcast frame accepted */
	ntl_154_pair_t pair_xchg;      /* REQ-I-15: the last frame accepted from the
					* peer in this exchange; forgotten when
					* the exchange closes (REQ-I-16) */
	ntl_154_counters_t c;          /* §9.7 frame counters */
	uint32_t late_confirm;         /* REQ-S-11 (the confirms of the radio) */
	uint32_t ops_dropped;

	uint8_t seq;                   /* REQ-I-16: the next sequence number */

	ntl_154_battery_ev_fn ev;
	void *ev_ctx;
} ntl_154_battery_t;

/* Starts the binding: no exchange open, no broadcast pair held (volatile,
 * REQ-I-16). `first_seq` is the random draw of REQ-I-16, made by the adapter. */
void ntl_154_battery_init(ntl_154_battery_t *b, ntl_battery_t *core,
			  uint16_t pan_id, const uint8_t own[NTL_154_ADDR_LEN],
			  uint8_t first_seq, ntl_154_battery_ev_fn ev, void *ctx);

/* One frame the radio received, PSDU with its FCS. Runs the checks of §9.7 in
 * order and feeds the core. Returns NTL_154_OK when the frame reached the
 * core, else the reason it was dropped (already counted). */
ntl_154_drop_t ntl_154_battery_on_frame(ntl_154_battery_t *b,
					const uint8_t *frame, size_t len,
					int8_t rssi, ntl_154_bops_t *ops);

/* The transmission confirm of a frame this binding sent. */
void ntl_154_battery_on_confirm(ntl_154_battery_t *b, uint8_t frame_type,
				ntl_154_tx_t result, ntl_154_bops_t *ops);

/* The radio could not receive or transmit (a radio error): REQ-S-4 `any
 * state` row, outcome RADIO. */
void ntl_154_battery_on_radio_unavailable(ntl_154_battery_t *b,
					  ntl_154_bops_t *ops);

/* TimerFired(timer): ntl_battery_timer_t. */
void ntl_154_battery_on_timer(ntl_154_battery_t *b, uint8_t timer,
			      ntl_154_bops_t *ops);

/* True while the receiver is to be on: in an exchange always; in LISTENING
 * only inside the windows of the listening policy (the adapter runs those). */
bool ntl_154_battery_open(const ntl_154_battery_t *b);

#endif /* NTL_154_BATTERY_H */
