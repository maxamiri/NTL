/*
 * Host harness of the IEEE 802.15.4 binding layer, spec 1.0.0: the two
 * modules (src/ntl/ntl_154_wired.c, src/ntl/ntl_154_battery.c) with the real
 * cores (ntl_wired_session.c, ntl_battery_session.c), a fake air and the
 * deterministic stand-ins of the crypto (fake_crypto.c).
 *
 * One "step" feeds one PSDU to one module and returns its operations; the
 * frames the operations sent are kept (w_frames / b_frames) for the test to
 * deliver, and a confirm is fed back with ntl_154_*_on_confirm().
 *
 * The harness holds ONE air154_t (static: two session buffers of
 * NTL_DATA_OVERHEAD + NTL_MAX_PAYLOAD octets each); air154_init() returns it.
 */
#ifndef AIR154_H
#define AIR154_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_154_battery.h"
#include "ntl_154_wired.h"
#include "ntl_binding.h"
#include "ntl_frame154.h"
#include "ntl_registry.h"
#include "ntl_session.h"
#include "ntl_store.h"

#define AIR154_PAN 0x4E54u
#define AIR154_MAX_FRAMES 8
#define AIR154_MAX_EVENTS 64

/* the demo values of spec conformance.md §2.1 / ntl-vectors.json (device
 * 101 wired, 202 battery, the time and the position of the broadcast) */
#define AIR154_TIME 1767225600u
#define AIR154_LAT_E4 (-393176)
#define AIR154_LON_E4 173840

typedef struct {
	uint8_t wired[8];
	uint8_t battery[8];
	uint8_t other[8];

	/* the registry buffer and the file of each session (134 octets + room
	 * for a signed change, REQ-R-18) */
	uint8_t w_reg[256];
	uint8_t b_reg[256];

	ntl_wired_t w;
	ntl_battery_t b;
	ntl_154_wired_t wb;
	ntl_154_battery_t bb;

	ntl_154_wops_t wops;
	ntl_154_bops_t bops;

	/* the store of both roles (ntl_store.h): the registry file, the
	 * platform key, the kept changes */
	uint8_t store_reg[256];
	size_t store_reg_len;
	uint8_t store_changes[2048];
	size_t store_changes_len;
	uint8_t store_pkey[NTL_REGISTRY_KEY_LEN];
	bool store_pkey_set;
	uint32_t store_commits;

	/* the wired device's clock (REQ-A-1) */
	uint32_t time_now;

	/* what the modules asked for */
	uint32_t w_timer_ms[2];
	uint32_t w_timer_starts[2];
	uint32_t w_timer_cancels[2];
	uint32_t w_restart_ms;
	uint32_t w_restart_starts;
	uint32_t b_timer_ms[NTL_BTIMER_COUNT];
	uint32_t b_timer_starts[NTL_BTIMER_COUNT];
	uint32_t b_timer_cancels[NTL_BTIMER_COUNT];
	uint32_t b_cooldown_ms;

	/* the frames the operations of the last step sent */
	uint8_t w_frames[AIR154_MAX_FRAMES][NTL_154_WF_MAX];
	uint8_t w_ft[AIR154_MAX_FRAMES];
	size_t w_len[AIR154_MAX_FRAMES];
	int w_n;
	uint8_t b_frames[AIR154_MAX_FRAMES][NTL_154_BF_MAX];
	uint8_t b_ft[AIR154_MAX_FRAMES];
	size_t b_len[AIR154_MAX_FRAMES];
	int b_n;

	/* the payload the wired core delivered to the application (REQ-A-12)
	 * and the delivery reports (REQ-A-27) */
	bool w_delivered;
	uint32_t w_sender;
	uint16_t w_regver;
	size_t w_delivered_len;
	int w_delivery_calls;
	uint32_t w_dlv_battery;
	uint16_t w_dlv_number;
	bool w_dlv_ok;
	bool w_dlv_called;

	/* the battery's handlers (REQ-A-22, REQ-A-26) */
	int b_bcast_calls;
	uint32_t b_bcast_time;
	int32_t b_bcast_lat;
	int32_t b_bcast_lon;
	int b_fetch_calls;
	uint32_t b_fetch_outcome;
	uint16_t b_fetch_number;
	size_t b_fetch_len;

	/* REQ-A-25: the number the application received last (a fetch reported
	 * with OK); it says no to exactly that one (REQ-M-65) */
	uint16_t b_last_fetch_ok;
	int b_wants_calls;
	uint16_t b_wants_number;

	/* the console events, one short string each; the per-piece events of a
	 * large message are counted, not logged (a 65 535-octet message has
	 * 637 pieces) */
	char wev[AIR154_MAX_EVENTS][64];
	int nwev;
	char bev[AIR154_MAX_EVENTS][64];
	int nbev;
	int b_data_written; /* NTL_154_BEV_DATA_WRITTEN events */
	int b_fetch_recv;   /* NTL_154_BEV_FETCH_RECV events */
} air154_t;

/* The one air: the registry (the demo registry of conformance.md §3, version 5
 * and the 1.0.0 keys of §2.1), an empty store holding it, the addresses and
 * the two first sequence numbers (REQ-I-16). */
air154_t *air154_init(uint8_t w_first_seq, uint8_t b_first_seq);

/* the wired device's clock (REQ-A-1) */
void air154_set_time(air154_t *a, uint32_t t);

/* the 24-octet broadcast payload of the wired device at this moment, built by
 * the wired session (ntl_wired_broadcast_payload, REQ-M-1, REQ-A-1) */
bool air154_make_payload(air154_t *a, uint8_t out[NTL_BROADCAST_PAYLOAD_LEN]);

/* one received PSDU (with its FCS) to the module */
ntl_154_drop_t air154_wired_frame(air154_t *a, const uint8_t *frame,
				  size_t len);
ntl_154_drop_t air154_battery_frame(air154_t *a, const uint8_t *frame,
				    size_t len, int8_t rssi);
/* the wireless: the same PSDU to the other device */
ntl_154_drop_t air154_wired_to_battery(air154_t *a, int idx, int8_t rssi);
ntl_154_drop_t air154_battery_to_wired(air154_t *a, int idx);

/* the confirm of the frame of the last step (index) */
void air154_wired_confirm(air154_t *a, int idx, bool acked);
void air154_battery_confirm(air154_t *a, int idx, ntl_154_tx_t result);
/* the confirm of a frame of the given type (a late one, or one the battery did
 * not send last) */
void air154_battery_confirm_type(air154_t *a, uint8_t frame_type,
				 ntl_154_tx_t result);
void air154_wired_confirm_type(air154_t *a, uint8_t frame_type, bool acked);

/* the broadcast frame of the wired device, built and kept as w_frames[0] */
void air154_broadcast(air154_t *a, const uint8_t payload[24], bool ok);

void air154_wired_timer(air154_t *a, uint8_t timer);
void air154_battery_timer(air154_t *a, uint8_t timer);
void air154_broadcast_start(air154_t *a);

/* the offer of the wired device's application (REQ-A-23) */
int air154_offer(air154_t *a, uint32_t battery_id, uint16_t number,
		 const uint8_t *payload, size_t len);
void air154_withdraw_offer(air154_t *a, uint32_t battery_id);

/* the payload of the battery's pending submission (the 12 octets of V2's
 * pushPayload: "NTL1 data 12") */
const uint8_t *air154_push12(size_t *len);

int air154_wev(air154_t *a, const char *s);
/* The index of the first wired event that contains s, or -1. */
int air154_wev_sub(air154_t *a, const char *s);
int air154_bev(air154_t *a, const char *s);
void air154_wev_clear(air154_t *a);
void air154_bev_clear(air154_t *a);

/* fake_crypto.c: make the n-th call of ntl_random fail (zero_value false:
 * return -1; true: return all zeros) */
void ntl_fake_random_fail_at(int call, bool zero_value);
void ntl_fake_random_reset(void);

#endif /* AIR154_H */
