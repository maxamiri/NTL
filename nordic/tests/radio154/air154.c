/*
 * Host harness of the IEEE 802.15.4 binding layer. See air154.h.
 */
#include "air154.h"

#include <stdio.h>
#include <string.h>

#include "ntl_codec.h"
#include "ntl_types.h"

/* The demo registry of conformance.md §3, 1.0.0: format version 2, registry
 * version 5, 101 wired (the public key of §2.1, no BLE service, broadcastKey
 * K_bc = 00112233445566778899aabbccddeeff) and 202 battery (all-zero binding
 * record). 10 + 70 + 54 = 134 octets. Built once from the fields of
 * spec/scripts/ntl-vectors.json by a script that does not use the core. */
static const char *H_REG =
	"4e544c520200000500020000006500021c4e364de9b0dae6d5cfd5f1aee849548c98"
	"2529a17187ef4144828db1154f2400000000000000000000000000000000001122"
	"33445566778899aabbccddeeff000000ca01034081abe6356bd585b3fe8a764fe0c2"
	"fa5a3b3c232a8a041f9b9b2e4f092ba75800000000000000000000000000000000";

/* the platform public key of conformance.md §2.1 (REQ-R-14) */
static const char *H_PKEY =
	"03bd629835defd5cb0f5470b7c8e34147b2baa6f2fdb61ce578f271c921b9f48f7";

/* V2 pushPayload: "NTL1 data 12" */
static const char *H_PUSH12 = "4e544c312064617461203132";

static air154_t g_air;

static int hn(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return 0;
}

static void hload(const char *h, uint8_t *o, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		o[i] = (uint8_t)((hn(h[2 * i]) << 4) | hn(h[2 * i + 1]));
	}
}

/* ---- the store (ntl_store.h): one file, the platform key, the kept changes
 * -------------------------------------------------------------------------- */

static bool st_registry_get(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	air154_t *a = ctx;

	if (a->store_reg_len == 0 || cap < a->store_reg_len) {
		return false;
	}
	memcpy(buf, a->store_reg, a->store_reg_len);
	if (len != NULL) {
		*len = a->store_reg_len;
	}
	return true;
}

static bool st_registry_commit(void *ctx, const uint8_t *file, size_t len,
			       uint16_t version)
{
	air154_t *a = ctx;

	(void)version;
	if (len > sizeof(a->store_reg)) {
		return false;
	}
	memcpy(a->store_reg, file, len);
	a->store_reg_len = len;
	a->store_commits++;
	return true;
}

static const uint8_t *st_changes_get(void *ctx, size_t *len)
{
	air154_t *a = ctx;

	if (len != NULL) {
		*len = a->store_changes_len;
	}
	return a->store_changes_len != 0 ? a->store_changes : NULL;
}

static bool st_changes_append(void *ctx, const uint8_t *list, size_t len)
{
	air154_t *a = ctx;

	if (a->store_changes_len + len > sizeof(a->store_changes)) {
		return false;
	}
	memcpy(a->store_changes + a->store_changes_len, list, len);
	a->store_changes_len += len;
	return true;
}

static bool st_platform_key_get(void *ctx, uint8_t out[33])
{
	air154_t *a = ctx;

	if (!a->store_pkey_set) {
		return false;
	}
	memcpy(out, a->store_pkey, NTL_REGISTRY_KEY_LEN);
	return true;
}

static bool st_platform_key_put(void *ctx, const uint8_t key[33])
{
	air154_t *a = ctx;

	memcpy(a->store_pkey, key, NTL_REGISTRY_KEY_LEN);
	a->store_pkey_set = true;
	return true;
}

static const ntl_store_t g_store = {
	.registry_get = st_registry_get,
	.registry_commit = st_registry_commit,
	.changes_get = st_changes_get,
	.changes_append = st_changes_append,
	.platform_key_get = st_platform_key_get,
	.platform_key_put = st_platform_key_put,
	.ctx = NULL, /* set per air in air154_init() */
};

/* The keys: fixed stand-ins (the crypto vectors are not this test; both roles
 * call the same provider). REQ-C-3: two keys. */
static int g_keys_calls;

static int keys_get(void *ctx, uint32_t peer_id, uint8_t role_required,
		    uint8_t k_bw[16], uint8_t k_wb[16])
{
	(void)ctx;
	(void)peer_id;
	if (role_required != NTL_REGISTRY_ROLE_WIRED &&
	    role_required != NTL_REGISTRY_ROLE_BATTERY) {
		return NTL_ERR_NOT_FOUND;
	}
	memset(k_bw, 0x11, 16);
	memset(k_wb, 0x22, 16);
	g_keys_calls++;
	return NTL_OK;
}

static uint32_t time_now_fn(void *ctx)
{
	air154_t *a = ctx;

	return a->time_now;
}

/* the battery's handlers (REQ-A-22, REQ-A-26) */
static void on_broadcast(void *ctx, uint32_t time, int32_t latitude_e4,
			 int32_t longitude_e4)
{
	air154_t *a = ctx;

	a->b_bcast_calls++;
	a->b_bcast_time = time;
	a->b_bcast_lat = latitude_e4;
	a->b_bcast_lon = longitude_e4;
}

static void on_fetch(void *ctx, uint32_t outcome, uint16_t message_number,
		     const uint8_t *payload, size_t len)
{
	air154_t *a = ctx;

	(void)payload;
	a->b_fetch_calls++;
	a->b_fetch_outcome = outcome;
	a->b_fetch_number = message_number;
	a->b_fetch_len = len;
	if (outcome == (uint32_t)NTL_OUTCOME_OK) {
		a->b_last_fetch_ok = message_number; /* REQ-A-25: received */
	}
}

/* REQ-A-25: the application is asked with the message number of the ACK and
 * says no to the number it received last only. */
static bool on_fetch_decision(void *ctx, uint16_t message_number)
{
	air154_t *a = ctx;

	a->b_wants_calls++;
	a->b_wants_number = message_number;
	return message_number != a->b_last_fetch_ok;
}

/* ---- the events, as short strings --------------------------------------- */
static const char *outcome_name(uint32_t o)
{
	switch (o) {
	case NTL_OUTCOME_OK:
		return "OK";
	case NTL_OUTCOME_BAD_TAG:
		return "BAD_TAG";
	case NTL_OUTCOME_UNKNOWN_DEVICE:
		return "UNKNOWN_DEVICE";
	case NTL_OUTCOME_BAD_STATE:
		return "BAD_STATE";
	case NTL_OUTCOME_BAD_NONCE:
		return "BAD_NONCE";
	case NTL_OUTCOME_UNSUPPORTED_VERSION:
		return "UNSUPPORTED_VERSION";
	case NTL_OUTCOME_NOT_READY:
		return "NOT_READY";
	case NTL_OUTCOME_TIMEOUT:
		return "TIMEOUT";
	case NTL_OUTCOME_DISCONNECTED:
		return "DISCONNECTED";
	case NTL_OUTCOME_CANCELLED:
		return "CANCELLED";
	case NTL_OUTCOME_RADIO:
		return "RADIO";
	case NTL_OUTCOME_PROTOCOL:
		return "PROTOCOL";
	default:
		return "?";
	}
}

static const char *verdict_name(uint32_t v)
{
	switch (v) {
	case NTL_VERDICT_ACCEPT:
		return "ACCEPT";
	case NTL_VERDICT_BAD_LENGTH:
		return "BAD_LENGTH";
	case NTL_VERDICT_UNKNOWN_DEVICE:
		return "UNKNOWN_DEVICE";
	case NTL_VERDICT_BAD_MAC:
	default:
		return "BAD_MAC";
	}
}

static const char *close_name(uint32_t c)
{
	switch (c) {
	case NTL_154_CLOSE_ACK:
		return "ACK";
	case NTL_154_CLOSE_REFUSAL:
		return "REFUSAL";
	case NTL_154_CLOSE_IDLE:
		return "IDLE";
	case NTL_154_CLOSE_SETUP:
		return "SETUP";
	case NTL_154_CLOSE_LAST_ACK:
	default:
		return "LAST_ACK";
	}
}

static void addw(air154_t *a, const char *s)
{
	if (a->nwev < AIR154_MAX_EVENTS) {
		snprintf(a->wev[a->nwev], sizeof(a->wev[0]), "%s", s);
		a->nwev++;
	}
}

static void addb(air154_t *a, const char *s)
{
	if (a->nbev < AIR154_MAX_EVENTS) {
		snprintf(a->bev[a->nbev], sizeof(a->bev[0]), "%s", s);
		a->nbev++;
	}
}

static void on_wev(void *ctx, const ntl_154_wired_ev_t *ev)
{
	air154_t *a = ctx;
	char s[64];

	memset(s, 0, sizeof(s));
	switch (ev->type) {
	case NTL_154_WEV_OPENED:
		snprintf(s, sizeof(s), "OPENED");
		break;
	case NTL_154_WEV_NONCE_ISSUED:
		snprintf(s, sizeof(s),
			 "NONCE_ISSUED %02x%02x%02x%02x%02x%02x%02x%02x %u",
			 ev->w[0], ev->w[1], ev->w[2], ev->w[3], ev->w[4],
			 ev->w[5], ev->w[6], ev->w[7], (unsigned int)ev->id);
		break;
	case NTL_154_WEV_REFUSED:
		snprintf(s, sizeof(s), "REFUSED %s %u",
			 ntl_154_refuse_name(ev->code),
			 (unsigned int)ev->count);
		break;
	case NTL_154_WEV_DELIVERED:
		snprintf(s, sizeof(s), "DELIVERED %u %u",
			 (unsigned int)ev->id, (unsigned int)ev->len);
		break;
	case NTL_154_WEV_DELIVERY:
		snprintf(s, sizeof(s), "DELIVERY %u %u %u",
			 (unsigned int)ev->id, (unsigned int)ev->count,
			 (unsigned int)ev->code);
		break;
	case NTL_154_WEV_CLOSED:
		snprintf(s, sizeof(s), "CLOSED %s", close_name(ev->code));
		break;
	case NTL_154_WEV_DROPPED:
		snprintf(s, sizeof(s), "DROPPED %s",
			 ntl_154_drop_name((ntl_154_drop_t)ev->code));
		break;
	case NTL_154_WEV_ACK_LOST:
		snprintf(s, sizeof(s), "ACK_LOST %u", (unsigned int)ev->count);
		break;
	case NTL_154_WEV_FETCH_LOST:
		snprintf(s, sizeof(s), "FETCH_LOST %u",
			 (unsigned int)ev->count);
		break;
	case NTL_154_WEV_FRAME_LOST:
		snprintf(s, sizeof(s), "FRAME_LOST %u",
			 (unsigned int)ev->count);
		break;
	case NTL_154_WEV_LATE_CONFIRM:
	default:
		snprintf(s, sizeof(s), "LATE_CONFIRM");
		break;
	}
	addw(a, s);
}

static void on_bev(void *ctx, const ntl_154_battery_ev_t *ev)
{
	air154_t *a = ctx;
	char s[40];

	memset(s, 0, sizeof(s));
	switch (ev->type) {
	case NTL_154_BEV_VERDICT:
		snprintf(s, sizeof(s), "VERDICT %s", verdict_name(ev->code));
		break;
	case NTL_154_BEV_DATA_WRITTEN:
		a->b_data_written++;
		return;
	case NTL_154_BEV_DROPPED:
		snprintf(s, sizeof(s), "DROPPED %s",
			 ntl_154_drop_name((ntl_154_drop_t)ev->code));
		break;
	case NTL_154_BEV_OUTCOME:
		snprintf(s, sizeof(s), "OUTCOME %s", outcome_name(ev->code));
		break;
	case NTL_154_BEV_OPENED:
		snprintf(s, sizeof(s), "OPENED");
		break;
	case NTL_154_BEV_CLOSED:
		snprintf(s, sizeof(s), "CLOSED");
		break;
	case NTL_154_BEV_DATA_ACKED:
		snprintf(s, sizeof(s), "DATA_ACKED");
		break;
	case NTL_154_BEV_FETCH_RECV:
		a->b_fetch_recv++;
		return;
	default:
		snprintf(s, sizeof(s), "FETCH_RECV %u",
			 (unsigned int)ev->len);
		break;
	}
	addb(a, s);
}

const uint8_t *air154_push12(size_t *len)
{
	static uint8_t p[12];
	static bool loaded;

	if (!loaded) {
		hload(H_PUSH12, p, sizeof(p));
		loaded = true;
	}
	if (len != NULL) {
		*len = sizeof(p);
	}
	return p;
}

void air154_set_time(air154_t *a, uint32_t t)
{
	a->time_now = t;
}

air154_t *air154_init(uint8_t w_first_seq, uint8_t b_first_seq)
{
	air154_t *a = &g_air;
	ntl_wired_config_t wcfg;
	ntl_battery_config_t bcfg;
	static const uint32_t backoff_ms[] = { 2000u, 4000u };
	static ntl_store_t store;

	memset(a, 0, sizeof(*a));
	ntl_fake_random_reset();
	g_keys_calls = 0;

	hload("a1a2a3a4a5a60065", a->wired, 8);
	hload("b1b2b3b4b5b600ca", a->battery, 8);
	hload("c1c2c3c4c5c60066", a->other, 8);

	hload(H_REG, a->store_reg, 134);
	a->store_reg_len = 134;
	hload(H_PKEY, a->store_pkey, NTL_REGISTRY_KEY_LEN);
	a->store_pkey_set = true;
	a->time_now = AIR154_TIME;

	store = g_store;
	store.ctx = a;

	memset(&wcfg, 0, sizeof(wcfg));
	wcfg.own_id = 101u;
	wcfg.registry_buf = a->w_reg;
	wcfg.registry_cap = sizeof(a->w_reg);
	wcfg.store = &store;
	wcfg.keys = keys_get;
	wcfg.time_now = time_now_fn;
	wcfg.time_ctx = a;
	wcfg.params.broadcast_period_ms = 1000u;
	wcfg.params.broadcast_restart_after_exchange_ms = 2000u;
	wcfg.params.setup_timeout_ms = 0u; /* the default 30 000 (REQ-S-3) */
	wcfg.params.idle_timeout_ms = 0u;  /* the default 10 000 (REQ-S-3) */
	wcfg.binding = ntl_frame154_binding();
	ntl_wired_init(&a->w, &wcfg);
	if (!ntl_wired_set_position(&a->w, AIR154_LAT_E4, AIR154_LON_E4)) {
		printf("air154: the position of the demo was refused\n");
	}

	memset(&bcfg, 0, sizeof(bcfg));
	bcfg.own_id = 202u;
	bcfg.registry_buf = a->b_reg;
	bcfg.registry_cap = sizeof(a->b_reg);
	bcfg.store = &store;
	bcfg.keys = keys_get;
	bcfg.params.scan_window_ms = 1000u;
	bcfg.params.scan_period_ms = 10000u;
	bcfg.params.read_timeout_ms = 5000u;
	bcfg.params.write_timeout_ms = 5000u;
	bcfg.params.ack_timeout_ms = 5000u;
	bcfg.params.cooldown_ms = 8000u;
	bcfg.params.retry_max = 2u;
	bcfg.params.backoff_ms = backoff_ms;
	bcfg.params.not_ready_max = 2u;
	bcfg.params.not_ready_wait_ms = 2000u;
	bcfg.binding = ntl_frame154_binding();
	bcfg.on_broadcast = on_broadcast;
	bcfg.broadcast_ctx = a;
	bcfg.on_fetch = on_fetch;
	bcfg.fetch_ctx = a;
	bcfg.on_fetch_decision = on_fetch_decision; /* REQ-A-25, REQ-M-65 */
	bcfg.decision_ctx = a;
	ntl_battery_init(&a->b, &bcfg);

	ntl_154_wired_init(&a->wb, &a->w, AIR154_PAN, a->wired, w_first_seq,
			   on_wev, a);
	ntl_154_battery_init(&a->bb, &a->b, AIR154_PAN, a->battery, b_first_seq,
			     on_bev, a);
	if (a->w.reg.view.file == NULL || a->b.reg.view.file == NULL) {
		printf("air154: the registry was not read through the store\n");
	}
	return a;
}

/* Runs the operations of the wired module (after on_frame, on_confirm,
 * on_timer ...). A SEND is kept in w_frames[]; nothing is transmitted. */
static void run_wops(air154_t *a)
{
	for (size_t i = 0; i < a->wops.count; i++) {
		const ntl_154_wop_entry_t *e = &a->wops.op[i];

		switch (e->op) {
		case NTL_154_WOP_SEND:
			if (a->w_n < AIR154_MAX_FRAMES) {
				memcpy(a->w_frames[a->w_n], e->data, e->len);
				a->w_len[a->w_n] = e->len;
				a->w_ft[a->w_n] = e->frame_type;
				a->w_n++;
			}
			break;
		case NTL_154_WOP_TIMER_START:
			if (e->code < 2u) {
				a->w_timer_ms[e->code] = e->arg;
				a->w_timer_starts[e->code]++;
			}
			break;
		case NTL_154_WOP_TIMER_CANCEL:
			if (e->code < 2u) {
				a->w_timer_cancels[e->code]++;
			}
			break;
		case NTL_154_WOP_BROADCAST_IN:
			a->w_restart_ms = e->arg;
			a->w_restart_starts++;
			break;
		case NTL_154_WOP_DELIVER:
			a->w_delivered = true;
			a->w_sender = e->arg;
			a->w_regver = e->registry_version;
			a->w_delivered_len = e->length;
			break;
		case NTL_154_WOP_DELIVERY:
			a->w_delivery_calls++;
			a->w_dlv_called = true;
			a->w_dlv_battery = e->arg;
			a->w_dlv_number = e->number;
			a->w_dlv_ok = e->delivered;
			break;
		default:
			break;
		}
	}
}

static void run_bops(air154_t *a)
{
	for (size_t i = 0; i < a->bops.count; i++) {
		const ntl_154_bop_entry_t *e = &a->bops.op[i];

		switch (e->op) {
		case NTL_154_BOP_SEND:
			if (a->b_n < AIR154_MAX_FRAMES) {
				memcpy(a->b_frames[a->b_n], e->data, e->len);
				a->b_len[a->b_n] = e->len;
				a->b_ft[a->b_n] = e->frame_type;
				a->b_n++;
			}
			break;
		case NTL_154_BOP_TIMER_START:
			if (e->code < NTL_BTIMER_COUNT) {
				a->b_timer_ms[e->code] = e->arg;
				a->b_timer_starts[e->code]++;
				if (e->code ==
				    (uint8_t)NTL_BTIMER_COOLDOWN) {
					a->b_cooldown_ms = e->arg;
				}
			}
			break;
		case NTL_154_BOP_TIMER_CANCEL:
			if (e->code < NTL_BTIMER_COUNT) {
				a->b_timer_cancels[e->code]++;
			}
			break;
		default:
			break;
		}
	}
}

ntl_154_drop_t air154_wired_frame(air154_t *a, const uint8_t *frame,
				  size_t len)
{
	ntl_154_drop_t d;

	a->w_n = 0;
	d = ntl_154_wired_on_frame(&a->wb, frame, len, &a->wops);
	run_wops(a);
	return d;
}

ntl_154_drop_t air154_battery_frame(air154_t *a, const uint8_t *frame,
				    size_t len, int8_t rssi)
{
	ntl_154_drop_t d;

	a->b_n = 0;
	d = ntl_154_battery_on_frame(&a->bb, frame, len, rssi, &a->bops);
	run_bops(a);
	return d;
}

ntl_154_drop_t air154_wired_to_battery(air154_t *a, int idx, int8_t rssi)
{
	return air154_battery_frame(a, a->w_frames[idx], a->w_len[idx], rssi);
}

ntl_154_drop_t air154_battery_to_wired(air154_t *a, int idx)
{
	return air154_wired_frame(a, a->b_frames[idx], a->b_len[idx]);
}

void air154_wired_confirm(air154_t *a, int idx, bool acked)
{
	a->w_n = 0;
	ntl_154_wired_on_confirm(&a->wb, a->w_ft[idx], acked, &a->wops);
	run_wops(a);
}

void air154_wired_confirm_type(air154_t *a, uint8_t frame_type, bool acked)
{
	a->w_n = 0;
	ntl_154_wired_on_confirm(&a->wb, frame_type, acked, &a->wops);
	run_wops(a);
}

void air154_battery_confirm_type(air154_t *a, uint8_t frame_type,
				 ntl_154_tx_t result)
{
	a->b_n = 0;
	ntl_154_battery_on_confirm(&a->bb, frame_type, result, &a->bops);
	run_bops(a);
}

void air154_battery_confirm(air154_t *a, int idx, ntl_154_tx_t result)
{
	a->b_n = 0;
	ntl_154_battery_on_confirm(&a->bb, a->b_ft[idx], result, &a->bops);
	run_bops(a);
}

void air154_wired_timer(air154_t *a, uint8_t timer)
{
	a->w_n = 0;
	ntl_154_wired_on_timer(&a->wb, timer, &a->wops);
	run_wops(a);
}

void air154_battery_timer(air154_t *a, uint8_t timer)
{
	a->b_n = 0;
	ntl_154_battery_on_timer(&a->bb, timer, &a->bops);
	run_bops(a);
}

void air154_broadcast_start(air154_t *a)
{
	a->w_n = 0;
	ntl_154_wired_on_broadcast_start(&a->wb, &a->wops);
	run_wops(a);
}

void air154_broadcast(air154_t *a, const uint8_t payload[24], bool ok)
{
	int rc;

	a->w_n = 0;
	rc = ntl_154_wired_broadcast_frame(&a->wb, payload, a->w_frames[0],
					   NTL_154_WF_MAX, &a->w_len[0]);
	if (rc == NTL_OK) {
		a->w_ft[0] = NTL_FT_154_BROADCAST;
		a->w_n = 1;
	}
	ntl_154_wired_broadcast_result(&a->wb, ok);
}

bool air154_make_payload(air154_t *a, uint8_t out[NTL_BROADCAST_PAYLOAD_LEN])
{
	return ntl_wired_broadcast_payload(&a->w, out) == NTL_OK;
}

int air154_offer(air154_t *a, uint32_t battery_id, uint16_t number,
		 const uint8_t *payload, size_t len)
{
	return ntl_wired_offer(&a->w, battery_id, number, payload, len);
}

void air154_withdraw_offer(air154_t *a, uint32_t battery_id)
{
	ntl_wired_withdraw_offer(&a->w, battery_id);
}

int air154_wev(air154_t *a, const char *s)
{
	for (int i = 0; i < a->nwev; i++) {
		if (strcmp(a->wev[i], s) == 0) {
			return i;
		}
	}
	return -1;
}

int air154_wev_sub(air154_t *a, const char *s)
{
	for (int i = 0; i < a->nwev; i++) {
		if (strstr(a->wev[i], s) != NULL) {
			return i;
		}
	}
	return -1;
}

int air154_bev(air154_t *a, const char *s)
{
	for (int i = 0; i < a->nbev; i++) {
		if (strcmp(a->bev[i], s) == 0) {
			return i;
		}
	}
	return -1;
}

void air154_wev_clear(air154_t *a)
{
	a->nwev = 0;
}

void air154_bev_clear(air154_t *a)
{
	a->nbev = 0;
}
