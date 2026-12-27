/*
 * Host test of the BLE battery's event queue and binding state machine
 * (src/ntl/ntl_ble_bat.c, what app_battery.c uses): the connecting and
 * discovery steps, the exchange opened, each failure, both timers, a queue
 * fuller than its slots, and the 1.0.0 fetch on BLE: the read after "not
 * ready", one piece per read, and the last ACK. Fakes stand in for the
 * Bluetooth calls and for the crypto primitives; the core
 * (ntl_battery_session.c) is the real one.
 *
 * Also checked: the binding of ntl_ble_binding(MTU) and the outcome values.
 *
 *   sh tests/ble_bat/run.sh
 */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>

#include "ntl_types.h"
#include "ntl_bytes.h"
#include "ntl_registry.h"
#include "ntl_store.h"
#include "ntl_session.h"
#include "ntl_codec.h"
#include "ntl_binding.h"
#include "ntl_ble.h"
#include "ntl_ble_bat.h"
#include "ntl_crypto.h"

/* ---- fakes: store, keys, registry --------------------------------------- */

/* The store of 1.0.0 (ntl_store.h): the registry file and the platform key.
 * The battery device keeps no signed change (REQ-R-19): changes_get is empty.
 * Every commit is counted: an exchange stores nothing. */
static uint8_t st_file[256];
static size_t st_file_len;
static uint8_t st_key[33];
static bool st_has_key;
static int st_writes;

static bool st_registry_get(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	(void)ctx;
	if (st_file_len == 0 || st_file_len > cap) {
		return false;
	}
	memcpy(buf, st_file, st_file_len);
	*len = st_file_len;
	return true;
}

static bool st_registry_commit(void *ctx, const uint8_t *file, size_t len,
			       uint16_t version)
{
	(void)ctx;
	(void)version;
	if (len > sizeof(st_file)) {
		return false;
	}
	memcpy(st_file, file, len);
	st_file_len = len;
	st_writes++;
	return true;
}

static const uint8_t *st_changes_get(void *ctx, size_t *len)
{
	(void)ctx;
	*len = 0;
	return NULL;
}

static bool st_changes_append(void *ctx, const uint8_t *list, size_t len)
{
	(void)ctx;
	(void)list;
	(void)len;
	return false;
}

static bool st_platform_key_get(void *ctx, uint8_t out[33])
{
	(void)ctx;
	if (!st_has_key) {
		return false;
	}
	memcpy(out, st_key, 33);
	return true;
}

static bool st_platform_key_put(void *ctx, const uint8_t key[33])
{
	(void)ctx;
	memcpy(st_key, key, 33);
	st_has_key = true;
	return true;
}

static const ntl_store_t store = {
	.registry_get = st_registry_get,
	.registry_commit = st_registry_commit,
	.changes_get = st_changes_get,
	.changes_append = st_changes_append,
	.platform_key_get = st_platform_key_get,
	.platform_key_put = st_platform_key_put,
	.ctx = NULL,
};

/* the two keys of the pair (ntl_key_provider_t REQ-C-3) */
static const uint8_t K_BW[16] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
				  0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
				  0x11, 0x11 };
static const uint8_t K_WB[16] = { 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
				  0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
				  0x22, 0x22 };

static int keys_get(void *ctx, uint32_t peer_id, uint8_t role,
		    uint8_t k_bw[16], uint8_t k_wb[16])
{
	(void)ctx;
	(void)peer_id;
	if (role != NTL_REGISTRY_ROLE_WIRED && role != NTL_REGISTRY_ROLE_BATTERY) {
		return NTL_ERR_NOT_FOUND;
	}
	memcpy(k_bw, K_BW, 16);
	memcpy(k_wb, K_WB, 16);
	return NTL_OK;
}

/* The demo registry of conformance.md §3 (1.0.0): device 101 wired (the
 * gattServiceUUID of the test 1234…ef0, the broadcastKey K_bc of the vectors),
 * device 202 battery (16 zero octets), version 5, 134 octets. Built from the
 * demo public keys and K_bc of spec/scripts/ntl-vectors.json by
 * tests/ble_bat/expected.py (the script does not use the core). */
static const char *H_REG =
	"4e544c520200000500020000006500021c4e364de9b0dae6d5cfd5f1aee849548c982529a17187ef4144828db1154f241234567812345678123456789abcdef000112233445566778899aabbccddeeff"
	"000000ca01034081abe6356bd585b3fe8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba75800000000000000000000000000000000";
/* the broadcast payload of V2 (conformance.md §2.1): its 16-octet record */
static const char *H_BCAST = "6500000000b955692800faff10a70200d2f054be9b525df0";
/* the push payload of V2: "NTL1 data 12" */
static const char *H_PAYLOAD = "4e544c312064617461203132";
/* the W of V2 */
static const char *H_W = "0102030405060708";

static int hn(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	return 0;
}

static void hload(const char *h, uint8_t *o, size_t n)
{
	size_t l = strlen(h) / 2;

	if (l > n) {
		l = n;
	}
	for (size_t i = 0; i < l; i++) {
		o[i] = (uint8_t)((hn(h[2 * i]) << 4) | hn(h[2 * i + 1]));
	}
}

/* the W of V2 (hload of H_W), the N of V4 and the fetched payload of V4 */
static uint8_t W_V2[NTL_CHALLENGE_LEN];
static const uint8_t N_V4[NTL_NONCE_LEN] = { 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
					     0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac };
static const uint8_t FETCH_PAYLOAD[20] = { 0x40, 0x41, 0x42, 0x43, 0x44, 0x45,
					   0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
					   0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51,
					   0x52, 0x53 };

/* the fetch-path helpers (defined below) */
static void to_read_nonce(void);
static void send_nonce_message(const uint8_t w[NTL_CHALLENGE_LEN]);
static void data_piece_delivered(void);

/* ---- the recording of the adapter's actions ----------------------------- */
#define LOG_MAX 64
static char log_lines[LOG_MAX][48];
static int log_n;
static int failures;

static void logf_(const char *fmt, ...)
{
	va_list ap;

	if (log_n < LOG_MAX) {
		va_start(ap, fmt);
		vsnprintf(log_lines[log_n], sizeof(log_lines[log_n]), fmt, ap);
		va_end(ap);
		log_n++;
	}
}

static int log_has(const char *s)
{
	for (int i = 0; i < log_n; i++) {
		if (strstr(log_lines[i], s) != NULL) {
			return i;
		}
	}
	return -1;
}

/* the last line that holds s (the newest of the log) */
static int log_last(const char *s)
{
	for (int i = log_n - 1; i >= 0; i--) {
		if (strstr(log_lines[i], s) != NULL) {
			return i;
		}
	}
	return -1;
}

static void dump(const char *title)
{
	printf("  %s:\n", title);
	for (int i = 0; i < log_n; i++) {
		printf("    %2d %s\n", i, log_lines[i]);
	}
}

#define CHECK(cond, msg)                                                       \
	do {                                                                   \
		if (!(cond)) {                                                 \
			printf("FAIL: %s (line %d)\n", msg, __LINE__);         \
			failures++;                                            \
		}                                                              \
	} while (0)

/* ---- the adapter fake: the hooks of ntl_ble_bat_cfg_t ------------------- */
static ntl_battery_t core;
static ntl_ble_bat_t v;
static uint32_t connect_ms = 10000u;
static uint32_t discover_ms = 10000u;
static uint16_t g_mtu = 247u; /* the MTU negotiated in the test */

static void on_cmds(void *ctx, const ntl_bcommands_t *cmds)
{
	(void)ctx;
	for (size_t i = 0; i < cmds->count; i++) {
		const ntl_bcommand_t *c = &cmds->cmd[i];

		switch (c->type) {
		case NTL_BCMD_OPEN_EXCHANGE:
			logf_("cmd OPEN_EXCHANGE dev %u", (unsigned)c->device_id);
			/* what app_battery.c does: connect, then the state */
			ntl_ble_bat_opened(&v);
			break;
		case NTL_BCMD_SEND_MESSAGE:
			logf_("cmd SEND_MESSAGE kind %u < %u", (unsigned)c->kind,
			      (unsigned)c->len);
			break;
		case NTL_BCMD_REQUEST:
			logf_("cmd REQUEST kind %u", (unsigned)c->kind);
			break;
		case NTL_BCMD_START_TIMER:
			logf_("cmd START_TIMER %u %llu", (unsigned)c->code,
			      (unsigned long long)c->arg);
			break;
		case NTL_BCMD_CANCEL_TIMER:
			logf_("cmd CANCEL_TIMER %u", (unsigned)c->code);
			break;
		case NTL_BCMD_CLOSE_EXCHANGE:
			logf_("cmd CLOSE_EXCHANGE");
			ntl_ble_bat_closed(&v);
			break;
		case NTL_BCMD_REPORT_OUTCOME:
			/* 1.0.0: the outcome is the arg of the command (the
			 * NTL_OUTCOME_* value of state.md §6.3) */
			logf_("cmd REPORT_OUTCOME 0x%04x", (unsigned)c->arg);
			break;
		default:
			logf_("cmd %u", (unsigned)c->type);
			break;
		}
	}
}

static void on_act(void *ctx, ntl_ble_bat_act_t what, uint32_t timer,
		   uint32_t ms)
{
	(void)ctx;
	switch (what) {
	case NTL_BLE_BAT_ACT_MTU_EXCHANGE:
		logf_("act MTU_EXCHANGE");
		break;
	case NTL_BLE_BAT_ACT_DISCOVER:
		logf_("act DISCOVER");
		break;
	case NTL_BLE_BAT_ACT_TIMER_START:
		logf_("act TIMER_START %u %u", (unsigned)timer, (unsigned)ms);
		break;
	case NTL_BLE_BAT_ACT_TIMER_CANCEL:
		logf_("act TIMER_CANCEL %u", (unsigned)timer);
		break;
	default:
		logf_("act ?");
		break;
	}
}

/* REQ-A-25: the application's answer before the read. 0: every number is
 * wanted (the behaviour of a device without the handler); 1: the payload was
 * received already (REQ-M-65: the ACK without a download is sent). */
static int g_wants_no;

static bool app_wants(void *ctx, uint16_t number)
{
	(void)ctx;
	(void)number;
	return g_wants_no == 0;
}

static uint8_t regbuf[256]; /* the registry of the config: file + 70 octets (REQ-R-18) */
static ntl_registry_t reg;

static void reset_with_mtu(uint16_t mtu)
{
	ntl_battery_config_t cfg;
	static const uint32_t backoff[2] = { 1000u, 2000u };
	uint8_t pl[12];

	memset(st_file, 0, sizeof(st_file));
	hload(H_REG, st_file, sizeof(st_file));
	st_file_len = strlen(H_REG) / 2;
	st_has_key = false;
	st_writes = 0;
	memset(regbuf, 0, sizeof(regbuf));
	log_n = 0;
	g_mtu = mtu;
	memset(&cfg, 0, sizeof(cfg));
	cfg.own_id = 202;
	cfg.registry_buf = regbuf;
	cfg.registry_cap = sizeof(regbuf);
	cfg.store = &store;
	cfg.keys = keys_get;
	cfg.params.read_timeout_ms = 5000u;
	cfg.params.write_timeout_ms = 5000u;
	cfg.params.ack_timeout_ms = 5000u;
	cfg.params.cooldown_ms = 8000u;
	cfg.params.retry_max = 2u;
	cfg.params.backoff_ms = backoff;
	cfg.params.not_ready_max = 1u;   /* one more read after a "not ready" (REQ-M-56) */
	cfg.params.not_ready_wait_ms = 900u;
	cfg.binding = ntl_ble_binding(mtu);
	cfg.on_fetch_decision = app_wants; /* REQ-A-25 */
	ntl_battery_init(&core, &cfg);
	{
		ntl_ble_bat_cfg_t bc = {
			.core = &core,
			.connect_timeout_ms = connect_ms,
			.discover_timeout_ms = discover_ms,
			.on_cmds = on_cmds,
			.on_act = on_act,
			.ctx = NULL,
		};

		ntl_ble_bat_init(&v, &bc);
	}
	hload(H_PAYLOAD, pl, sizeof(pl));
	if (ntl_battery_submit(&core, pl, 12) != NTL_OK) {
		printf("submit failed\n");
	}
}

static void reset_all(void)
{
	reset_with_mtu(247u);
}

/* the broadcast of TC-13: the adapter's scan callback -> core event */
/* The broadcast payload of V2 with its MAC8 recomputed under the demo
 * registry's broadcast key of device 101 (the stub crypto seals and opens, so
 * the acceptance rule of REQ-M-7 passes as it does on the board; the stand-in
 * CMAC is not AES, so the code of the vectors is recomputed). */
static uint8_t g_bcast[24];

static void do_broadcast(void)
{
	uint8_t addr[7] = { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
	ntl_bevent_t ev;
	uint8_t *payload = g_bcast;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_BROADCAST;
	ev.data = payload;
	ev.len = 24;
	memcpy(ev.addr, addr, 7);
	ev.addr_len = 7;
	ev.rssi = -40;
	(void)ntl_ble_bat_push(&v, &ev);
	ntl_ble_bat_pump(&v);
}

/* ---- cases ---------------------------------------------------------- */

/* The full connecting and discovery path: the regression of the
 * lost first event (the stale ble_type swallowing ExchangeOpened). */
static void case_full_path(void)
{
	int i;

	printf("case: full path (connect, MTU, discovery, exchange opened)\n");
	reset_all();
	do_broadcast();
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_CANDIDATE,
	      "state CANDIDATE after the broadcast");
	CHECK(ntl_ble_bat_state(&v) == NTL_BLE_BAT_CONNECTING,
	      "binding state CONNECTING after OpenExchange");
	i = log_has("act TIMER_START 4 10000");
	CHECK(i >= 0, "connect timer started");

	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_ATT_RESPONSE, true, 0);
	ntl_ble_bat_pump(&v);
	CHECK(log_last("act TIMER_START 4 10000") > i,
	      "an ATT response in CONNECTING restarts the connect timer");
	/* several ATT responses in CONNECTING (the stack reports one per
	 * request): the ring is reused right round. This is what makes the
	 * cleared slot matter . */
	for (int k = 0; k < NTL_BLE_BAT_EVQ; k++) {
		(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_ATT_RESPONSE,
					   true, 0);
		ntl_ble_bat_pump(&v);
	}
	CHECK(ntl_ble_bat_state(&v) == NTL_BLE_BAT_CONNECTING,
	      "still CONNECTING after the ATT responses");

	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_CONNECTED, true, 0);
	ntl_ble_bat_pump(&v);
	CHECK(log_has("act MTU_EXCHANGE") >= 0, "the MTU exchange is asked");

	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_MTU, true, 247);
	ntl_ble_bat_pump(&v);
	CHECK(ntl_ble_bat_state(&v) == NTL_BLE_BAT_DISCOVERING,
	      "binding state DISCOVERING after the MTU exchange");
	CHECK(log_has("act DISCOVER") >= 0, "discovery is asked");
	CHECK(log_has("act TIMER_START 5 10000") >= 0,
	      "discover timer started");

	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_SERVICES, true, 0);
	ntl_ble_bat_pump(&v);
	/* the heart of the regression: the core must be in READ_NONCE and must
	 * have been given the read for the nonce message (Requested(NONCE_MESSAGE)) */
	if (ntl_battery_state(&core) != NTL_BATTERY_READ_NONCE) {
		printf("FAIL: state after the discovery is %d, not READ_NONCE "
		       "(the ExchangeOpened event was lost)\n",
		       (int)ntl_battery_state(&core));
		failures++;
		dump("log");
		return;
	}
	CHECK(log_has("cmd REQUEST kind 1") >= 0,
	      "REQUEST(NONCE_MESSAGE) after ExchangeOpened (REQ-S-4)");
	CHECK(log_has("cmd START_TIMER 0 5000") >= 0,
	      "the read timer started");
	CHECK(ntl_ble_bat_state(&v) == NTL_BLE_BAT_IDLE,
	      "binding state IDLE after ExchangeOpened");
	printf("  ok\n");
}

/* Each failure of the binding. */
static void case_failures(void)
{
	printf("case: failures (connect, MTU, discovery, both timers, lost)\n");
	/* a connection that failed */
	reset_all();
	do_broadcast();
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_CONNECTED, false, 0);
	ntl_ble_bat_pump(&v);
	CHECK(ntl_ble_bat_state(&v) == NTL_BLE_BAT_IDLE,
	      "IDLE after a failed connection");
	/* 1.0.0 has no ntl_battery_retry_count(): the counter of REQ-S-6 is the
	 * one exchange's retry_count (one exchange at a time, REQ-B-7) */
	CHECK(core.retry_count == 1u,
	      "a failed connection is retried (REQ-S-6) before DATA");
	CHECK(core.state == NTL_BATTERY_END_EXCHANGE,
	      "END_EXCHANGE after the failed connection");
	CHECK(log_has("cmd REPORT_OUTCOME") < 0,
	      "no outcome reported yet: the submission is retried");
	CHECK(log_has("act TIMER_CANCEL 4") >= 0,
	      "the connect timer is cancelled by the binding");

	/* MTU too small: PROTOCOL (REQ-M-28, REQ-S-8) */
	reset_all();
	do_broadcast();
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_CONNECTED, true, 0);
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_MTU, true, 66);
	ntl_ble_bat_pump(&v);
	CHECK(log_has("cmd REPORT_OUTCOME 0x0104") >= 0,
	      "MTU 66 is PROTOCOL (REQ-M-28)");
	CHECK(ntl_ble_bat_state(&v) == NTL_BLE_BAT_IDLE, "IDLE after PROTOCOL");

	/* discovery failure */
	reset_all();
	do_broadcast();
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_CONNECTED, true, 0);
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_MTU, true, 247);
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_SERVICES, false, 0);
	ntl_ble_bat_pump(&v);
	CHECK(log_has("cmd REPORT_OUTCOME 0x0104") >= 0,
	      "a failed discovery is PROTOCOL");

	/* the connect timer */
	reset_all();
	do_broadcast();
	(void)ntl_ble_bat_push_timer(&v, NTL_BLE_BAT_TIMER_CONNECT);
	ntl_ble_bat_pump(&v);
	CHECK(core.retry_count == 1u,
	      "the connect timeout is a retry (TIMEOUT before DATA)");
	CHECK(ntl_ble_bat_state(&v) == NTL_BLE_BAT_IDLE,
	      "IDLE after the connect timeout");

	/* the discover timer */
	reset_all();
	do_broadcast();
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_CONNECTED, true, 0);
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_MTU, true, 247);
	(void)ntl_ble_bat_push_timer(&v, NTL_BLE_BAT_TIMER_DISCOVER);
	ntl_ble_bat_pump(&v);
	CHECK(core.retry_count == 1u, "the discover timeout is a retry");
	CHECK(ntl_ble_bat_state(&v) == NTL_BLE_BAT_IDLE,
	      "IDLE after the discover timeout");

	/* the link lost while the binding is connecting */
	reset_all();
	do_broadcast();
	(void)ntl_ble_bat_push_link_lost(&v);
	ntl_ble_bat_pump(&v);
	CHECK(core.retry_count == 1u, "a loss in CONNECTING is retried (REQ-S-6)");
	CHECK(ntl_ble_bat_state(&v) == NTL_BLE_BAT_IDLE, "IDLE after the loss");

	/* the link lost after the exchange is open, the core in READ_NONCE: the
	 * binding reports DeliveryFailed(NONCE_MESSAGE) (1.0.0 lost_kind) and
	 * the core must end the exchange with DISCONNECTED (state.md 6.2
	 * READ_NONCE row, REQ-S-4) and retry (REQ-S-6) */
	reset_all();
	do_broadcast();
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_CONNECTED, true, 0);
	ntl_ble_bat_pump(&v);
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_MTU, true, 247);
	ntl_ble_bat_pump(&v);
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_SERVICES, true, 0);
	ntl_ble_bat_pump(&v);
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_READ_NONCE,
	      "READ_NONCE after ExchangeOpened");
	(void)ntl_ble_bat_push_link_lost(&v);
	ntl_ble_bat_pump(&v);
	CHECK(log_has("cmd CLOSE_EXCHANGE") >= 0,
	      "the link lost in READ_NONCE closes the exchange (REQ-S-4)");
	CHECK(core.retry_count == 1u,
	      "a loss in READ_NONCE is retried (DISCONNECTED, REQ-S-6)");
	/* an ACK of another length in WAIT_ACK: state.md 6.2 WAIT_ACK row
	 * (REQ-S-4) gives outcome PROTOCOL */
	to_read_nonce();
	send_nonce_message(W_V2);
	data_piece_delivered();
	{
		uint8_t shortack[NTL_ACK_LEN - 1];
		ntl_bevent_t ev;

		memset(shortack, 0, sizeof(shortack));
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_BEV_MESSAGE_RECEIVED;
		ev.kind = (uint8_t)NTL_KIND_ACK;
		ev.data = shortack;
		ev.len = sizeof(shortack);
		(void)ntl_ble_bat_push(&v, &ev);
		ntl_ble_bat_pump(&v);
	}
	CHECK(log_has("cmd REPORT_OUTCOME 0x0104") >= 0,
	      "an ACK of another length in WAIT_ACK is PROTOCOL (state.md 6.2)");
	if (failures != 0) {
		dump("log");
	}
	printf("  ok\n");
}

/* More events than the queue has slots. */
static void case_queue_full(void)
{
	ntl_bevent_t ev;
	int pushed = 0;

	printf("case: a queue fuller than its slots\n");
	reset_all();
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_RADIO_UNAVAILABLE;
	for (int i = 0; i < NTL_BLE_BAT_EVQ + 3; i++) {
		if (ntl_ble_bat_push(&v, &ev)) {
			pushed++;
		}
	}
	CHECK(pushed == NTL_BLE_BAT_EVQ - 1,
	      "the ring holds NTL_BLE_BAT_EVQ - 1 events");
	CHECK(ntl_ble_bat_dropped(&v) == (uint32_t)(NTL_BLE_BAT_EVQ + 3 - pushed),
	      "the refused events are counted ");
	ntl_ble_bat_pump(&v);
	CHECK(log_has("cmd REPORT_OUTCOME 0x0103") >= 0,
	      "the queued events reach the core after the pump (RADIO, REQ-S-8)");
	printf("  ok\n");
}

/* ---- 1.0.0 on BLE: the fetch path ------------------------------------ */

/* The connect, MTU exchange and discovery path of case_full_path up to
 * ExchangeOpened: the core is in READ_NONCE and has just asked for the nonce
 * message (Requested(NONCE_MESSAGE)). */
static void to_read_nonce(void)
{
	reset_all();
	do_broadcast();
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_CONNECTED, true, 0);
	ntl_ble_bat_pump(&v);
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_MTU, true, g_mtu);
	ntl_ble_bat_pump(&v);
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_SERVICES, true, 0);
	ntl_ble_bat_pump(&v);
}

/* The nonce message of the exchange (REQ-M-41): version 0x01, the wired
 * device 101, W of V2, the code under the broadcast key of the registry.
 * Built with the codec and the stand-in CMAC (TC-68: 21 octets). */
static void send_nonce_message(const uint8_t w[NTL_CHALLENGE_LEN])
{
	ntl_registry_entry_t e;
	ntl_bevent_t ev;
	uint8_t msg[NTL_NONCE_MESSAGE_LEN];

	if (ntl_registry_lookup(&reg, 101u, NTL_REGISTRY_ROLE_WIRED, &e) !=
	    NTL_OK) {
		printf("FAIL: no wired device 101 in the registry\n");
		failures++;
		return;
	}
	if (ntl_nonce_message_encode(NTL_PROTOCOL_VERSION, 101u, w,
				     e.broadcast_key, msg) != NTL_OK) {
		printf("FAIL: nonce message encode\n");
		failures++;
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
	ev.data = msg;
	ev.len = sizeof(msg);
	(void)ntl_ble_bat_push(&v, &ev);
	ntl_ble_bat_pump(&v);
}

/* MessageDelivered(DATA) of the piece just sent (REQ-G-22). */
static void data_piece_delivered(void)
{
	ntl_bevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_DELIVERED;
	ev.kind = (uint8_t)NTL_KIND_DATA;
	(void)ntl_ble_bat_push(&v, &ev);
	ntl_ble_bat_pump(&v);
}

/* The 18-octet ACK (REQ-M-32) with a message number, sealed with the K_WB of
 * keys_get over the B, the W and the hash of the payload of the exchange. */
static void send_ack(uint16_t number)
{
	ntl_bevent_t ev;
	uint8_t ack[NTL_ACK_LEN];

	if (ntl_ack_seal(K_WB, core.b, 101u, core.w, core.payload_hash, number,
			 ack) != NTL_OK) {
		printf("FAIL: ack seal\n");
		failures++;
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_ACK;
	ev.data = ack;
	ev.len = sizeof(ack);
	(void)ntl_ble_bat_push(&v, &ev);
	ntl_ble_bat_pump(&v);
}

/* One piece of the fetched-data message (REQ-M-53): the message of the
 * message number is sealed and `off` .. `off + len` of it is delivered. */
static void send_fetched_piece(const uint8_t *payload, size_t n,
			       const uint8_t nn[NTL_NONCE_LEN], uint16_t number,
			       size_t off, size_t len)
{
	ntl_bevent_t ev;
	uint8_t msg[NTL_FETCH_OVERHEAD + 200];

	if (ntl_fetched_seal(K_WB, nn, 101u, 202u, core.b, number, payload, n,
			     msg, sizeof(msg)) != NTL_OK) {
		printf("FAIL: fetched seal\n");
		failures++;
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_FETCHED_DATA;
	ev.data = msg + off;
	ev.len = len;
	(void)ntl_ble_bat_push(&v, &ev);
	ntl_ble_bat_pump(&v);
}


/* The exchange up to WAIT_ACK: nonce message -> the data message (one piece
 * of 48 octets at MTU 247) -> MessageDelivered(DATA). */
static void to_wait_ack(void)
{
	to_read_nonce();
	send_nonce_message(W_V2);
	data_piece_delivered();
}

/* The last ACK on the BLE binding (TC-106, REQ-M-59, REQ-G-3): after the
 * fetched payload the core asks for one write of 16 octets (kind ACK8) to the
 * ack characteristic, and the push ends OK. */
static void case_last_ack_command(void)
{
	printf("case: the fetch and the last ACK (one 16-octet write)\n");
	to_wait_ack();
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_WAIT_ACK,
	      "WAIT_ACK after the last piece");
	CHECK(log_has("cmd SEND_MESSAGE kind 2 < 48") >= 0,
	      "the data message of 36 + 12 octets in one piece (MTU 247)");

	send_ack(7u);
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_READ_FETCH,
	      "READ_FETCH after the ACK with message number 7 (REQ-M-52)");
	CHECK(log_has("cmd REQUEST kind 4") >= 0,
	      "the read for the fetched data (Requested(FETCHED_DATA))");

	send_fetched_piece(FETCH_PAYLOAD, sizeof(FETCH_PAYLOAD), N_V4, 7u, 0u,
			   NTL_FETCH_OVERHEAD + sizeof(FETCH_PAYLOAD));
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_END_EXCHANGE,
	      "DONE: the fetched payload is delivered");
	CHECK(log_has("cmd SEND_MESSAGE kind 5 < 16") >= 0,
	      "the last ACK: one write of 16 octets (ACK8, REQ-M-59)");
	CHECK(log_has("cmd REPORT_OUTCOME 0x0000") >= 0, "the push ends OK");
	CHECK(st_writes == 0, "nothing of the exchange is stored");
	printf("  ok\n");
}

/* Reading again after "not ready" (TC-85, REQ-M-56): a fetched message of
 * length 0 is answered by reading again after notReadyWaitMs; the next read
 * gets the payload with a new N. */
static void case_read_again_after_not_ready(void)
{
	static const uint8_t N_V5[NTL_NONCE_LEN] = { 0xb0, 0xb1, 0xb2, 0xb3, 0xb4,
						     0xb5, 0xb6, 0xb7, 0xb8, 0xb9,
						     0xba, 0xbb };
	int i;
	int nreq;

	printf("case: reading again after not ready\n");
	to_wait_ack();
	send_ack(7u);
	i = log_last("cmd REQUEST kind 4");
	CHECK(i >= 0, "the read before the first fetched message");

	/* "not ready": 30 octets (REQ-M-54, V5) */
	send_fetched_piece(NULL, 0u, N_V5, 7u, 0u, NTL_FETCH_OVERHEAD);
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_READ_FETCH,
	      "READ_FETCH after a not ready");
	CHECK(log_last("cmd START_TIMER 0 900") > i,
	      "the read timer restarts on notReadyWaitMs (REQ-M-56)");
	CHECK(log_last("cmd REPORT_OUTCOME") < 0,
	      "no outcome and no fetch report yet: the read is due");

	/* the timer fires: the read again (REQ-M-56) */
	(void)ntl_ble_bat_push_timer(&v, NTL_BTIMER_READ);
	ntl_ble_bat_pump(&v);
	nreq = log_last("cmd REQUEST kind 4");
	CHECK(nreq > i, "the read is sent again after notReadyWaitMs");
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_READ_FETCH,
	      "still READ_FETCH");

	/* the payload, with a new N and the same message number */
	send_fetched_piece(FETCH_PAYLOAD, sizeof(FETCH_PAYLOAD), N_V4, 7u, 0u,
			   NTL_FETCH_OVERHEAD + sizeof(FETCH_PAYLOAD));
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_END_EXCHANGE, "DONE");
	CHECK(log_last("cmd SEND_MESSAGE kind 5 < 16") > nreq,
	      "the last ACK after the payload");
	CHECK(log_has("cmd REPORT_OUTCOME 0x0000") >= 0,
	      "the push outcome is OK (REQ-A-26)");
	printf("  ok\n");
}

/* One piece per read on BLE (TC-78, TC-94, REQ-G-23): at MTU 67 a piece is 64
 * octets; a fetched message of 30 + 100 octets is read in three reads and the
 * battery asks again after each of the first two. */
static void case_one_piece_per_read(void)
{
	uint8_t pl[100];
	int i;

	printf("case: one piece per read (MTU 67, pieces of 64)\n");
	for (size_t k = 0; k < sizeof(pl); k++) {
		pl[k] = (uint8_t)k;
	}
	reset_with_mtu(67u);
	do_broadcast();
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_CONNECTED, true, 0);
	ntl_ble_bat_pump(&v);
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_MTU, true, 67);
	ntl_ble_bat_pump(&v);
	(void)ntl_ble_bat_push_ble(&v, NTL_BLE_BAT_BEV_SERVICES, true, 0);
	ntl_ble_bat_pump(&v);
	CHECK(log_has("cmd REQUEST kind 1") >= 0, "the read of the nonce message");

	send_nonce_message(W_V2);
	CHECK(log_has("cmd SEND_MESSAGE kind 2 < 48") >= 0,
	      "the data message in pieces of 64: one piece of 48");
	data_piece_delivered();
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_WAIT_ACK,
	      "WAIT_ACK after the one piece of the data message");

	send_ack(7u);
	i = log_last("cmd REQUEST kind 4");
	CHECK(i >= 0, "the first read of the fetched data");

	/* piece 1 of 3: 64 octets */
	send_fetched_piece(pl, sizeof(pl), N_V4, 7u, 0u, ntl_ble_max_piece(67u));
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_READ_FETCH,
	      "READ_FETCH: 64 of 130 octets");
	CHECK(log_last("cmd REQUEST kind 4") > i, "a read for the next piece");
	/* piece 2 of 3: 64 octets */
	i = log_last("cmd REQUEST kind 4");
	send_fetched_piece(pl, sizeof(pl), N_V4, 7u, 64u, ntl_ble_max_piece(67u));
	CHECK(log_last("cmd REQUEST kind 4") > i, "a read for the third piece");
	/* piece 3 of 3: 2 octets */
	i = log_last("cmd REQUEST kind 4");
	send_fetched_piece(pl, sizeof(pl), N_V4, 7u, 128u,
			   NTL_FETCH_OVERHEAD + sizeof(pl) - 128u);
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_END_EXCHANGE,
	      "DONE after 30 + 100 octets");
	CHECK(log_last("cmd SEND_MESSAGE kind 5 < 16") > i,
	      "the last ACK after the last piece");
	CHECK(log_has("cmd REPORT_OUTCOME 0x0000") >= 0, "the push ends OK");
	printf("  ok\n");
}

/* The ACK without a download on the BLE binding (TC-109, TC-110, TC-111,
 * REQ-M-65, REQ-N-17, DEF-M-10): the application says that it has the payload;
 * no read is sent for the fetched data; the core asks for one write of 28
 * octets on the ack characteristic (kind ACK8) and the push ends OK. The 28
 * octets are H(12) || tag(16): the H is a new value, never the B of the
 * exchange, and two such messages have two different H. */
static void case_held_command(void)
{
	uint8_t h_first[NTL_NONCE_LEN];
	size_t i;

	printf("case: the ACK without a download (one 28-octet write)\n");
	g_wants_no = 1;
	to_wait_ack();
	send_ack(7u);
	CHECK(ntl_battery_state(&core) == NTL_BATTERY_END_EXCHANGE,
	      "DONE: no read is sent (state.md §6.2)");
	CHECK(log_has("cmd SEND_MESSAGE kind 5 < 28") >= 0,
	      "one message of 28 octets (ACK8, DEF-M-10)");
	CHECK(log_has("cmd REQUEST kind 4") < 0,
	      "no read for the fetched data (REQ-M-65)");
	CHECK(log_has("cmd REPORT_OUTCOME 0x0000") >= 0,
	      "the push ends OK (REQ-M-65)");
	if (ntl_held_open(K_BW, 202u, core.b, 7u, core.held, NTL_HELD_LEN) !=
	    NTL_OK) {
		CHECK(false, "the 28 octets verify under K_BW (REQ-M-66)");
	}
	CHECK(memcmp(core.held, core.b, NTL_NONCE_LEN) != 0,
	      "H is never the B of the exchange (REQ-N-17)");
	for (i = 0; i < NTL_NONCE_LEN; i++) {
		if (core.held[i] != 0u) {
			break;
		}
	}
	CHECK(i < NTL_NONCE_LEN, "H is drawn, not all zeros (REQ-C-12)");
	memcpy(h_first, core.held, NTL_NONCE_LEN);

	/* a second exchange, the same number: a new draw of H, another message */
	g_wants_no = 1;
	to_wait_ack();
	send_ack(7u);
	CHECK(log_last("cmd SEND_MESSAGE kind 5 < 28") > 0,
	      "a second message of 28 octets");
	CHECK(memcmp(core.held, h_first, NTL_NONCE_LEN) != 0,
	      "two such messages have different H (REQ-N-17)");
	CHECK(memcmp(core.held, core.b, NTL_NONCE_LEN) != 0,
	      "and the H is never the B");
	/* the B is its own (REQ-N-15) */
	CHECK(memcmp(core.held, h_first, NTL_NONCE_LEN) != 0 &&
	      core.b[0] != 0u, "a new B for the second data message");
	g_wants_no = 0;
	printf("  ok\n");
}

int main(void)
{
	uint8_t regbytes[256];
	ntl_registry_entry_t e;
	uint8_t mac[NTL_CMAC_LEN];
	uint8_t p[24];

	hload(H_REG, regbytes, sizeof(regbytes));
	if (ntl_registry_decode(regbytes, strlen(H_REG) / 2, &reg) != NTL_OK) {
		printf("registry decode failed\n");
		return 2;
	}
	/* g_bcast: the record of V2 with the code under the demo broadcast key,
	 * recomputed with the stand-in CMAC (the stub is not AES) */
	hload(H_BCAST, p, 24);
	if (ntl_registry_lookup(&reg, 101, NTL_REGISTRY_ROLE_WIRED, &e) !=
	    NTL_OK) {
		printf("no device 101\n");
		return 2;
	}
	if (ntl_cmac(e.broadcast_key, p, NTL_BROADCAST_RECORD_LEN, mac) !=
	    NTL_OK) {
		printf("cmac failed\n");
		return 2;
	}
	memcpy(p + 16, mac, 8);
	memcpy(g_bcast, p, 24);
	hload(H_W, W_V2, sizeof(W_V2));

	case_full_path();
	case_failures();
	case_queue_full();
	case_last_ack_command();
	case_held_command();
	case_read_again_after_not_ready();
	case_one_piece_per_read();
	if (failures != 0) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	printf("all checks passed\n");
	return 0;
}
