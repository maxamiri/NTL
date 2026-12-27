/* BLE trace harness: fixed BLE event sequences through the
 * protocol core. One line per event: the commands the core
 * returns, in order, and the state. The crypto primitives are the
 * deterministic stand-ins of stubs.c.
 *
 * The harness sends the messages of spec 1.0.0 (the 21-octet nonce message, the data
 * message of 36 + n, the 18-octet ACK, the refusal byte, the last ACK) and the
 * events of REQ-BC-2 with the peer as a byte string (REQ-BC-9).
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "ntl_types.h"
#include "ntl_bytes.h"
#include "ntl_registry.h"
#include "ntl_store.h"
#include "ntl_session.h"
#include "ntl_codec.h"
#include "ntl_crypto.h"
#include "ntl_binding.h"
#include "ntl_ble.h"

#define EPOCH 1767225600u

/* the kinds of a message of DEF-7 in 1.0.0 (ntl_binding.h) */
#define K_READ ((int)NTL_KIND_READ)
#define K_NONCE_MESSAGE ((int)NTL_KIND_NONCE_MESSAGE)
#define K_DATA ((int)NTL_KIND_DATA)
#define K_ACK ((int)NTL_KIND_ACK)
#define K_FETCHED ((int)NTL_KIND_FETCHED_DATA)
#define K_ACK8 ((int)NTL_KIND_ACK8)
#define K_REFUSAL ((int)NTL_KIND_REFUSAL)

/* ---- helpers ------------------------------------------------------------ */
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

/* ---- store -------------------------------------------------------------- */
/* The store of 1.0.0 (ntl_store.h): the registry file in RAM (the demo
 * registry of conformance.md §3, 134 octets), no kept change, no key. */
static uint8_t g_store_file[256];
static size_t g_store_len;

static bool st_registry_get(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	(void)ctx;
	if (g_store_len == 0 || g_store_len > cap) {
		return false;
	}
	memcpy(buf, g_store_file, g_store_len);
	*len = g_store_len;
	return true;
}

static bool st_registry_commit(void *ctx, const uint8_t *file, size_t len,
			       uint16_t version)
{
	(void)ctx;
	(void)version;
	if (len > sizeof(g_store_file)) {
		return false;
	}
	memcpy(g_store_file, file, len);
	g_store_len = len;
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
	(void)out;
	return false;
}

static bool st_platform_key_put(void *ctx, const uint8_t key[33])
{
	(void)ctx;
	(void)key;
	return false;
}

static const ntl_store_t g_store = {
	.registry_get = st_registry_get,
	.registry_commit = st_registry_commit,
	.changes_get = st_changes_get,
	.changes_append = st_changes_append,
	.platform_key_get = st_platform_key_get,
	.platform_key_put = st_platform_key_put,
	.ctx = NULL,
};

/* ---- fixed test keys, the same for both cores ---------------------------- */
static const uint8_t K_BW[16] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
				  0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
				  0x11, 0x11 };
static const uint8_t K_WB[16] = { 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
				  0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
				  0x22, 0x22 };
/* REQ-C-3: two keys */
static int keys_get(void *ctx, uint32_t peer_id, uint8_t role, uint8_t k_bw[16],
		    uint8_t k_wb[16])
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

/* ---- the demo registry -------------------------------------------------- */
static uint8_t g_regbuf[256];
static ntl_registry_t g_reg;

/* The demo registry of conformance.md §3 (1.0.0): device 101 wired (the
 * gattServiceUUID 1234…ef0, broadcastKey K_bc of the vectors), device 202
 * battery (16 zero octets), version 5, 134 octets. Built from the demo public
 * keys and K_bc of spec/scripts/ntl-vectors.json by tests/ble_trace/expected.py. */
static const char *H_REG =
	"4e544c520200000500020000006500021c4e364de9b0dae6d5cfd5f1aee849548c982529a17187ef4144828db1154f241234567812345678123456789abcdef000112233445566778899aabbccddeeff"
	"000000ca01034081abe6356bd585b3fe8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba75800000000000000000000000000000000";
/* the demo registry file of the test (the store file and the config buffer) */
static void st_reset(void)
{
	hload(H_REG, g_store_file, sizeof(g_store_file));
	g_store_len = strlen(H_REG) / 2;
	memset(g_regbuf, 0, sizeof(g_regbuf));
}
/* the broadcast payload of V2 (conformance.md §2.1) */
static const char *H_BCAST = "6500000000b955692800faff10a70200d2f054be9b525df0";
static const char *H_PAYLOAD = "00b955692800f9ff53041a00";
/* the push payload of V2 (conformance.md §2.1): "NTL1 data 12" */
static const char *H_PAYLOAD7 = "4e544c312064617461203132";
/* the W of V2 (REQ-N-14) */
static const char *H_W = "0102030405060708";
static uint8_t g_bcast[24];
static uint8_t g_nonce[NTL_NONCE_MESSAGE_LEN]; /* the nonce message of the exchange */
static uint8_t g_w[NTL_CHALLENGE_LEN];
static uint8_t g_peer[7] = { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };

/* ---- names -------------------------------------------------------------- */
#define C_WSTOP NTL_WCMD_STOP_BROADCAST
#define C_WSTART NTL_WCMD_RESTART_BROADCAST_IN
#define C_WRETRY NTL_WCMD_RESTART_BROADCAST_IN
#define C_WREFUSE NTL_WCMD_REFUSE
#define C_WCLOSE NTL_WCMD_CLOSE_EXCHANGE
#define C_BOPEN NTL_BCMD_OPEN_EXCHANGE
#define C_BCLOSE NTL_BCMD_CLOSE_EXCHANGE

static const char *wname(int t, size_t len)
{
	(void)len;
	(void)t;
	switch (t) {
	case C_WSTOP:
		return "STOP_BROADCAST";
	case C_WSTART:
		return "START_BROADCAST_IN";
	case C_WREFUSE:
		return "REFUSE";
	case NTL_WCMD_START_TIMER:
		return "START_TIMER";
	case NTL_WCMD_CANCEL_TIMER:
		return "CANCEL_TIMER";
	case C_WCLOSE:
		return "CLOSE_EXCHANGE";
	case NTL_WCMD_DELIVER_DATA:
		return "DELIVER_DATA";
	default:
		return "ATT_WRITE_RSP";
	}
}

static const char *wcode(int t, uint32_t code)
{
	if (t == C_WREFUSE) {
		/* REQ-BC-7: Refuse(NOT_NOW) is the only refusal of the wired
		 * device's machine in 1.0.0 */
		if (code == (uint32_t)NTL_REFUSE_NOT_NOW) {
			return "NOT_NOW";
		}
		return "OTHER";
	}
	return NULL;
}

static const char *bname(int t)
{
	switch (t) {
	case C_BOPEN:
		return "OPEN_EXCHANGE";
	case C_BCLOSE:
		return "CLOSE_EXCHANGE";
	case NTL_BCMD_SEND_MESSAGE:
		return "SEND_MESSAGE";
	case NTL_BCMD_REQUEST:
		return "REQUEST";
	case NTL_BCMD_START_TIMER:
		return "START_TIMER";
	case NTL_BCMD_CANCEL_TIMER:
		return "CANCEL_TIMER";
	case NTL_BCMD_REPORT_OUTCOME:
		return "REPORT_OUTCOME";
	default:
		return "?";
	}
}

static const char *kindname(int k)
{
	switch (k) {
	case NTL_KIND_READ:
		return "READ";
	case NTL_KIND_NONCE_MESSAGE:
		return "NONCE_MESSAGE";
	case NTL_KIND_DATA:
		return "DATA";
	case NTL_KIND_ACK:
		return "ACK";
	case NTL_KIND_FETCHED_DATA:
		return "FETCHED_DATA";
	case NTL_KIND_ACK8:
		return "ACK8";
	case NTL_KIND_REFUSAL:
		return "REFUSAL";
	default:
		return "?";
	}
}

/* The wired side: globals, print, the event helpers. */
static ntl_wired_t w;
static ntl_wired_config_t wcfg;
static uint8_t conn1[7] = { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
static uint8_t conn2[7] = { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xfe };

static uint32_t epoch_now(void *ctx)
{
	(void)ctx;
	return EPOCH;
}

static void print_w(const char *name, const ntl_wcommands_t *c)
{
	printf("W %-26s [", name);
	for (size_t i = 0; i < c->count; i++) {
		const ntl_wcommand_t *x = &c->cmd[i];
		if (i != 0) {
			printf(" ");
		}
		switch (x->type) {
		case NTL_WCMD_STOP_BROADCAST:
			printf("STOP_BROADCAST");
			break;
		case NTL_WCMD_RESTART_BROADCAST_IN:
			printf("RESTART_BROADCAST_IN[%llu]",
			       (unsigned long long)x->arg);
			break;
		case NTL_WCMD_SEND_MESSAGE:
			printf("SEND_MESSAGE(%s)<%u>",
			       kindname((int)x->kind), (unsigned)x->len);
			break;
		case NTL_WCMD_REFUSE:
			printf("REFUSE(%s)", wcode((int)x->type, x->code));
			break;
		case NTL_WCMD_START_TIMER:
			printf("START_TIMER{timer%u}[%llu]", (unsigned)x->code,
			       (unsigned long long)x->arg);
			break;
		case NTL_WCMD_CANCEL_TIMER:
			printf("CANCEL_TIMER{timer%u}", (unsigned)x->code);
			break;
		case NTL_WCMD_CLOSE_EXCHANGE:
			printf("CLOSE_EXCHANGE");
			break;
		case NTL_WCMD_DELIVER_DATA:
			printf("DELIVER_DATA<%u>(sender %u rv %u)",
			       (unsigned)x->len, (unsigned)x->sender_id,
			       (unsigned)x->registry_version);
			break;
		case NTL_WCMD_DELIVERY:
			printf("DELIVERY(%u %u %u)", (unsigned)x->battery_id,
			       (unsigned)x->message_number,
			       (unsigned)x->delivered);
			break;
		default:
			printf("CMD%d", (int)x->type);
			break;
		}
	}
	printf("]\n");
}

static void w_emit(const char *name, ntl_wevent_t *ev)
{
	print_w(name, ntl_wired_handle(&w, ev));
}

static void w_init(void)
{
	st_reset();
	memset(&wcfg, 0, sizeof(wcfg));
	wcfg.own_id = 101;
	wcfg.keys = keys_get;
	wcfg.key_ctx = NULL;
	wcfg.registry_buf = g_regbuf;
	wcfg.registry_cap = sizeof(g_regbuf);
	wcfg.store = &g_store;
	wcfg.time_now = epoch_now;
	wcfg.time_ctx = NULL;
	wcfg.params.broadcast_period_ms = 1000u;
	wcfg.params.broadcast_restart_after_exchange_ms = 2000u;
	wcfg.params.setup_timeout_ms = 0u; /* the default 30000 (REQ-S-3) */
	wcfg.params.idle_timeout_ms = 0u;  /* the default 10000 (REQ-S-3) */
	wcfg.binding = ntl_ble_binding(247u);
	ntl_wired_init(&w, &wcfg);
	ntl_wired_set_position(&w, 100000, 200000);
}

static void w_open(void)
{
	ntl_wevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_EXCHANGE_OPENED;
	ev.peer = conn1;
	ev.peer_len = 7;
	w_emit("exchange_opened", &ev);
}

/* a read of the nonce / fetch characteristic (Requested, REQ-G-20) */
static void w_read(const char *label)
{
	ntl_wevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_REQUESTED;
	ev.peer = conn1;
	ev.peer_len = 7;
	ev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
	w_emit(label, &ev);
}

static void w_read_nonce(const char *label)
{
	ntl_wevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_REQUESTED;
	ev.peer = conn1;
	ev.peer_len = 7;
	w_emit(label, &ev);
	/* the nonce message the wired device sent (its W at offset 5) */
	if (w.out.count > 0 && w.out.cmd[0].type == NTL_WCMD_SEND_MESSAGE &&
	    w.out.cmd[0].kind == (uint8_t)NTL_KIND_NONCE_MESSAGE &&
	    w.out.cmd[0].data != NULL &&
	    w.out.cmd[0].len == NTL_NONCE_MESSAGE_LEN) {
		memcpy(g_nonce, w.out.cmd[0].data, NTL_NONCE_MESSAGE_LEN);
	}
}

static void w_data_bytes(const uint8_t *msg, size_t len)
{
	ntl_wevent_t ev;

	memset(&ev, 0, sizeof(ev));
	/* REQ-G-22: one ATT write per piece, at most maxPiece(MTU) octets */
	size_t piece = wcfg.binding.max_piece;
	size_t off = 0;

	while (off < len) {
		size_t take = len - off < piece ? len - off : piece;

		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_WEV_MESSAGE_RECEIVED;
		ev.peer = conn1;
		ev.peer_len = 7;
		ev.kind = (uint8_t)NTL_KIND_DATA;
		ev.data = msg + off;
		ev.len = take;
		w_emit("message_received_data", &ev);
		off += take;
	}
}

static void w_data(const char *hex, size_t len)
{
	uint8_t msg[40];

	hload(hex, msg, len);
	w_data_bytes(msg, len);
}

static uint8_t g_data7[NTL_DATA_OVERHEAD + 12];

/* 1.0.0: a DATA message of the battery device (DEF-M-4): u32le(batteryId) ||
 * registry version 2 || B(12) || length(2) || ciphertext(n) || tag(16), 36 +
 * 12 octets, sealed with the stand-in crypto under K_BW with the W of the
 * exchange (REQ-M-19). */
static void w_data7(void)
{
	uint8_t pl[12];
	uint8_t b[NTL_NONCE_LEN];

	hload(H_PAYLOAD7, pl, sizeof(pl));
	memset(b, 0x77, sizeof(b));
	if (ntl_data_seal(K_BW, 202u, 5u, b, 101u, g_nonce + 5, pl, sizeof(pl),
			  g_data7, sizeof(g_data7)) != NTL_OK) {
		fprintf(stderr, "data seal failed\n");
	}
	w_data_bytes(g_data7, NTL_DATA_OVERHEAD + sizeof(pl));
}

static void w_write_ok(const char *label)
{
	ntl_wevent_t ev;

	/* REQ-G-20: MessageDelivered(DATA) for an ATT_WRITE_RSP of a piece */
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_MESSAGE_DELIVERED;
	ev.peer = conn1;
	ev.peer_len = 7;
	ev.kind = (uint8_t)NTL_KIND_DATA;
	w_emit(label, &ev);
}

static void w_data_ok(void)
{
	ntl_wevent_t ev;

	/* the MessageDelivered(DATA) is w_write_ok() */
	(void)ev;
}

static void w_timer(int which)
{
	ntl_wevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_TIMER_FIRED;
	ev.timer = (uint8_t)which;
	w_emit(which ? "timer_idle" : "timer_setup", &ev);
}

static void w_closed(void)
{
	ntl_wevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_EXCHANGE_CLOSED;
	ev.peer = conn1;
	ev.peer_len = 7;
	w_emit("exchange_closed", &ev);
}

static void w_adv_failed(void)
{
	ntl_wevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_BROADCAST_FAILED;
	w_emit("broadcast_failed", &ev);
}

/* ---- the battery side --------------------------------------------------- */
#define T_READ 0
#define T_WRITE 1
#define T_ACK 2
#define T_COOLDOWN 3
static ntl_battery_t b;
static ntl_battery_config_t bcfg;
static const uint32_t g_backoff[2] = { 1000u, 2000u };

static void print_b(const char *name, const ntl_bcommands_t *c)
{
	printf("B %-26s [", name);
	for (size_t i = 0; i < c->count; i++) {
		const ntl_bcommand_t *x = &c->cmd[i];

		if (i != 0) {
			printf(" ");
		}
		switch (x->type) {
		case NTL_BCMD_OPEN_EXCHANGE:
			printf("OPEN_EXCHANGE(dev %u)",
			       (unsigned)x->device_id);
			break;
		case NTL_BCMD_CLOSE_EXCHANGE:
			printf("CLOSE_EXCHANGE");
			break;
		case NTL_BCMD_SEND_MESSAGE:
			printf("SEND_MESSAGE(%s)<%u>", kindname((int)x->kind),
			       (unsigned)x->len);
			break;
		case NTL_BCMD_REQUEST:
			printf("REQUEST(%s)", kindname((int)x->kind));
			break;
		case NTL_BCMD_START_TIMER:
			printf("START_TIMER{timer%u}[%llu]", (unsigned)x->code,
			       (unsigned long long)x->arg);
			break;
		case NTL_BCMD_CANCEL_TIMER:
			printf("CANCEL_TIMER{timer%u}", (unsigned)x->code);
			break;
		case NTL_BCMD_REPORT_OUTCOME:
			printf("REPORT_OUTCOME(0x%04x)",
			       (unsigned)x->arg);
			break;
		default:
			printf("CMD%d", (int)x->type);
			break;
		}
	}
	printf("]\n");
}

static void b_emit(const char *name, ntl_bevent_t *ev)
{
	print_b(name, ntl_battery_handle(&b, ev));
}

static const char *wstate(void)
{
	switch (ntl_wired_state(&w)) {
	case NTL_WIRED_BROADCASTING:
		return "BROADCASTING";
	case NTL_WIRED_EXCHANGE_OPEN:
		return "EXCHANGE_OPEN";
	case NTL_WIRED_NONCE_ISSUED:
		return "NONCE_ISSUED";
	case NTL_WIRED_RECEIVING:
		return "RECEIVING";
	case NTL_WIRED_FETCHING:
		return "FETCHING";
	case NTL_WIRED_VALIDATED:
		return "VALIDATED";
	case NTL_WIRED_ACK_SENT:
		return "ACK_SENT";
	case NTL_WIRED_REJECTED:
		return "REJECTED";
	default:
		return "?";
	}
}

static const char *bstate(void)
{
	switch (ntl_battery_state(&b)) {
	case NTL_BATTERY_LISTENING:
		return "LISTENING";
	case NTL_BATTERY_CANDIDATE:
		return "CANDIDATE";
	case NTL_BATTERY_READ_FETCH:
		return "READ_FETCH";
	case NTL_BATTERY_READ_NONCE:
		return "READ_NONCE";
	case NTL_BATTERY_SENDING:
		return "SENDING";
	case NTL_BATTERY_WAIT_ACK:
		return "WAIT_ACK";
	case NTL_BATTERY_DONE:
		return "DONE";
	case NTL_BATTERY_END_EXCHANGE:
		return "END_EXCHANGE";
	case NTL_BATTERY_COOLDOWN:
		return "COOLDOWN";
	default:
		return "?";
	}
}

static void b_init(void)
{
	uint8_t pl[12];

	(void)wstate;
	(void)bstate;
	st_reset();
	memset(&bcfg, 0, sizeof(bcfg));
	bcfg.own_id = 202;
	bcfg.keys = keys_get;
	bcfg.key_ctx = NULL;
	bcfg.registry_buf = g_regbuf;
	bcfg.registry_cap = sizeof(g_regbuf);
	bcfg.store = &g_store;
	bcfg.params.scan_window_ms = 1000u;
	bcfg.params.scan_period_ms = 10000u;
	bcfg.params.read_timeout_ms = 5000u;
	bcfg.params.write_timeout_ms = 5000u;
	bcfg.params.ack_timeout_ms = 5000u;
	bcfg.params.cooldown_ms = 8000u;
	bcfg.params.retry_max = 2u;
	bcfg.params.backoff_ms = g_backoff;
	bcfg.params.not_ready_max = 0u;
	bcfg.params.not_ready_wait_ms = 0u;
	bcfg.binding = ntl_ble_binding(247u);
	ntl_battery_init(&b, &bcfg);
	hload(H_PAYLOAD7, pl, sizeof(pl));
	(void)ntl_battery_submit(&b, pl, 12);
}

static void b_broadcast(void)
{
	ntl_bevent_t ev;
	uint8_t payload[24];
	uint8_t addr[7] = { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };

	memcpy(payload, g_bcast, 24);
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_BROADCAST;
	ev.data = payload;
	ev.len = 24;
	memcpy(ev.addr, addr, 7);
	ev.addr_len = 7;
	ev.rssi = -40;
	b_emit("broadcast", &ev);
}

static void b_opened(void)
{
	ntl_bevent_t ev;
	uint8_t addr[7] = { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_EXCHANGE_OPENED;
	memcpy(ev.addr, addr, 7);
	ev.addr_len = 7;
	b_emit("exchange_opened", &ev);
}

static void b_mtu(void)
{
}

static void b_services(void)
{
}

static void b_write_ok(const char *label, int kind)
{
	ntl_bevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_DELIVERED;
	ev.kind = (uint8_t)kind;
	b_emit(label, &ev);
}

static void b_read_info(void)
{
}

static void b_read_nonce(void)
{
	ntl_bevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)K_NONCE_MESSAGE;
	ev.data = g_nonce;
	ev.len = NTL_NONCE_MESSAGE_LEN;
	b_emit("read_nonce_frame", &ev);
}

/* the ACK message of the exchange, sealed with the stand-in crypto */
static void b_notify_ack(void)
{
	ntl_bevent_t ev;
	uint8_t ack[NTL_ACK_LEN];
	uint8_t hash[NTL_SHA256_LEN];

	/* REQ-M-32: message number 0, tag over SHA-256(data), the W and the B
	 * of the exchange; the number is 0: nothing to fetch (REQ-M-52) */
	(void)hash;
	if (ntl_ack_seal(K_WB, b.b, 101u, b.w, b.payload_hash, 0u, ack) !=
	    NTL_OK) {
		fprintf(stderr, "ack seal failed\n");
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)K_ACK;
	ev.data = ack;
	ev.len = NTL_ACK_LEN;
	b_emit("notification_ack", &ev);
}

static void b_notify_bad_ack(void)
{
	uint8_t ack[NTL_ACK_LEN];
	ntl_bevent_t ev;

	memset(ack, 0xA5, sizeof(ack));
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)K_ACK;
	ev.data = ack;
	ev.len = NTL_ACK_LEN;
	b_emit("notification_ack_bad", &ev);
}

static void b_notify_status(uint8_t octet)
{
	uint8_t st[1];
	ntl_bevent_t ev;

	/* 1.0.0: the refusal byte (DEF-M-6, §3.8): 1 octet, the kind REFUSAL */
	st[0] = octet;
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)K_REFUSAL;
	ev.data = st;
	ev.len = 1;
	b_emit("notification_refusal_byte", &ev);
}

static void b_timer(int which)
{
	ntl_bevent_t ev;
	char nm[32];

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_TIMER_FIRED;
	ev.timer = (uint8_t)which;
	snprintf(nm, sizeof(nm), "timer_%d", which);
	b_emit(nm, &ev);
}

static void b_closed(void)
{
	ntl_bevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_EXCHANGE_CLOSED;
	b_emit("exchange_closed", &ev);
}

static void b_lost_issued(int kind, bool issued)
{
	ntl_bevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_DELIVERY_FAILED;
	ev.kind = (uint8_t)kind;
	ev.issued = issued;
	b_emit("disconnected", &ev);
}

static void b_lost(void)
{
	/* the kind the core takes for a lost link in READ_NONCE (state.md
	 * 6.2: DeliveryFailed): the read of the pushed binding (802.15.4,
	 * ntl_binding.h: READ). The BLE adapter sends NONCE_MESSAGE instead
	 * (ntl_ble_bat.c lost_kind()) and the core drops that event: the
	 * fault reported with the case case_failures of tests/ble_bat. */
	b_lost_issued(K_READ, false);
}

static void b_lost_kind(int kind)
{
	b_lost_issued(kind, false);
}

/* on BLE a notification carries no kind octet; a
 * notification of another length in WAIT_ACK is still PROTOCOL (REQ-S-12). */
static void b_notify_other_length(void)
{
	uint8_t data[3] = { 0x04, 0x00, 0x01 };
	ntl_bevent_t ev;

	memset(&ev, 0, sizeof(ev));
	/* 1.0.0: a refusal byte of another length (3 octets): PROTOCOL
	 * (state.md 6.2 WAIT_ACK row, REQ-S-4) */
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)K_REFUSAL;
	ev.data = data;
	ev.len = sizeof(data);
	b_emit("notification_3_octets", &ev);
}

static void b_refused(const char *label, int kind, uint8_t att)
{
	ntl_bevent_t ev;

	memset(&ev, 0, sizeof(ev));
	/* 1.0.0: the read was refused (REQ-BC-7, REQ-S-4 READ_NONCE row:
	 * outcome PROTOCOL) */
	(void)att;
	ev.type = NTL_BEV_REFUSED;
	ev.kind = (uint8_t)kind;
	b_emit(label, &ev);
}

/* ---- the scenarios ------------------------------------------------------ */
static void w_full(void)
{
	w_init();
	printf("# W-full\n");
	w_open();
	w_read("read_nonce_message");
	w_data7();
	w_write_ok("write_ok_data");
	w_data_ok();
	w_closed();
}

static void w_refusals(void)
{
	w_init();
	printf("# W-refuse-in-ack-sent\n");
	w_open();
	/* the data message, the ACK with number 0, then a read: refused NOT_NOW
	 * (state.md 6.1 ACK_SENT row; REQ-G-12) */
	w_read("read_nonce_message");
	w_data7();
	w_write_ok("write_ok_data");
	w_read("read_after_ack_with_number_0");
	w_init();
	printf("# W-data-with-no-nonce\n");
	w_open();
	/* a data message with no W outstanding: the refusal byte 3
	 * (REQ-M-21 step 3) */
	w_data7();
}

static void w_timeouts(void)
{
	w_init();
	printf("# W-timer-setup\n");
	w_open();
	w_timer(0);
	w_init();
	printf("# W-timer-idle-in-exchange-open\n");
	w_open();
	w_read("read_nonce_message");
	w_timer(1);
	w_init();
	printf("# W-timer-idle-in-nonce-issued\n");
	w_open();
	w_read("read_nonce_message");
	w_data7();
	w_timer(1);
}

static void w_closings(void)
{
	w_init();
	printf("# W-closed-in-exchange-open\n");
	w_open();
	w_closed();
	w_init();
	printf("# W-closed-in-nonce-issued\n");
	w_open();
	w_read("read_nonce_message");
	w_closed();
	w_init();
	printf("# W-closed-in-ack-sent\n");
	w_open();
	w_read("read_nonce_message");
	w_data7();
	w_write_ok("write_ok_data");
	w_closed();
	w_init();
	printf("# W-closed-in-broadcasting\n");
	w_closed();
	printf("# W-broadcast-failed\n");
	w_adv_failed();
	w_adv_failed();
}

/* 1.0.0: ExchangeOpened puts the battery in READ_NONCE and it asks for the
 * nonce message (Requested(NONCE_MESSAGE), REQ-S-4) */
static void b_step_to_read_nonce(void)
{
	b_broadcast();
	b_opened();
}

static void b_full(void)
{
	b_init();
	printf("# B-full\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_write_ok("write_ok_data", K_DATA);
	b_notify_ack();
	b_closed();
	b_timer(T_COOLDOWN);
}

static void b_refusals(void)
{
	b_init();
	printf("# B-refuse-not-now-on-info-request\n");
	/* 1.0.0: the read refused (REQ-BC-7, the only refusal of the wired
	 * device's machine): outcome PROTOCOL (state.md 6.2 READ_NONCE) */
	b_step_to_read_nonce();
	b_refused("refused_not_now", K_NONCE_MESSAGE, 0x80u);
	b_init();
	printf("# B-status-bad-state-after-data\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_write_ok("write_ok_data", K_DATA);
	b_notify_status(0x03);
	b_init();
	printf("# B-refused-on-data\n");
	b_step_to_read_nonce();
	b_read_nonce();
	/* the binding refused the first piece at once: DeliveryFailed(DATA,
	 * issued=false) in SENDING (state.md 6.2 SENDING row, REQ-S-6) */
	b_lost_issued(K_DATA, false);
	b_init();
	printf("# B-bad-tag-on-ack\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_write_ok("write_ok_data", K_DATA);
	b_notify_bad_ack();
}

static void b_timeouts(void)
{
	b_init();
	printf("# B-timer-read-in-read-nonce\n");
	b_step_to_read_nonce();
	b_timer(T_READ);
	b_init();
	printf("# B-timer-write-in-sending\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_timer(T_WRITE);
	b_init();
	printf("# B-timer-ack-in-wait-ack\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_write_ok("write_ok_data", K_DATA);
	b_timer(T_ACK);
	b_init();
	printf("# B-timer-cooldown\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_write_ok("write_ok_data", K_DATA);
	b_notify_ack();
	b_closed();
	b_timer(T_COOLDOWN);
}

static void b_losts(void)
{
	b_init();
	printf("# B-lost-in-candidate\n");
	b_broadcast();
	b_opened();
	b_lost();
	b_init();
	printf("# B-lost-in-read-nonce\n");
	b_step_to_read_nonce();
	b_lost();
	b_init();
	printf("# B-lost-in-sending\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_lost_issued(K_DATA, true);
	b_init();
	printf("# B-lost-in-wait-ack\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_write_ok("write_ok_data", K_DATA);
	b_lost_issued(K_DATA, true);
	b_init();
	printf("# B-lost-in-end-exchange\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_write_ok("write_ok_data", K_DATA);
	b_notify_ack();
	b_lost();
	b_init();
	printf("# B-lost-in-listening\n");
	b_lost();
}

/* REQ-S-11: the ACK arrives before the write response of the DATA message. */
static void b_req_s_11(void)
{
	b_init();
	printf("# B-ack-before-write-response\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_notify_ack();
	b_write_ok("write_response_after", K_DATA);
}

/* REQ-S-12: a notification of another length in WAIT_ACK. */
static void b_req_s_12(void)
{
	b_init();
	printf("# B-notification-other-length-in-wait-ack\n");
	b_step_to_read_nonce();
	b_read_nonce();
	b_write_ok("write_ok_data", K_DATA);
	b_notify_other_length();
}

int main(void)
{
	uint8_t p[24];
	ntl_registry_entry_t e;

	hload(H_REG, g_store_file, sizeof(g_store_file));
	g_store_len = strlen(H_REG) / 2;
	memset(g_regbuf, 0, sizeof(g_regbuf));
	if (ntl_registry_decode(g_store_file, g_store_len, &g_reg) != NTL_OK) {
		fprintf(stderr, "registry decode failed\n");
		return 1;
	}
	if (ntl_registry_lookup(&g_reg, 101, NTL_REGISTRY_ROLE_WIRED, &e) !=
	    NTL_OK) {
		fprintf(stderr, "no device 101 in the registry\n");
		return 1;
	}
	/* the broadcast payload of V2: the 16-octet record with its MAC8
	 * recomputed with the stand-in CMAC under the demo broadcast key (the
	 * stub is not AES) */
	hload(H_BCAST, p, 24);
	{
		uint8_t mac[NTL_CMAC_LEN];

		if (ntl_cmac(e.broadcast_key, p, NTL_BROADCAST_RECORD_LEN,
			     mac) != NTL_OK) {
			fprintf(stderr, "cmac failed\n");
			return 1;
		}
		memcpy(p + 16, mac, 8);
	}
	memcpy(g_bcast, p, 24);
	/* the nonce message the battery device reads (DEF-M-2, REQ-M-41):
	 * version 0x01, wired device 101, the W of V2, the code under K_bc */
	hload(H_W, g_w, NTL_CHALLENGE_LEN);
	if (ntl_nonce_message_encode(NTL_PROTOCOL_VERSION, 101u, g_w,
				     e.broadcast_key, g_nonce) != NTL_OK) {
		fprintf(stderr, "nonce message encode failed\n");
		return 1;
	}
	(void)p;

	w_full();
	w_refusals();
	w_timeouts();
	w_closings();
	b_full();
	b_refusals();
	b_timeouts();
	b_losts();
	b_req_s_11();
	b_req_s_12();
	return 0;
}
