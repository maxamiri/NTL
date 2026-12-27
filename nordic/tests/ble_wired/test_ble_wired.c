/*
 * Host test of the BLE wired device's request path (src/ntl/ntl_ble_wired.c,
 * what app_wired.c uses): the exchange opened, the read (the nonce message),
 * the DATA message, a request of another connection, the refusals, and the
 * 1.0.0 fetch on BLE: the fetched data in pieces, the read again after "not
 * ready", and the last ACK on the ack characteristic. Fakes stand in for the
 * Bluetooth call (the connection identity) and for the crypto primitives; the
 * core (ntl_wired_session.c) is the real one.
 *
 * Also checked: the 21-octet nonce message under K_bc, the data message 36 + n in
 * pieces, the 18-octet ACK, the fetched data and the refusal byte.
 *
 *   sh tests/ble_wired/run.sh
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
#include "ntl_ble_wired.h"
#include "ntl_crypto.h"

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

/* the wired device's clock (REQ-A-1, DEF-4): the time of V2 */
static uint32_t time_now(void *ctx)
{
	(void)ctx;
	return 1767225600u;
}

/* The store of 1.0.0 (ntl_store.h): the registry file only. The wired device
 * keeps no signed change in these tests (changes_get is empty). The commits
 * are counted: an exchange stores nothing. */
static uint8_t st_file[256];
static size_t st_file_len;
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
	(void)out;
	return false;
}

static bool st_platform_key_put(void *ctx, const uint8_t key[33])
{
	(void)ctx;
	(void)key;
	return false;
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

/* The demo registry of conformance.md §3 (1.0.0): device 101 wired (the
 * gattServiceUUID of the test 1234…ef0, the broadcastKey K_bc of the vectors),
 * device 202 battery (16 zero octets), version 5, 134 octets. Built from the
 * demo public keys and K_bc of spec/scripts/ntl-vectors.json by
 * tests/ble_wired/expected.py (the script does not use the core). */
static const char *H_REG =
	"4e544c520200000500020000006500021c4e364de9b0dae6d5cfd5f1aee849548c982529a17187ef4144828db1154f241234567812345678123456789abcdef000112233445566778899aabbccddeeff"
	"000000ca01034081abe6356bd585b3fe8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba75800000000000000000000000000000000";
/* the push payload of V2: "NTL1 data 12" */
static const char *H_PAYLOAD = "4e544c312064617461203132";
/* the B of V2 and the fetched payload of V4 (conformance.md §2.1) */
static const char *H_B = "0f1e2d3c4b5a69788796a5b4";
static const char *H_FETCHED = "404142434445464748494a4b4c4d4e4f50515253";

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

#define LOG_MAX 32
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

#define CHECK(cond, msg)                                                       \
	do {                                                                   \
		if (!(cond)) {                                                 \
			printf("FAIL: %s (line %d)\n", msg, __LINE__);         \
			failures++;                                            \
		}                                                              \
	} while (0)

static ntl_wired_t w;
static uint8_t peer1[7] = { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
static uint8_t peer2[7] = { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xfe };
static uint16_t g_mtu = 247u;

/* what app_wired.c's wired_exec does with the commands (the part we check) */
static void on_cmds(void *ctx, const ntl_wcommands_t *cmds)
{
	(void)ctx;
	for (size_t i = 0; i < cmds->count; i++) {
		const ntl_wcommand_t *c = &cmds->cmd[i];

		switch (c->type) {
		case NTL_WCMD_STOP_BROADCAST:
			logf_("cmd STOP_BROADCAST");
			break;
		case NTL_WCMD_RESTART_BROADCAST_IN:
			logf_("cmd RESTART_BROADCAST_IN %llu",
			      (unsigned long long)c->arg);
			break;
		case NTL_WCMD_SEND_MESSAGE:
			logf_("cmd SEND_MESSAGE kind %u < %u",
			      (unsigned)c->kind, (unsigned)c->len);
			if (c->kind == (uint8_t)NTL_KIND_ACK &&
			    c->data != NULL && c->len == NTL_ACK_LEN) {
				logf_("cmd ACK number %u",
				      (unsigned)ntl_get_u16le(c->data));
			}
			break;
		case NTL_WCMD_REFUSE:
			logf_("cmd REFUSE %u", (unsigned)c->code);
			break;
		case NTL_WCMD_START_TIMER:
			logf_("cmd START_TIMER %u %llu", (unsigned)c->code,
			      (unsigned long long)c->arg);
			break;
		case NTL_WCMD_CANCEL_TIMER:
			logf_("cmd CANCEL_TIMER %u", (unsigned)c->code);
			break;
		case NTL_WCMD_CLOSE_EXCHANGE:
			logf_("cmd CLOSE_EXCHANGE");
			break;
		case NTL_WCMD_DELIVER_DATA:
			logf_("cmd DELIVER_DATA < %u sender %u rv %u",
			      (unsigned)c->len, (unsigned)c->sender_id,
			      (unsigned)c->registry_version);
			break;
		case NTL_WCMD_DELIVERY:
			logf_("cmd DELIVERY %u %u %u",
			      (unsigned)c->battery_id,
			      (unsigned)c->message_number,
			      (unsigned)c->delivered);
			break;
		default:
			logf_("cmd %u", (unsigned)c->type);
			break;
		}
	}
}

static uint8_t regbuf[256];

static void reset_with_mtu(uint16_t mtu)
{
	ntl_wired_config_t cfg;

	memset(st_file, 0, sizeof(st_file));
	hload(H_REG, st_file, sizeof(st_file));
	st_file_len = strlen(H_REG) / 2;
	st_writes = 0;
	memset(regbuf, 0, sizeof(regbuf));
	log_n = 0;
	g_mtu = mtu;
	memset(&cfg, 0, sizeof(cfg));
	cfg.own_id = 101;
	cfg.registry_buf = regbuf;
	cfg.registry_cap = sizeof(regbuf);
	cfg.store = &store;
	cfg.keys = keys_get;
	cfg.time_now = time_now;
	cfg.params.broadcast_period_ms = 1000u;
	cfg.params.broadcast_restart_after_exchange_ms = 2000u;
	cfg.params.setup_timeout_ms = 0u; /* the default 30000 (REQ-S-3) */
	cfg.params.idle_timeout_ms = 0u;  /* the default 10000 (REQ-S-3) */
	cfg.binding = ntl_ble_binding(mtu);
	ntl_wired_init(&w, &cfg);
	ntl_wired_set_position(&w, 100000, 200000);
}

static void reset_wired(void)
{
	reset_with_mtu(247u);
}

/* ExchangeOpened(peer): what the GATT server reports at the connection.
 * 1.0.0: ntl_ble_wired_request() is the request path only (ntl_ble_wired.h:
 * a data piece, a read); the connection events go to the core the way
 * app_wired.c does it, through ntl_wired_handle(). */
static void ev_exchange_opened(const uint8_t *peer)
{
	ntl_wevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_EXCHANGE_OPENED;
	ev.peer = peer;
	ev.peer_len = 7;
	on_cmds(NULL, ntl_wired_handle(&w, &ev));
}

/* one read of the nonce / fetch characteristic (Requested on a pulled
 * binding); the reply is the nonce message or one piece of the fetched data */
static void ev_read(const uint8_t *peer, ntl_ble_wired_reply_t *r)
{
	ntl_wevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_REQUESTED;
	ev.peer = peer;
	ev.peer_len = 7;
	ntl_ble_wired_request(&w, &ev, g_mtu, r, on_cmds, NULL);
}

/* one ATT_WRITE_REQ of the data or the ack characteristic: one piece */
static void ev_write(const uint8_t *peer, uint8_t kind, const uint8_t *data,
		     size_t len, ntl_ble_wired_reply_t *r)
{
	ntl_wevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_MESSAGE_RECEIVED;
	ev.peer = peer;
	ev.peer_len = 7;
	ev.kind = kind;
	ev.data = data;
	ev.len = len;
	ntl_ble_wired_request(&w, &ev, g_mtu, r, on_cmds, NULL);
}

static uint8_t B_V2[NTL_NONCE_LEN];      /* the B of V2 (hload of H_B) */
static uint8_t FETCH_PAYLOAD[20];        /* the fetched payload of V4 */

/* The data message of V2 (36 + 12 octets, REQ-M-19) sealed with the stand-in
 * crypto with the W of the nonce message and the B of V2. */
static void mk_data(const uint8_t w[NTL_CHALLENGE_LEN],
		    uint8_t out[NTL_DATA_OVERHEAD + 12])
{
	uint8_t pl[12];

	hload(H_PAYLOAD, pl, sizeof(pl));
	if (ntl_data_seal(K_BW, 202u, 5u, B_V2, 101u, w, pl, sizeof(pl), out,
			  NTL_DATA_OVERHEAD + sizeof(pl)) != NTL_OK) {
		printf("FAIL: data seal\n");
		failures++;
	}
}

/* The exchange up to the ACK: ExchangeOpened, the read of the nonce message,
 * the DATA message (one piece of 48 octets at MTU 247). Before the data, the
 * offer of `number` (if any) is given. frame receives the nonce message. */
static void to_ack(const uint8_t *offer, size_t offer_len, uint16_t number,
		   uint8_t frame[NTL_NONCE_MESSAGE_LEN])
{
	ntl_ble_wired_reply_t r;
	uint8_t data[NTL_DATA_OVERHEAD + 12];

	ev_exchange_opened(peer1);
	if (number != 0u) {
		if (ntl_wired_offer(&w, 202u, number, offer, offer_len) !=
		    NTL_OK) {
			printf("FAIL: offer\n");
			failures++;
		}
	}
	ev_read(peer1, &r);
	memcpy(frame, r.buf, r.len);
	mk_data(frame + 5, data);
	ev_write(peer1, (uint8_t)NTL_KIND_DATA, data, sizeof(data), &r);
}

/* one request of the GATT server: ExchangeOpened, the read of the nonce
 * message, the DATA message, the ACK. */
static void case_full(void)
{
	uint8_t data[NTL_DATA_OVERHEAD + 12];
	uint8_t frame[NTL_NONCE_MESSAGE_LEN];
	ntl_ble_wired_reply_t r;

	printf("case: exchange opened, the read (nonce message), DATA, ACK, lost link\n");
	reset_wired();
	ev_exchange_opened(peer1);
	CHECK(log_has("cmd STOP_BROADCAST") >= 0, "broadcast stopped");
	CHECK(log_has("cmd START_TIMER 0 30000") >= 0, "setup timer started (REQ-S-3)");

	/* the first read of the exchange: the 21-octet nonce message (REQ-G-23) */
	ev_read(peer1, &r);
	CHECK(r.has_reply && r.len == NTL_NONCE_MESSAGE_LEN,
	      "the 21-octet nonce message (DEF-M-2)");
	CHECK(r.buf[0] == 0x01, "the protocol version octet 0x01 (REQ-B-4)");
	CHECK(ntl_get_u32be(r.buf + 1) == 101u, "the wired device ID 101");
	CHECK(log_has("cmd SEND_MESSAGE kind 1 < 21") >= 0,
	      "the nonce message sent (NONCE_MESSAGE)");
	CHECK(w.state == NTL_WIRED_NONCE_ISSUED, "state NONCE_ISSUED");
	CHECK(st_writes == 0, "the wired device stores nothing");
	memcpy(frame, r.buf, sizeof(frame));

	/* a second read in the exchange: Refuse(NOT_NOW) -> 0x80 (REQ-N-13) */
	ev_read(peer1, &r);
	CHECK(!r.has_reply && r.att_error == (int)NTL_BLE_ATT_ERROR_APPLICATION,
	      "a second read in the exchange: 0x80 (REQ-N-13)");

	/* the DATA message: the piece of 36 + 12 octets (REQ-M-19) */
	mk_data(frame + 5, data);
	ev_write(peer1, (uint8_t)NTL_KIND_DATA, data, sizeof(data), &r);
	CHECK(!r.has_reply && r.att_error == 0, "DATA write: no reply (ATT_WRITE_RSP)");
	CHECK(log_has("cmd SEND_MESSAGE kind 3 < 18") >= 0,
	      "the ACK of 18 octets (DEF-M-5)");
	CHECK(log_has("cmd ACK number 0") >= 0,
	      "the ACK carries the message number 0 (no offer, REQ-M-63)");
	CHECK(log_has("cmd DELIVER_DATA < 12 sender 202 rv 5") >= 0,
	      "the payload delivered (REQ-A-12)");
	CHECK(st_writes == 0, "nothing of the exchange is stored");
	printf("  ok\n");
}

/* a request of another connection, and the refusals */
static void case_other_connection_and_refusals(void)
{
	uint8_t over[NTL_BLE_MAX_ATTRIBUTE_VALUE + 1];
	ntl_ble_wired_reply_t r;

	printf("case: a request of another connection, and the refusals\n");
	reset_wired();
	/* no exchange at all: a request belongs to no session; the answer of a
	 * read in BROADCASTING is 0x80 (REQ-G-12) */
	ev_read(peer1, &r);
	CHECK(r.no_session && r.att_error == (int)NTL_BLE_ATT_ERROR_APPLICATION,
	      "a read with no exchange: not now, no state");

	/* an exchange on connection 1; a read of connection 2 */
	reset_wired();
	ev_exchange_opened(peer1);
	ev_read(peer2, &r);
	CHECK(r.no_session && r.att_error == (int)NTL_BLE_ATT_ERROR_APPLICATION,
	      "a second connection: not now (REQ-G-6)");
	/* the record of connection 1 is untouched: no W drawn, state kept */
	CHECK(!w.has_w && w.state == NTL_WIRED_EXCHANGE_OPEN && w.peer_len == 7,
	      "the second connection changed nothing");

	/* the read carries no device ID (REQ-N-12): nothing to check here. */
	/* the refusals of the length (REQ-M-20, REQ-M-22): a write value of 0
	 * octets and a value above maxPiece(MTU) -> 0x0D, no state change */
	ev_write(peer1, (uint8_t)NTL_KIND_DATA, over, 0u, &r);
	CHECK(r.att_error == (int)NTL_BLE_ATT_ERROR_INVALID_LENGTH,
	      "0 octets: 0x0D (REQ-M-20)");
	CHECK(w.buf_len == 0 && w.state == NTL_WIRED_EXCHANGE_OPEN,
	      "nothing changed by the 0-octet write");

	memset(over, 0, sizeof(over));
	ev_write(peer1, (uint8_t)NTL_KIND_DATA, over,
		 ntl_ble_max_piece(247u) + 1u, &r);
	CHECK(r.att_error == (int)NTL_BLE_ATT_ERROR_INVALID_LENGTH,
	      "maxPiece(247) + 1 octets: 0x0D (REQ-M-22)");
	CHECK(w.buf_len == 0 && w.state == NTL_WIRED_EXCHANGE_OPEN,
	      "nothing changed by the too-long write");

	/* MTU below 67: every request is answered 0x80 (REQ-M-28) */
	reset_wired();
	ev_exchange_opened(peer1);
	g_mtu = 66u;
	ev_read(peer1, &r);
	CHECK(r.att_error == (int)NTL_BLE_ATT_ERROR_APPLICATION,
	      "MTU 66: 0x80 (REQ-M-28)");
	CHECK(!r.has_reply, "MTU 66: no reply");
	printf("  ok\n");
}

/* ---- 1.0.0 on BLE: the fetch ------------------------------------------ */

/* The fetched-data message is one read per piece on BLE (TC-78, REQ-G-23):
 * at MTU 67 a piece is 64 octets; a fetched message of 30 + 150 octets comes
 * in three reads (64, 64, 52); a fourth read is refused 0x80 (REQ-M-57). */
static void case_one_piece_per_read(void)
{
	uint8_t payload[150];
	uint8_t frame[NTL_NONCE_MESSAGE_LEN];
	uint8_t got[NTL_FETCH_OVERHEAD + 150];
	uint8_t want[NTL_FETCH_OVERHEAD + 150];
	ntl_ble_wired_reply_t r;
	size_t got_len = 0;

	printf("case: one piece per read (MTU 67, pieces of 64)\n");
	for (size_t k = 0; k < sizeof(payload); k++) {
		payload[k] = (uint8_t)k;
	}
	reset_with_mtu(67u);
	to_ack(payload, sizeof(payload), 7u, frame);
	CHECK(log_has("cmd SEND_MESSAGE kind 3 < 18") >= 0, "the ACK of 18 octets");
	CHECK(log_has("cmd ACK number 7") >= 0, "the ACK carries 7");

	ev_read(peer1, &r);
	CHECK(r.has_reply && r.len == 64u, "the first piece of 64 octets");
	memcpy(got + got_len, r.buf, r.len);
	got_len += r.len;
	ev_read(peer1, &r);
	CHECK(r.has_reply && r.len == 64u, "the second piece of 64 octets");
	memcpy(got + got_len, r.buf, r.len);
	got_len += r.len;
	ev_read(peer1, &r);
	CHECK(r.has_reply && r.len == NTL_FETCH_OVERHEAD + sizeof(payload) - 128u,
	      "the third piece of 52 octets");
	memcpy(got + got_len, r.buf, r.len);
	got_len += r.len;
	CHECK(got_len == NTL_FETCH_OVERHEAD + sizeof(payload),
	      "30 + 150 octets in three pieces");

	/* the three pieces are the one fetched message of the exchange: the N
	 * and the length of the first piece, sealed over the offered payload */
	if (got_len == sizeof(want) &&
	    ntl_fetched_seal(K_WB, got, 101u, 202u, w.b, 7u, payload,
			     sizeof(payload), want, sizeof(want)) == NTL_OK) {
		CHECK(memcmp(got, want, sizeof(want)) == 0,
		      "the pieces concatenate to the fetched message (REQ-M-55)");
	} else {
		printf("FAIL: the fetched message of the pieces\n");
		failures++;
	}
	CHECK(ntl_get_u16le(got + 12) == 150u, "the length field is 150 (DEF-M-8)");

	/* after the last piece of a message of n >= 1: no further read */
	ev_read(peer1, &r);
	CHECK(!r.has_reply && r.att_error == (int)NTL_BLE_ATT_ERROR_APPLICATION,
	      "a read after the last piece: 0x80 (REQ-M-57)");
	printf("  ok\n");
}

/* Reading again after "not ready" on BLE (TC-106, REQ-M-56, REQ-A-23): an
 * offer of 0 octets announces the number; the first read is answered "not
 * ready" (30 octets), a later offer with the same number supplies the
 * payload and the next read returns it with a new N. */
static void case_read_again_after_not_ready(void)
{
	uint8_t frame[NTL_NONCE_MESSAGE_LEN];
	uint8_t n_first[NTL_NONCE_LEN];
	ntl_ble_wired_reply_t r;

	printf("case: reading again after not ready (announced offer)\n");
	reset_wired();
	to_ack(NULL, 0u, 7u, frame);
	CHECK(log_has("cmd ACK number 7") >= 0,
	      "the ACK carries the announced number 7 (0-octet offer, REQ-A-23)");

	/* the first read: "not ready", 30 octets (REQ-M-54) */
	ev_read(peer1, &r);
	CHECK(r.has_reply && r.len == NTL_FETCH_OVERHEAD, "not ready: 30 octets");
	CHECK(ntl_get_u16le(r.buf + 12) == 0u, "the length field is 0");
	memcpy(n_first, r.buf, NTL_NONCE_LEN);
	CHECK(w.state == NTL_WIRED_FETCHING, "state FETCHING");

	/* the payload is supplied during the exchange; the next read returns it
	 * with a new N (REQ-M-56) */
	CHECK(ntl_wired_offer(&w, 202u, 7u, FETCH_PAYLOAD, sizeof(FETCH_PAYLOAD)) ==
		      NTL_OK,
	      "offer(202, 7, 20 octets) during the exchange");
	ev_read(peer1, &r);
	CHECK(r.has_reply && r.len == NTL_FETCH_OVERHEAD + sizeof(FETCH_PAYLOAD),
	      "the fetched message of 30 + 20 octets");
	CHECK(ntl_get_u16le(r.buf + 12) == sizeof(FETCH_PAYLOAD),
	      "the length field is 20");
	CHECK(memcmp(r.buf, n_first, NTL_NONCE_LEN) != 0, "a new N");

	/* after the message of n >= 1 no further read */
	ev_read(peer1, &r);
	CHECK(!r.has_reply && r.att_error == (int)NTL_BLE_ATT_ERROR_APPLICATION,
	      "a read after the payload: 0x80 (REQ-M-57)");
	printf("  ok\n");
}

/* The last ACK (TC-106, REQ-M-60, REQ-A-27): the battery device writes the 16
 * octets to the ack characteristic of the wired device; the GATT server
 * reports MessageReceived(kind ACK8) (app_wired.c's ack write handler does
 * that) and it goes through ntl_ble_wired_request() like every write, not to the core directly.
 * The core checks the last ACK and reports the delivery: REQ-A-27. */
static void case_last_ack_delivery(void)
{
	uint8_t frame[NTL_NONCE_MESSAGE_LEN];
	uint8_t ack8[NTL_ACK8_LEN];
	uint8_t bad8[NTL_ACK8_LEN];
	uint8_t hash[NTL_SHA256_LEN];
	ntl_ble_wired_reply_t r;

	printf("case: the last ACK on the ack characteristic\n");
	reset_wired();
	to_ack(FETCH_PAYLOAD, sizeof(FETCH_PAYLOAD), 7u, frame);
	CHECK(log_has("cmd ACK number 7") >= 0, "the ACK carries 7");
	ev_read(peer1, &r);
	CHECK(r.has_reply && r.len == NTL_FETCH_OVERHEAD + sizeof(FETCH_PAYLOAD),
	      "the fetched message of 30 + 20 octets");
	if (ntl_sha256(FETCH_PAYLOAD, sizeof(FETCH_PAYLOAD), hash) != NTL_OK ||
	    r.len < NTL_NONCE_LEN ||
	    ntl_ack8_seal(K_BW, r.buf, 202u, w.b, hash, ack8) != NTL_OK) {
		printf("FAIL: last ACK seal\n");
		failures++;
	}

	/* the last ACK of 16 octets: delivered */
	ev_write(peer1, (uint8_t)NTL_KIND_ACK8, ack8, sizeof(ack8), &r);
	CHECK(log_has("cmd DELIVERY 202 7 1") >= 0,
	      "onDelivery(202, 7, true) after the valid last ACK (REQ-A-27)");
	CHECK(w.state == NTL_WIRED_FETCHING, "state stays FETCHING (REQ-M-57)");

	CHECK(r.att_error == 0, "the write of the last ACK is accepted");
	for (size_t i = 0; i < NTL_WIRED_OFFERS; i++) {
		CHECK(!w.offers[i].used, "the delivered payload is not offered again (REQ-A-27)");
	}

	/* a last ACK that does not verify: reported as not delivered */
	memcpy(bad8, ack8, sizeof(bad8));
	bad8[0] ^= 0x01u;
	ev_write(peer1, (uint8_t)NTL_KIND_ACK8, bad8, sizeof(bad8), &r);
	CHECK(log_has("cmd DELIVERY 202 7 0") >= 0,
	      "onDelivery(202, 7, false) for a last ACK that fails (REQ-A-27)");

	/* 16 octets in another state: nothing is reported */
	reset_wired();
	ev_exchange_opened(peer1);
	ev_write(peer1, (uint8_t)NTL_KIND_ACK8, ack8, sizeof(ack8), &r);
	CHECK(log_has("cmd DELIVERY") < 0,
	      "a last ACK in EXCHANGE_OPEN: no delivery (REQ-G-12)");
	printf("  ok\n");
}

/* The ACK without a download on the BLE binding (DEF-M-10, REQ-M-65,
 * REQ-M-66, TC-110, TC-111): after an ACK that carried a number of 1 to
 * 65 534 and before a fetched-data message was sent, the battery device may
 * write 28 octets to the ack characteristic instead of reading. The core
 * checks the message and reports the delivery (REQ-A-27); a read after it is
 * refused (state FETCHING, state.md §6.1). Any other length is 0x0D. */
static void case_held_on_ack_characteristic(void)
{
	uint8_t frame[NTL_NONCE_MESSAGE_LEN];
	uint8_t held[NTL_HELD_LEN];
	uint8_t bad[NTL_HELD_LEN];
	uint8_t h[NTL_NONCE_LEN] = { 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5,
				     0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb };
	ntl_ble_wired_reply_t r;

	printf("case: the ACK without a download on the ack characteristic\n");
	reset_wired();
	to_ack(FETCH_PAYLOAD, sizeof(FETCH_PAYLOAD), 7u, frame);
	CHECK(log_has("cmd ACK number 7") >= 0, "the ACK carries 7");
	CHECK(w.state == NTL_WIRED_ACK_SENT, "state ACK_SENT after the ACK");
	if (ntl_held_seal(K_BW, h, 202u, w.b, 7u, held) != NTL_OK) {
		printf("FAIL: held seal\n");
		failures++;
	}

	/* lengths 27 and 29: 0x0D, nothing reported, no state change */
	ev_write(peer1, (uint8_t)NTL_KIND_ACK8, held, NTL_HELD_LEN - 1u, &r);
	CHECK(r.att_error == (int)NTL_BLE_ATT_ERROR_INVALID_LENGTH,
	      "27 octets on the ack characteristic: 0x0D");
	ev_write(peer1, (uint8_t)NTL_KIND_ACK8, held, NTL_HELD_LEN + 1u, &r);
	CHECK(r.att_error == (int)NTL_BLE_ATT_ERROR_INVALID_LENGTH,
	      "29 octets on the ack characteristic: 0x0D");
	CHECK(log_has("cmd DELIVERY") < 0 && w.state == NTL_WIRED_ACK_SENT,
	      "27 and 29 octets: nothing reported, nothing changed");

	/* one bit of the tag: reported as not delivered, unchanged */
	memcpy(bad, held, sizeof(bad));
	bad[NTL_NONCE_LEN] ^= 0x01u;
	ev_write(peer1, (uint8_t)NTL_KIND_ACK8, bad, sizeof(bad), &r);
	CHECK(r.att_error == 0, "the write of 28 octets is accepted (REQ-G-12)");
	CHECK(log_has("cmd DELIVERY 202 7 0") >= 0,
	      "a message that does not verify: onDelivery(202, 7, false)");
	CHECK(w.state == NTL_WIRED_ACK_SENT,
	      "a message that does not verify: the state is unchanged");

	/* the message of this exchange: delivered once, the offer is gone */
	log_n = 0;
	ev_write(peer1, (uint8_t)NTL_KIND_ACK8, held, sizeof(held), &r);
	CHECK(log_has("cmd DELIVERY 202 7 1") >= 0,
	      "onDelivery(202, 7, true) after the message (REQ-M-66, REQ-A-27)");
	CHECK(w.state == NTL_WIRED_FETCHING,
	      "state FETCHING: nothing more in this exchange (state.md §6.1)");
	for (size_t i = 0; i < NTL_WIRED_OFFERS; i++) {
		CHECK(!w.offers[i].used,
		      "the delivered payload is not offered again (REQ-A-27)");
	}
	/* a read after the message: refused, nothing more in this exchange */
	ev_read(peer1, &r);
	CHECK(!r.has_reply && r.att_error == (int)NTL_BLE_ATT_ERROR_APPLICATION,
	      "a read after the message: 0x80 (state.md §6.1)");
	/* the message again: no second report */
	log_n = 0;
	ev_write(peer1, (uint8_t)NTL_KIND_ACK8, held, sizeof(held), &r);
	CHECK(log_has("cmd DELIVERY") < 0,
	      "the message again: no second delivery report");
	/* in another state the core drops it (app_wired.c answers 0x80 first,
	 * gatt.md §5.4) */
	reset_wired();
	ev_exchange_opened(peer1);
	log_n = 0;
	ev_write(peer1, (uint8_t)NTL_KIND_ACK8, held, sizeof(held), &r);
	CHECK(log_has("cmd DELIVERY") < 0 &&
	      w.state == NTL_WIRED_EXCHANGE_OPEN,
	      "the message in EXCHANGE_OPEN: dropped, nothing changes");
	printf("  ok\n");
}

/* state.md §6.1, the NONCE_ISSUED row — a read reported
 * as Requested(FETCHED_DATA) before any data message (a pulled binding) is
 * Refuse(NOT_NOW); no fetched data, the W of the exchange is unchanged. */
static void case_read_of_fetched_data_too_early(void)
{
	ntl_ble_wired_reply_t r;
	uint8_t frame[NTL_NONCE_MESSAGE_LEN];
	ntl_wevent_t ev;

	printf("case: a read of the fetched data before any data message (NONCE_ISSUED)\n");
	reset_wired();
	ev_exchange_opened(peer1);
	ev_read(peer1, &r);
	CHECK(r.has_reply && r.len == NTL_NONCE_MESSAGE_LEN,
	      "the nonce message of the exchange");
	memcpy(frame, r.buf, r.len);
	log_n = 0;
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_REQUESTED;
	ev.kind = (uint8_t)NTL_KIND_FETCHED_DATA;
	ev.peer = peer1;
	ev.peer_len = 7;
	on_cmds(NULL, ntl_wired_handle(&w, &ev));
	CHECK(log_has("cmd REFUSE") >= 0 && log_has("cmd SEND_MESSAGE") < 0,
	      "NONCE_ISSUED: Requested(FETCHED_DATA) is Refuse(NOT_NOW), no message");
	CHECK(ntl_wired_state(&w) == NTL_WIRED_NONCE_ISSUED &&
	      memcmp(w.w, frame + 5, NTL_CHALLENGE_LEN) == 0,
	      "the state NONCE_ISSUED, the W of the exchange unchanged");
	printf("  ok\n");
}

int main(void)
{
	uint8_t regbytes[256];
	ntl_registry_t reg;

	hload(H_REG, regbytes, sizeof(regbytes));
	if (ntl_registry_decode(regbytes, strlen(H_REG) / 2, &reg) != NTL_OK) {
		printf("registry decode failed\n");
		return 2;
	}
	hload(H_B, B_V2, sizeof(B_V2));
	hload(H_FETCHED, FETCH_PAYLOAD, 20);
	(void)peer1;
	(void)peer2;
	case_full();
	case_other_connection_and_refusals();
	case_one_piece_per_read();
	case_read_again_after_not_ready();
	case_last_ack_delivery();
	case_held_on_ack_characteristic();
	case_read_of_fetched_data_too_early();
	if (failures != 0) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	printf("all checks passed\n");
	return 0;
}
