/*
 * host test of a whole exchange over the ESP32-C6
 * adapters' radio path: the wired role is the real ESP adapter
 * (main/app_wired154.c, main/app_radio154.c) with the ESP-IDF driver stand-in
 * of shim/ (esp_ieee802154_receive_done / esp_ieee802154_transmit), the
 * battery role is the battery core (ntl_battery_session.c) on its 802.15.4
 * binding module (ntl_154_battery.c), driven as the peer with the fake air of
 * nordic/tests/radio154/air154.c (the harness).
 *
 *
 * The payload is the 12 octets "NTL1 data 12" (air154_push12() of the harness). The
 * exchange: the battery accepts the broadcast of device 101 and sends the
 * request (0x83, 1 octet); the wired adapter answers with the nonce message
 * (0x82, 21 octets); the battery sends the data message (0x84, 36 + 12
 * octets); the wired adapter validates it, delivers the payload and sends the
 * ACK (0x85, 18 octets); the battery ends the exchange with outcome OK
 * (REQ-M-34).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "air154.h"
#include "app_radio154.h"
#include "app_wired154.h"
#include "shim.h"

#include "app_keys.h"
#include "app_store.h"
#include "ntl/ntl_codec.h"
#include "ntl/ntl_frame154.h"
#include "ntl/ntl_registry.h"

static int g_fail;

#define CHECK(cond, what)                                                     \
	do {                                                                  \
		if (!(cond)) {                                                \
			printf("FAIL: %s\n", (what));                         \
			g_fail++;                                             \
		} else {                                                      \
			printf("ok: %s\n", (what));                           \
		}                                                             \
	} while (0)

/* ---- the registry, the keys, the store (stand-ins) ---------------------- */

/* the demo registry of conformance.md §3 (1.0.0): version 5, wired 101, battery
 * 202 — the same 134 octets as air154.c */
static const char *H_REG =
	"4e544c520200000500020000006500021c4e364de9b0dae6d5cfd5f1aee849548c98"
	"2529a17187ef4144828db1154f2400000000000000000000000000000000001122"
	"33445566778899aabbccddeeff000000ca01034081abe6356bd585b3fe8a764fe0c2"
	"fa5a3b3c232a8a041f9b9b2e4f092ba75800000000000000000000000000000000";
static const char *H_PKEY =
	"03bd629835defd5cb0f5470b7c8e34147b2baa6f2fdb61ce578f271c921b9f48f7";

static uint8_t g_regfile[256];
static size_t g_reglen;
static uint8_t g_pkey[33];

static bool st_registry_get(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	(void)ctx;
	if (g_reglen == 0 || cap < g_reglen) {
		return false;
	}
	memcpy(buf, g_regfile, g_reglen);
	if (len != NULL) {
		*len = g_reglen;
	}
	return true;
}

static bool st_registry_commit(void *ctx, const uint8_t *file, size_t len,
			       uint16_t version)
{
	(void)ctx;
	(void)version;
	if (len > sizeof(g_regfile)) {
		return false;
	}
	memcpy(g_regfile, file, len);
	g_reglen = len;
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
	return true;
}

static bool st_platform_key_get(void *ctx, uint8_t out[33])
{
	(void)ctx;
	memcpy(out, g_pkey, 33);
	return true;
}

static bool st_platform_key_put(void *ctx, const uint8_t key[33])
{
	(void)ctx;
	memcpy(g_pkey, key, 33);
	return true;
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

/* 1.0.0: the store is opened by both roles (REQ-R-14, REQ-R-18); the test
 * counts the calls. */
static int g_store_init_calls;
static int g_store_get_calls;

int app_store_init(void)
{
	g_store_init_calls++;
	return 0;
}

const ntl_store_t *app_store(void)
{
	g_store_get_calls++;
	return &g_store;
}

bool app_store_failed(void)
{
	return false;
}

int app_keys_init(app_keys_t *k, uint8_t role)
{
	ntl_registry_entry_t e;
	uint8_t f[134];

	if (k == NULL) {
		return -1;
	}
	for (size_t i = 0; i < sizeof(f); i++) {
		int hi = H_REG[2 * i];
		int lo = H_REG[2 * i + 1];

		hi = (hi <= '9') ? hi - '0' : hi - 'a' + 10;
		lo = (lo <= '9') ? lo - '0' : lo - 'a' + 10;
		f[i] = (uint8_t)((hi << 4) | lo);
	}
	memset(k, 0, sizeof(*k));
	if (ntl_registry_decode(f, sizeof(f), &k->reg) != NTL_OK) {
		return -1;
	}
	k->own_id = 101u;
	k->role = role;
	if (ntl_registry_lookup(&k->reg, 101u, NTL_REGISTRY_ROLE_WIRED, &e) !=
	    NTL_OK) {
		return -1;
	}
	k->own = e;
	return 0;
}

int app_keys_cache_peers(app_keys_t *k)
{
	(void)k;
	return 1;
}

int app_keys_provider(void *ctx, uint32_t peer_id, uint8_t role_required,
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
	return NTL_OK;
}

/* ---- the battery device (the peer) -------------------------------------- */
static air154_t *g_peer;
static uint32_t g_peer_frames;
static uint32_t g_peer_dropped;

/* What the driver stand-in transmits goes to the battery on its 802.15.4
 * binding module and core (the fake air of air154.c); the battery's own frames
 * go back through the receive callback while the transmission still blocks.
 * The battery confirms its own frames as the battery adapter would. */
static void peer_tx(const uint8_t *onair, size_t len)
{
	uint8_t frames[AIR154_MAX_FRAMES][NTL_154_BF_MAX];
	size_t lens[AIR154_MAX_FRAMES];
	int n;

	if (air154_battery_frame(g_peer, onair, len, -41) != NTL_154_OK) {
		g_peer_dropped++;
	}
	g_peer_frames++;
	n = g_peer->b_n;
	for (int i = 0; i < n; i++) {
		memcpy(frames[i], g_peer->b_frames[i], g_peer->b_len[i]);
		lens[i] = g_peer->b_len[i];
	}
	for (int i = 0; i < n; i++) {
		shim_rx(frames[i], lens[i]);
		air154_battery_confirm(g_peer, i, NTL_154_TX_ACKED);
	}
}

/* ---- helpers ------------------------------------------------------------- */
static bool wait_console(const char *s, int ms)
{
	for (int i = 0; i < ms; i += 10) {
		if (strstr(shim_console(), s) != NULL) {
			return true;
		}
		usleep(10000);
	}
	return false;
}

static const char *tx_type(int i)
{
	static char s[8];
	const uint8_t *f = shim_tx_frame(i);

	if (f == NULL) {
		return "--";
	}
	/* FC 0xD841 (bytes 41 D8): broadcast, frame-type octet at 15;
	 * FC 0xDC61 (bytes 61 DC): unicast, frame-type octet at 21 */
	snprintf(s, sizeof(s), "%02x",
		 (unsigned int)(f[1] == 0xD8 ? f[15] : f[21]));
	return s;
}

static void load_hex(const char *h, uint8_t *o, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		int hi = h[2 * i];
		int lo = h[2 * i + 1];

		hi = (hi <= '9') ? hi - '0' : hi - 'a' + 10;
		lo = (lo <= '9') ? lo - '0' : lo - 'a' + 10;
		o[i] = (uint8_t)((hi << 4) | lo);
	}
}

int main(void)
{
	static const uint8_t wired[8] = { 0xa1, 0xa2, 0xa3, 0xa4,
					  0xa5, 0xa6, 0x00, 0x65 };
	const uint8_t *payload12;
	uint8_t bcast[24];
	uint8_t request[NTL_154_BF_MAX];
	size_t request_len;
	uint32_t outcome = 0;

	load_hex(H_REG, g_regfile, 134);
	g_reglen = 134;
	load_hex(H_PKEY, g_pkey, 33);
	payload12 = air154_push12(NULL);
	g_peer = air154_init(0x40u, 0x10u);
	shim_set_mac(wired);
	shim_set_peer(peer_tx);
	shim_console_clear();

	/* ---- the wired device (the real ESP adapter) --------------------- */
	CHECK(app_wired154_start() == 0, "app_wired154_start()");
	CHECK(strstr(shim_console(), "NTL WIRED: restart (spec 1.0.0)") != NULL,
	      "the start line of the wired role");
	CHECK(strstr(shim_console(),
		     "NTL WIRED: ready device=101 addr=a1a2a3a4a5a60065 channel=20 pan=0x4e54") != NULL,
	      "the ready line of the wired device");

	/* ---- the battery accepts a broadcast of device 101 and asks ---- */
	CHECK(ntl_battery_submit(&g_peer->b, payload12, 12) == NTL_OK,
	      "the battery submitted the 12-octet payload (\"NTL1 data 12\")");
	CHECK(air154_make_payload(g_peer, bcast), "the broadcast payload");
	air154_broadcast(g_peer, bcast, true);
	CHECK(g_peer->w_len[0] == 42u && g_peer->w_ft[0] == NTL_FT_154_BROADCAST,
	      "the broadcast frame of the wired device (42 octets, 0x81)");
	CHECK(air154_battery_frame(g_peer, g_peer->w_frames[0],
				   g_peer->w_len[0], -40) == NTL_154_OK,
	      "the battery accepted the broadcast");
	CHECK(air154_bev(g_peer, "VERDICT ACCEPT") >= 0, "verdict ACCEPT");
	CHECK(g_peer->b_n == 1 && g_peer->b_ft[0] == NTL_FT_154_REQUEST,
	      "the battery answers with the request (0x83, 1 octet)");
	memcpy(request, g_peer->b_frames[0], g_peer->b_len[0]);
	request_len = g_peer->b_len[0];
	air154_battery_confirm(g_peer, 0, NTL_154_TX_ACKED);

	/* ---- the request comes through the ESP receive callback ---- */
	shim_rx(request, request_len);
	CHECK(wait_console("NTL WIRED: rx type=0x83 len=25", 3000),
	      "the wired adapter accepted the request of the battery device 202");
	CHECK(wait_console("NTL WIRED: exchange opened peer=b1b2b3b4b5b600ca", 1000),
	      "the record opened for the battery's address");
	CHECK(wait_console("NTL WIRED: nonce message issued", 2000),
	      "the nonce message was issued");
	CHECK(wait_console("NTL WIRED: state NONCE_ISSUED", 1000),
	      "the core moved to NONCE_ISSUED");

	/* ---- data message and ACK: the exchange reaches its end --------- */
	CHECK(wait_console("NTL WIRED: DATA delivered: sender_id=202 payload_len=12",
			   3000),
	      "the wired adapter validated the data message, delivered the payload and answered with the ACK (REQ-M-34)");
	CHECK(wait_console("NTL WIRED: state ACK_SENT", 2000) ||
		      wait_console("NTL WIRED: exchange closed (ACK)", 2000),
	      "the wired device sent the ACK and closed the exchange");
	CHECK(air154_bev(g_peer, "OUTCOME OK") >= 0,
	      "the battery ended the exchange with outcome OK (REQ-M-34 checks of the ACK frame)");
	CHECK(ntl_battery_take_outcome(&g_peer->b, &outcome) &&
		      outcome == NTL_OUTCOME_OK,
	      "the outcome value is OK (0x0000)");
	CHECK(g_peer_dropped == 0u,
	      "the battery dropped none of the wired device's frames (0x82, 0x85)");

	/* ---- the frames on the air -------------------------------------- */
	CHECK(shim_tx_count() == 2,
	      "the stand-in saw the two answer frames of the wired device");
	CHECK(strcmp(tx_type(0), "82") == 0,
	      "the first answer was the nonce message (0x82)");
	CHECK(strcmp(tx_type(1), "85") == 0,
	      "the second answer was the ACK (0x85)");
	CHECK(shim_tx_cca(0) && shim_tx_cca(1),
	      "both answers were sent with a CCA (CSMA-CA)");
	CHECK(shim_tx_len(0) == 24u + NTL_NONCE_MESSAGE_LEN &&
		      shim_tx_len(1) == 24u + NTL_ACK_LEN,
	      "the frames on the air: nonce message 45 and ACK 42 octets (MHR 21 + type 1 + message + FCS 2)");
	CHECK(g_peer_frames == 2u,
	      "the battery received the two frames of the wired device");
	CHECK(g_store_init_calls >= 1 && g_store_get_calls >= 1,
	      "the wired adapter opened the store (1.0.0: registry and platform key, REQ-R-14, REQ-R-18)");

	if (getenv("SHIM_DUMP") != NULL) {
		printf("---- console ----\n%s\n-----------------\n",
		       shim_console());
	}
	if (g_fail == 0) {
		printf("all checks passed\n");
		return 0;
	}
	printf("%d check(s) failed\n", g_fail);
	return 1;
}
