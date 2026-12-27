/*
 * host test of the whole path of the battery role
 * from the driver's receive hook (net_recv_data) to the outcome, spec 1.0.0.
 *
 * Compiled are the real adapter (src/app_battery154.c), the real radio
 * layer (src/app_radio154.c), the two binding modules and the cores; the
 * stand-in of the nRF 802.15.4 driver and the Zephyr kernel is
 * radio154/shim/ (shim.c). The wired device on the other side is the real
 * wired binding module of air154.c, driven as the peer: it answers the
 * request (0x83, 1 octet) with the nonce message (0x82, 21 octets) and the
 * data piece (0x84) with the ACK (0x85, 18 octets).
 *
 * The frames the stand-in hands to net_recv_data() are the frames as the
 * driver delivers them: the last two octets are NOT the FCS. With the FCS
 * check of the binding against those octets the frame is dropped as `fcs`, no
 * exchange starts and no outcome appears; with the FCS put back in
 * net_recv_data() the exchange ends outcome OK.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "air154.h"
#include "app_battery154.h"
#include "app_radio154.h"
#include "shim.h"

#include "app_keys.h"
#include "app_store.h"
#include "ntl_codec.h"
#include "ntl_registry.h"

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

/* ---- the registry, the keys, the store, the clock (stand-ins) ----------- */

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
static uint32_t g_commits;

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
	g_commits++;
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

int app_store_init(void)
{
	return 0;
}

const ntl_store_t *app_store(void)
{
	return &g_store;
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
	k->own_id = 202u;
	k->role = role;
	if (ntl_registry_lookup(&k->reg, 202u, NTL_REGISTRY_ROLE_BATTERY, &e) !=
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

/* ---- the wired device (the peer) ---------------------------------------- */
static air154_t *g_peer;

/* What the driver stand-in transmits: the wired device gets the frame; its
 * answer frames go back through the receive hook while api->tx() still
 * blocks. The wired side confirms its own frames as the wired adapter would. */
static void peer_tx(const uint8_t *onair, size_t len)
{
	uint8_t frames[AIR154_MAX_FRAMES][NTL_154_WF_MAX];
	size_t lens[AIR154_MAX_FRAMES];
	int n;

	(void)air154_wired_frame(g_peer, onair, len);
	n = g_peer->w_n;
	for (int i = 0; i < n; i++) {
		memcpy(frames[i], g_peer->w_frames[i], g_peer->w_len[i]);
		lens[i] = g_peer->w_len[i];
	}
	for (int i = 0; i < n; i++) {
		shim_rx(frames[i], lens[i]);
		air154_wired_confirm(g_peer, i, true);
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

static bool parse_bench(uint32_t *ack, uint32_t *bcast_to_ack, char *outcome,
			size_t on)
{
	const char *p = strstr(shim_console(), "NTL BATTERY: bench ");
	unsigned int n1 = 0, n2 = 0, ln = 0, bcast = 0, nonce = 0, data = 0;
	unsigned int a = 0, bta = 0, oc = 0;
	char ocname[16];

	if (p == NULL) {
		return false;
	}
	if (sscanf(p,
		   "NTL BATTERY: bench %u/%u len=%u outcome %15s (0x%x) bcast=%u nonce=%u data=%u ack=%u bcast_to_ack=%u ms",
		   &n1, &n2, &ln, ocname, &oc, &bcast, &nonce, &data, &a,
		   &bta) != 10) {
		return false;
	}
	if (outcome != NULL && on > 0) {
		snprintf(outcome, on, "%s", ocname);
	}
	*ack = a;
	*bcast_to_ack = bta;
	return true;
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
	uint8_t payload[24];
	uint32_t ack = 0, bta = 0;
	char outcome[16];

	load_hex(H_REG, g_regfile, 134);
	g_reglen = 134;
	load_hex(H_PKEY, g_pkey, 33);
	g_peer = air154_init(0x40u, 0x10u);
	shim_set_peer(peer_tx);
	shim_console_clear();

	/* ---- the battery starts (the real adapter, the real radio layer) --- */
	CHECK(app_battery154_start() == 0, "app_battery154_start()");
	CHECK(shim_calls(SHIM_CALL_FILTER_PAN) == 1 &&
	      shim_calls(SHIM_CALL_FILTER_ADDR) == 1,
	      "the radio was given the PAN ID and the own-address filters");
	CHECK(shim_calls(SHIM_CALL_CHANNEL) == 1 &&
	      shim_calls(SHIM_CALL_START) >= 1,
	      "the radio was given the channel and started");
	CHECK(strstr(shim_console(),
		     "NTL BATTERY: ready device=202 addr=") != NULL,
	      "the ready line of the battery");
	CHECK(!shim_rx_on(),
	      "the receiver is off at boot: nothing is pending");

	/* ---- the submit loop submits a payload; the window opens ---------- */
	CHECK(wait_console("NTL BATTERY: submit len=12", 3000),
	      "the submit loop submitted a payload");
	CHECK(wait_console("NTL BATTERY: receiver on (window)", 2000),
	      "the receiver is on in the listening window (payload pending)");
	CHECK(shim_rx_on(), "the radio's receiver is on in the window");

	/* ---- the wired device's broadcast comes through the receive hook -- */
	CHECK(air154_make_payload(g_peer, payload), "the peer's payload");
	air154_broadcast(g_peer, payload, true);
	CHECK(g_peer->w_len[0] == 42u &&
	      g_peer->w_ft[0] == NTL_FT_154_BROADCAST,
	      "the broadcast frame of the wired device (42 octets, 0x81)");
	shim_rx(g_peer->w_frames[0], g_peer->w_len[0]);

	/* ---- the exchange: broadcast -> request -> nonce message -> data piece
	 * -> ACK */
	CHECK(wait_console("NTL BATTERY: outcome ", 3000),
	      "the outcome line (the exchange reached its end)");
	CHECK(wait_console("NTL BATTERY: bench ", 1000),
	      "the bench line (the times of the exchange)");

	CHECK(strstr(shim_console(),
		     "NTL BATTERY: rx type=0x81 len=42 seq=") != NULL &&
	      strstr(shim_console(), "result=ok") != NULL,
	      "the broadcast was accepted by the frame check, not dropped as fcs");
	CHECK(strstr(shim_console(), "NTL BATTERY: outcome OK (0x0000)") !=
		      NULL,
	      "the outcome is OK (REQ-M-34 checks of the ACK frame passed)");

	CHECK(parse_bench(&ack, &bta, outcome, sizeof(outcome)),
	      "the bench line parses");
	CHECK(strcmp(outcome, "OK") == 0, "the bench line names the outcome OK");
	CHECK(ack != 0u, "the bench line has the time of the ACK (ack != 0)");
	CHECK(bta != 0u && bta <= 10000u,
	      "the bench line has the time from the broadcast to the ACK");

	CHECK(shim_tx_count() >= 2, "the stand-in saw the two transmissions");
	CHECK(strcmp(tx_type(0), "83") == 0,
	      "the first frame sent was the request (0x83)");
	CHECK(strcmp(tx_type(1), "84") == 0,
	      "the second frame sent was the data piece (0x84)");

	/* ---- the receiver after the outcome --------------------- */
	CHECK(wait_console("NTL BATTERY: receiver off (DONE)", 1000) ||
		      wait_console("NTL BATTERY: receiver off (COOLDOWN)",
				   1000),
	      "the receiver is off after the outcome (DONE / COOLDOWN)");
	CHECK(!shim_rx_on(),
	      "the radio's receiver is off after the outcome ");
	CHECK(strstr(shim_console(), "dropped wrong_state") == NULL &&
	      strstr(shim_console(), "result=wrong_state") == NULL,
	      "no frame was dropped as wrong_state in COOLDOWN");

	/* ---- a missing MAC acknowledgement: macMaxFrameRetries = 3 (9.4) --- */
	{
		static const uint8_t f[30] = { 0x61, 0xDC, 0x55 };
		int n0;
		bool same = true;

		shim_set_peer(NULL);
		n0 = shim_tx_count();
		shim_set_tx_fail_first(100, -ENOMSG);
		CHECK(app_radio154_tx(f, sizeof(f)) == -ENOMSG,
		      "never acknowledged: the result is -ENOMSG");
		CHECK(shim_tx_count() - n0 == 4,
		      "never acknowledged: one transmission and three repeats");
		for (int i = n0; i < shim_tx_count(); i++) {
			same = same && shim_tx_len(i) == sizeof(f) + 2u &&
			       memcmp(shim_tx_frame(i), f, sizeof(f)) == 0;
		}
		CHECK(same, "every repeat is the same frame, sequence number included");
		n0 = shim_tx_count();
		shim_set_tx_fail_first(2, -ENOMSG);
		CHECK(app_radio154_tx(f, sizeof(f)) == 0 &&
		      shim_tx_count() - n0 == 3,
		      "acknowledged at the second repeat: sent, and no more repeats");
		n0 = shim_tx_count();
		shim_set_tx_fail_first(1, -EBUSY);
		CHECK(app_radio154_tx(f, sizeof(f)) == -EBUSY &&
		      shim_tx_count() - n0 == 1,
		      "channel busy: no repeat");
		shim_set_tx_fail_first(0, 0);
	}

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
