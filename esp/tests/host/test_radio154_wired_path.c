/*
 * host test of the path of the wired role from the
 * ESP-IDF driver's receive callback (esp_ieee802154_receive_done) to the
 * nonce message.
 *
 *
 * the harness (nordic/tests/radio154: the demo registry of
 * conformance.md §3, version 5). Compiled are the real adapter
 * (main/app_wired154.c), the real radio layer (main/app_radio154.c), the time
 * source (main/app_time.c), the two binding modules and the cores of the shared
 * core/ntl/; the stand-in of the ESP-IDF v6.1.1 driver and of FreeRTOS /
 * esp_timer is shim/ (shim.c).
 *
 * 1.0.0: the battery device's read is the request (0x83, 1 octet 0x01) of
 * ieee802154.md §9.7; the wired device opens the record for the battery's
 * address and answers with the nonce message (0x82, 21 octets).
 *
 * The frame handed to esp_ieee802154_receive_done() is delivered as the ESP
 * driver delivers it: the last two octets of the PSDU are RSSI and LQI, not the
 * FCS (esp_ieee802154_dev.c:257-258). The wired device must accept it (not drop
 * it as `fcs`), open the record and answer.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

int app_store_init(void)
{
	return 0;
}

const ntl_store_t *app_store(void)
{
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
	static const uint8_t battery[8] = { 0xb1, 0xb2, 0xb3, 0xb4,
					    0xb5, 0xb6, 0x00, 0xca };
	uint8_t msg[NTL_READ_REQUEST_LEN];
	uint8_t frame[NTL_154_MAX_PSDU];
	int rc;

	load_hex(H_REG, g_regfile, 134);
	g_reglen = 134;
	load_hex(H_PKEY, g_pkey, 33);
	shim_set_mac(wired);
	shim_console_clear();

	CHECK(app_wired154_start() == 0, "app_wired154_start()");
	CHECK(shim_calls(SHIM_CALL_PANID) == 1 &&
		      shim_calls(SHIM_CALL_EXT_ADDR) == 1 &&
		      shim_calls(SHIM_CALL_PROMISCUOUS) == 1,
	      "the radio was given the PAN ID and the own address, not promiscuous (address filter and automatic acknowledgement)");
	CHECK(strstr(shim_console(),
		     "NTL WIRED: ready device=101 addr=a1a2a3a4a5a60065 channel=20 pan=0x4e54") != NULL,
	      "the ready line of the wired device");
	CHECK(strstr(shim_console(),
		     "NTL WIRED: 802.15.4 raw mode, tx power 0 dBm, sequence number 90, registry version 5") != NULL,
	      "the sequence number is the random first draw (0x5a of the stand-in), registry version 5");

	/* the battery device's read of 1.0.0: the request, 1 octet 0x01, from
	 * the battery device 202 to the wired device */
	msg[0] = NTL_READ_REQUEST_OCTET;
	rc = ntl_frame154_encode(NTL_FT_154_REQUEST, wired, battery, 0x4E54u,
				 0x10u, msg, sizeof(msg), frame,
				 sizeof(frame));
	CHECK(rc == NTL_OK && frame[1] == 0xDCu,
	      "the request frame (unicast, 0xDC61)");
	CHECK(rc == NTL_OK && 24u + sizeof(msg) == 25u,
	      "the request frame is 25 octets on the air (24 + 1)");

	/* deliver it the way the ESP driver does: the last two octets of the
	 * PSDU are not the FCS */
	shim_rx(frame, 24u + sizeof(msg));

	CHECK(wait_console("NTL WIRED: rx type=0x83 len=25 seq=16 peer=b1b2b3b4b5b600ca rssi=-40 result=ok", 3000),
	      "the request was accepted by the frame check, not dropped as fcs (the driver's last two octets are RSSI and LQI)");
	CHECK(wait_console("NTL WIRED: exchange opened peer=b1b2b3b4b5b600ca", 1000),
	      "the record opened for the battery's address");
	CHECK(wait_console("NTL WIRED: nonce message issued", 1000),
	      "the nonce message was issued");
	CHECK(wait_console("NTL WIRED: state NONCE_ISSUED", 1000),
	      "the core moved to NONCE_ISSUED");
	CHECK(shim_tx_count() >= 1, "the stand-in saw the answer frame");
	CHECK(strcmp(tx_type(0), "82") == 0,
	      "the answer was the nonce message (0x82)");
	CHECK(shim_tx_cca(0), "the answer was sent with a CCA (CSMA-CA)");
	CHECK(shim_tx_len(0) == 45u,
	      "the nonce message went on the air as 45 octets (24 + 21, the radio appended the FCS)");
	CHECK(strstr(shim_console(), "NTL WIRED: tx type=0x82 len=45 seq=") != NULL &&
	      strstr(shim_console(), "result=ack") != NULL,
	      "the nonce message was reported acknowledged (transmit_done with an ACK)");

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
