/* the deliberately wrong store of the control test (old_fails.sh) of
 * the ESP32-C6 sweeps.
 *
 * It answers the interface of ntl_store.h the way a store that does NOT follow
 * REQ-R-18 does: the registry in two pieces written one after the other
 * ("wrg0", 64 octets, then "wrg1", the rest) with no header, no version and no
 * CRC-32 with the file; the changes in one place ("wch") without its header;
 * the key in one place ("wpk"). It is never linked into the firmware;
 * tests/store_nvs/old_fails.sh builds the fault-injection harness against this
 * file instead of main/app_store.c and expects breaches.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "nvs.h"
#include "nvs_flash.h"

#include "app_store.h"
#include "ntl/ntl_store.h"

#define PIECE0 64u
static nvs_handle_t g_h;
static uint8_t g_reg0[PIECE0];
static size_t g_reg0_len;
static uint8_t g_reg1[1200];
static size_t g_reg1_len;
static uint8_t g_key[33];
static bool g_key_set;
static uint8_t g_chg[2048];
static size_t g_chg_len;

static bool save(const char *key, const void *val, size_t len)
{
	esp_err_t err = nvs_set_blob(g_h, key, val, len);

	if (err == ESP_OK) {
		err = nvs_commit(g_h);
	}
	return err == ESP_OK;
}

static bool w_reg_get(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	(void)ctx;
	*len = 0;
	if (g_reg0_len == 0u || g_reg0_len + g_reg1_len > cap) {
		return false;
	}
	memcpy(buf, g_reg0, g_reg0_len);
	memcpy(buf + g_reg0_len, g_reg1, g_reg1_len);
	*len = g_reg0_len + g_reg1_len;
	return true;
}

/* two pieces, one write after the other: not one atomic write */
static bool w_reg_commit(void *ctx, const uint8_t *file, size_t len,
			 uint16_t version)
{
	(void)ctx;
	(void)version;
	if (len < PIECE0 || len > PIECE0 + sizeof(g_reg1)) {
		return false;
	}
	memcpy(g_reg0, file, PIECE0);
	g_reg0_len = PIECE0;
	if (!save("wrg0", file, PIECE0)) {
		return false;
	}
	memcpy(g_reg1, file + PIECE0, len - PIECE0);
	g_reg1_len = len - PIECE0;
	return save("wrg1", file + PIECE0, len - PIECE0);
}

static const uint8_t *w_chg_get(void *ctx, size_t *len)
{
	(void)ctx;
	if (g_chg_len == 0u) {
		*len = 0;
		return NULL;
	}
	*len = g_chg_len;
	return g_chg;
}

static bool w_chg_append(void *ctx, const uint8_t *list, size_t len)
{
	(void)ctx;
	if (g_chg_len + len > sizeof(g_chg) || len == 0u) {
		return false;
	}
	memcpy(g_chg + g_chg_len, list, len);
	g_chg_len += len;
	return save("wch", g_chg, g_chg_len);
}

static bool w_key_get(void *ctx, uint8_t out[33])
{
	(void)ctx;
	if (!g_key_set) {
		return false; /* no key put: none */
	}
	memcpy(out, g_key, 33u);
	return true;
}

static bool w_key_put(void *ctx, const uint8_t key[33])
{
	(void)ctx;
	memcpy(g_key, key, 33u);
	g_key_set = true;
	return save("wpk", key, 33u);
}

static const ntl_store_t g_wrong = {
	.registry_get = w_reg_get,
	.registry_commit = w_reg_commit,
	.changes_get = w_chg_get,
	.changes_append = w_chg_append,
	.platform_key_get = w_key_get,
	.platform_key_put = w_key_put,
	.ctx = NULL,
};

const ntl_store_t *app_store(void)
{
	return &g_wrong;
}

bool app_store_failed(void)
{
	return false;
}

int app_store_init(void)
{
	g_reg0_len = 0;
	g_reg1_len = 0;
	g_chg_len = 0;
	g_key_set = false;
	memset(g_reg0, 0, sizeof(g_reg0));
	memset(g_reg1, 0, sizeof(g_reg1));
	memset(g_chg, 0, sizeof(g_chg));
	memset(g_key, 0, sizeof(g_key));
	if (nvs_flash_init() != ESP_OK) {
		return -1;
	}
	if (nvs_open("ntl", NVS_READWRITE, &g_h) != ESP_OK) {
		return -1;
	}
	return 0;
}
