/* the deliberately wrong store of the control test (old_fails.sh).
 *
 * It answers the interface of ntl_store.h the way a store that does NOT follow
 * REQ-R-18 does: the registry in two pieces written one after the other ("wrg0",
 * 128 octets, then "wrg1", the rest) with no header, no version and no CRC-32
 * with the file; the changes in one place ("wch") without its header; the key
 * in one place ("wpk"). It is never linked into the firmware;
 * tests/store_nvs/old_fails.sh builds the fault-injection harness against
 * this file instead of src/app_store.c and expects breaches: a commit that is
 * cut between the pieces leaves a mixture of two versions, an append that is
 * cut loses the list, and a damaged value is served if the NVS data CRC lets
 * it through (the store has no CRC of its own).
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/settings/settings.h>

#include "app_store.h"
#include "ntl/ntl_store.h"

#define PIECE0 64u
static uint8_t g_reg0[PIECE0];
static size_t g_reg0_len;
static uint8_t g_reg1[1200];
static size_t g_reg1_len;
static uint8_t g_key[33];
static bool g_key_set;
static uint8_t g_chg[2048];
static size_t g_chg_len;

static int set_cb(const char *name, size_t len, settings_read_cb read_cb,
		  void *cb_arg)
{
	uint8_t buf[1200];
	ssize_t rc;

	if (len > sizeof(buf)) {
		return 0;
	}
	rc = read_cb(cb_arg, buf, len);
	if (rc != (ssize_t)len) {
		return 0;
	}
	if (strcmp(name, "wrg0") == 0 && len <= sizeof(g_reg0)) {
		memcpy(g_reg0, buf, len);
		g_reg0_len = len;
	} else if (strcmp(name, "wrg1") == 0 && len <= sizeof(g_reg1)) {
		memcpy(g_reg1, buf, len);
		g_reg1_len = len;
	} else if (strcmp(name, "wpk") == 0 && len == 33u) {
		memcpy(g_key, buf, len);
		g_key_set = true;
	} else if (strcmp(name, "wch") == 0) {
		memcpy(g_chg, buf, len);
		g_chg_len = len;
	}
	return 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(wrong_store, "ntl", NULL, set_cb, NULL, NULL);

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
	if (settings_save_one("ntl/wrg0", file, PIECE0) != 0) {
		return false;
	}
	memcpy(g_reg1, file + PIECE0, len - PIECE0);
	g_reg1_len = len - PIECE0;
	return settings_save_one("ntl/wrg1", file + PIECE0, len - PIECE0) == 0;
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
	return settings_save_one("ntl/wch", g_chg, g_chg_len) == 0;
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
	return settings_save_one("ntl/wpk", key, 33u) == 0;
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

int app_store_init(void)
{
	g_reg0_len = 0;
	g_reg1_len = 0;
	g_chg_len = 0;
	memset(g_reg0, 0, sizeof(g_reg0));
	memset(g_reg1, 0, sizeof(g_reg1));
	memset(g_chg, 0, sizeof(g_chg));
	memset(g_key, 0, sizeof(g_key));
	g_key_set = false;
	if (settings_subsys_init() != 0) {
		return -1;
	}
	if (settings_load_subtree("ntl") != 0) {
		return -1;
	}
	return 0;
}
