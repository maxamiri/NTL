/*
 * Host test: the provisioned values
 * in the store and the key provider of app_keys.c — the REAL app_keys.c of the
 * platform (nordic/src/app_keys.c on Nordic, main/app_keys.c on ESP32-C6)
 * with the real registry codec and the real app_demo_registry.c.
 *
 * 1. First start on an empty store: app_keys_init() commits the provisioned
 *    registry (version of its header) and puts the provisioned platform key
 *    (the demo key of the vectors).
 * 2. A store that holds a registry keeps it: a start after an applied change
 *    (the store holds the new version) does not replace it with the
 *    provisioned one (REQ-R-12).
 * 3. The provider uses the registry the core uses now (app_keys_follow()):
 *    add, replace and remove of a peer, each followed by the right keys (the
 *    derivation from the current entry) and not the wrong ones (the keys of the
 *    old entry); the own entry follows the current registry too.
 *
 * Built for both roles: -DCONFIG_NTL_ROLE_BATTERY (device 202) and
 * -DCONFIG_NTL_ROLE_WIRED (device 101); the provisioned registry is the demo
 * registry of TC-21 (wired 101, battery 202, version 5).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "app_demo_registry.h"
#include "app_keys.h"
#include "app_store.h"

#include "ntl/ntl_bytes.h"
#include "ntl/ntl_crypto.h"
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

#if defined(CONFIG_NTL_ROLE_WIRED)
#define OWN_ROLE NTL_REGISTRY_ROLE_WIRED
#define OTHER_ROLE NTL_REGISTRY_ROLE_BATTERY
#define OWN_ID 101u
#define PEER1 202u /* the peer of the demo registry */
#else
#define OWN_ROLE NTL_REGISTRY_ROLE_BATTERY
#define OTHER_ROLE NTL_REGISTRY_ROLE_WIRED
#define OWN_ID 202u
#define PEER1 101u /* the peer of the demo registry */
#endif
#define PEER2 501u /* a peer added by a signed change */
#define PEER3 502u /* a peer added and removed again */

/* ---- the store of the test (an in-memory ntl_store_t) ------------------- */

static uint8_t g_reg[NTL_REGISTRY_MAX];
static size_t g_reglen;
static uint8_t g_pkey[NTL_REGISTRY_KEY_LEN];
static bool g_has_pkey;
static int g_commits;
static int g_pkputs;

static bool st_registry_get(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	(void)ctx;
	if (g_reglen == 0 || cap < g_reglen) {
		return false;
	}
	memcpy(buf, g_reg, g_reglen);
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
	if (len > sizeof(g_reg)) {
		return false;
	}
	memcpy(g_reg, file, len);
	g_reglen = len;
	g_commits++;
	return true;
}

static const uint8_t *st_changes_get(void *ctx, size_t *len)
{
	(void)ctx;
	if (len != NULL) {
		*len = 0;
	}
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
	if (!g_has_pkey) {
		return false;
	}
	memcpy(out, g_pkey, 33);
	return true;
}

static bool st_platform_key_put(void *ctx, const uint8_t key[33])
{
	(void)ctx;
	memcpy(g_pkey, key, 33);
	g_has_pkey = true;
	g_pkputs++;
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

/* ---- registries built for the test (ntl_registry_encode) ----------------- */

static ntl_registry_entry_t entry_of(uint32_t id, uint8_t role, uint8_t tag)
{
	ntl_registry_entry_t e;

	memset(&e, 0, sizeof(e));
	e.device_id = id;
	e.role = role;
	e.public_key[0] = 0x02;
	for (int i = 1; i < 33; i++) {
		e.public_key[i] = (uint8_t)(tag + i);
	}
	/* DEF-R-2: a wired entry carries the service UUID and the broadcast
	 * key (70 octets); a battery entry has 16 zero octets there (54). */
	if (role == NTL_REGISTRY_ROLE_WIRED) {
		for (int i = 0; i < 16; i++) {
			e.service_uuid[i] = (uint8_t)(0x30 + i);
			e.broadcast_key[i] = (uint8_t)(tag ^ i);
		}
	}
	return e;
}

/* The demo registry of the provisioned values as an entry list (v1): the own
 * entry and the peer. */
static int demo_entries(ntl_registry_entry_t *out, int max)
{
	ntl_registry_t view;
	ntl_registry_entry_t e;
	int n = 0;

	if (ntl_registry_decode(app_provisioned_registry,
				app_provisioned_registry_len, &view) != NTL_OK) {
		return 0;
	}
	if (ntl_registry_lookup(&view, OWN_ID, OWN_ROLE, &e) == NTL_OK &&
	    n < max) {
		out[n++] = e;
	}
	if (ntl_registry_lookup(&view, PEER1, OTHER_ROLE, &e) == NTL_OK &&
	    n < max) {
		out[n++] = e;
	}
	return n;
}

/* A registry file of `n` entries (ascending device ID), decoded into `view`.
 * The file is DEF-R-1 + DEF-R-4: 10 octets, 54 per battery entry, 70 per wired
 * entry (ntl_registry_encode validated the entries). */
static bool build_reg(uint16_t version, const ntl_registry_entry_t *e, int n,
		      uint8_t *file, size_t cap, size_t *len,
		      ntl_registry_t *view)
{
	ntl_registry_entry_t sorted[8]; /* n <= 8 in this test */
	size_t total = NTL_REGISTRY_HEADER_LEN;
	int k = 0;

	if (n > 8) {
		return false;
	}
	for (int i = 0; i < n; i++) {
		int j = 0;

		while (j < k && sorted[j].device_id < e[i].device_id) {
			j++;
		}
		memmove(&sorted[j + 1], &sorted[j],
			(size_t)(k - j) * sizeof(sorted[0]));
		sorted[j] = e[i];
		k++;
		total += ntl_registry_entry_len(e[i].role);
	}
	if (ntl_registry_encode(sorted, (uint16_t)k, version, file, cap) !=
	    NTL_OK) {
		return false;
	}
	*len = total;
	return ntl_registry_decode(file, *len, view) == NTL_OK;
}

/* ---- the reference derivation (the test's own copy of REQ-C-2, REQ-C-3) -- */

static void derive_ref(uint32_t peer, uint8_t role, const ntl_registry_t *view,
		       uint8_t k_bw[16], uint8_t k_wb[16])
{
	ntl_registry_entry_t e;
	uint8_t pub[NTL_P256_UNCOMPRESSED_LEN];
	uint8_t z[32];

	memset(k_bw, 0, 16);
	memset(k_wb, 0, 16);
	if (ntl_registry_lookup(view, peer, role, &e) != NTL_OK) {
		return;
	}
	if (ntl_registry_public_key(&e, pub) != NTL_OK) {
		return;
	}
	if (ntl_ecdh_shared_secret(app_provisioned_private_key, pub, z) !=
	    NTL_OK) {
		return;
	}
	(void)ntl_key_schedule(z, k_bw, k_wb);
}

static bool same(const uint8_t *a, const uint8_t *b, size_t n)
{
	return memcmp(a, b, n) == 0;
}

/* The provider returns exactly the derivation from the current registry. */
static bool provider_is(const app_keys_t *k, const ntl_registry_t *view,
			uint32_t peer, uint8_t role)
{
	uint8_t bw[16], wb[16], rw[16], rwb[16];
	int rc;

	rc = app_keys_provider((void *)k, peer, role, bw, wb);
	if (rc != NTL_OK) {
		return false;
	}
	derive_ref(peer, role, view, rw, rwb);
	return same(bw, rw, 16) && same(wb, rwb, 16);
}

int main(void)
{
	static uint8_t fb[8][NTL_REGISTRY_MAX]; /* the files the views point at */
	app_keys_t k;
	ntl_registry_entry_t demo[8], e[8];
	size_t flen = 0;
	ntl_registry_t view2, view3, view4, view5, view6, view7;
	int n, commits0, pkputs0;
	uint8_t old_bw[16], old_wb[16], bw[16], wb[16];

	/* ---- 1. first start on an empty store ----------------------------- */
	g_reglen = 0;
	g_has_pkey = false;
	g_commits = 0;
	g_pkputs = 0;
	CHECK(app_keys_init(&k, OWN_ROLE) == 0,
	      "first start on an empty store: app_keys_init()");
	CHECK(g_reglen == app_provisioned_registry_len &&
	      same(g_reg, app_provisioned_registry, g_reglen),
	      "the store now holds the provisioned registry (the demo registry, TC-21)");
	CHECK(g_commits == 1, "the provisioned registry was committed once");
	CHECK(g_has_pkey &&
	      same(g_pkey, app_provisioned_platform_key, 33),
	      "the store now holds the provisioned platform key (the demo key of the vectors)");
	CHECK(g_pkputs == 1, "the provisioned platform key was put once");
	CHECK(k.reg.version == 5u, "the registry read is version 5 (the demo registry)");
	CHECK(app_keys_cache_peers(&k) == 1, "one peer key pair derived and cached");

	/* the peer of the demo registry: the keys of the current entry, and
	 * nothing for an unknown device or the own role */
	CHECK(provider_is(&k, &k.reg, PEER1, OTHER_ROLE),
	      "the provider gives K_BW and K_WB of the peer (REQ-C-2, REQ-C-3)");
	CHECK(app_keys_provider(&k, 999u, OTHER_ROLE, bw, wb) ==
	      NTL_ERR_NOT_FOUND,
	      "a device outside the registry: NTL_ERR_NOT_FOUND (REQ-R-7)");
	CHECK(app_keys_provider(&k, PEER1, OWN_ROLE, bw, wb) ==
	      NTL_ERR_NOT_FOUND,
	      "a device of the own role only: NTL_ERR_NOT_FOUND (REQ-R-7)");

	/* ---- 2. a store that holds a registry keeps it ------------------- */
	n = demo_entries(demo, 8);
	CHECK(n == 2, "the demo registry has the own entry and the peer");
	e[0] = demo[0];
	e[1] = demo[1];
	e[2] = entry_of(PEER2, OTHER_ROLE, 0x40);
	CHECK(build_reg(6u, e, 3, fb[0], sizeof(fb[0]), &flen, &view2),
	      "a registry of version 6 with the peer 501 added");
	/* the core applied a signed change and committed version 6 */
	CHECK(st_registry_commit(NULL, fb[0], flen, 6u), "the store takes version 6");
	commits0 = g_commits;
	pkputs0 = g_pkputs;
	{
		app_keys_t k2;

		CHECK(app_keys_init(&k2, OWN_ROLE) == 0,
		      "restart after an applied change: app_keys_init()");
		CHECK(k2.reg.version == 6u,
		      "the registry read is version 6, not the provisioned one");
		CHECK(g_commits == commits0 &&
		      g_reglen == flen && same(g_reg, fb[0], flen),
		      "the provisioned registry was NOT committed over the stored one (REQ-R-12)");
		CHECK(g_pkputs == pkputs0,
		      "the platform key in the store was not written again");
		CHECK(app_keys_cache_peers(&k2) == 2,
		      "two peer key pairs derived at the restart");
		CHECK(provider_is(&k2, &k2.reg, PEER1, OTHER_ROLE) &&
		      provider_is(&k2, &k2.reg, PEER2, OTHER_ROLE),
		      "the keys of both peers come from the registry of the store");

		/* ---- 3. the provider follows the registry of the core ------ */
		app_keys_follow(&k2, &view2);
		CHECK(provider_is(&k2, &view2, PEER2, OTHER_ROLE),
		      "the provider uses the core's registry view (app_keys_follow)");

		/* add: a peer that was unknown becomes known */
		CHECK(app_keys_provider(&k2, PEER3, OTHER_ROLE, bw, wb) ==
		      NTL_ERR_NOT_FOUND,
		      "before the add: the new peer is NTL_ERR_NOT_FOUND");

		e[0] = demo[0];
		e[1] = demo[1];
		e[2] = entry_of(PEER2, OTHER_ROLE, 0x40);
		e[3] = entry_of(PEER3, OTHER_ROLE, 0x60);
		CHECK(build_reg(7u, e, 4, fb[1], sizeof(fb[1]), &flen, &view3),
		      "a registry of version 7 with the peer 502 added (add)");
		app_keys_follow(&k2, &view3);
		CHECK(provider_is(&k2, &view3, PEER3, OTHER_ROLE),
		      "add: the added peer has the keys of its new entry");
		CHECK(provider_is(&k2, &view3, PEER1, OTHER_ROLE) &&
		      provider_is(&k2, &view3, PEER2, OTHER_ROLE),
		      "add: the keys of the other peers stay right");

		/* replace: the peer's public key changes */
		CHECK(app_keys_provider(&k2, PEER1, OTHER_ROLE, old_bw,
					old_wb) == NTL_OK,
		      "the keys of the peer before the replace");
		e[0] = demo[0];
		e[1] = entry_of(PEER1, OTHER_ROLE, 0x90); /* another public key */
		e[2] = entry_of(PEER2, OTHER_ROLE, 0x40);
		e[3] = entry_of(PEER3, OTHER_ROLE, 0x60);
		CHECK(build_reg(8u, e, 4, fb[2], sizeof(fb[2]), &flen, &view4),
		      "a registry of version 8 with the peer's entry replaced (replace)");
		app_keys_follow(&k2, &view4);
		CHECK(provider_is(&k2, &view4, PEER1, OTHER_ROLE),
		      "replace: the peer has the keys of its new entry");
		CHECK(app_keys_provider(&k2, PEER1, OTHER_ROLE, bw, wb) ==
			      NTL_OK &&
		      !(same(bw, old_bw, 16) && same(wb, old_wb, 16)),
		      "replace: the keys of the old entry are NOT given any more");
		CHECK(app_keys_provider(&k2, PEER1, OTHER_ROLE, bw, wb) ==
			      NTL_OK &&
		      !same(bw, old_bw, 16),
		      "replace: K_BW differs from the one of the old entry");

		/* remove: a peer disappears */
		e[0] = demo[0];
		e[1] = entry_of(PEER1, OTHER_ROLE, 0x90);
		e[2] = entry_of(PEER2, OTHER_ROLE, 0x40);
		CHECK(build_reg(9u, e, 3, fb[3], sizeof(fb[3]), &flen, &view5),
		      "a registry of version 9 with the peer 502 removed (remove)");
		app_keys_follow(&k2, &view5);
		CHECK(app_keys_provider(&k2, PEER3, OTHER_ROLE, bw, wb) ==
		      NTL_ERR_NOT_FOUND,
		      "remove: the removed peer is NTL_ERR_NOT_FOUND");
		CHECK(provider_is(&k2, &view5, PEER1, OTHER_ROLE) &&
		      provider_is(&k2, &view5, PEER2, OTHER_ROLE),
		      "remove: the keys of the remaining peers are right");

		/* the own entry follows the registry too */
		e[0] = entry_of(OWN_ID, OWN_ROLE, 0xA0);
		e[1] = entry_of(PEER1, OTHER_ROLE, 0x90);
		e[2] = entry_of(PEER2, OTHER_ROLE, 0x40);
		CHECK(build_reg(10u, e, 3, fb[4], sizeof(fb[4]), &flen, &view6),
		      "a registry of version 10 with the own entry replaced");
		app_keys_follow(&k2, &view6);
		/* the version check runs at the next use of the registry (the
		 * provider); the own entry is read again there */
		(void)app_keys_provider(&k2, PEER1, OTHER_ROLE, bw, wb);
		{
			ntl_registry_entry_t own = entry_of(OWN_ID, OWN_ROLE, 0xA0);

			CHECK(same(k2.own.public_key, own.public_key, 33) &&
			      same(k2.own.service_uuid, own.service_uuid, 16),
			      "the own entry is the one of the current registry");
		}
		CHECK(provider_is(&k2, &view6, PEER1, OTHER_ROLE),
		      "after the own entry changed the peer keys are still right");

		/* an own entry that the current registry does not hold */
		e[0] = entry_of(PEER1, OTHER_ROLE, 0x90);
		e[1] = entry_of(PEER2, OTHER_ROLE, 0x40);
		CHECK(build_reg(11u, e, 2, fb[5], sizeof(fb[5]), &flen, &view7),
		      "a registry of version 11 without the own entry");
		app_keys_follow(&k2, &view7);
		(void)app_keys_provider(&k2, PEER1, OTHER_ROLE, bw, wb);
		CHECK(k2.own.device_id == 0u,
		      "the own entry is gone when the current registry has none (REQ-R-7)");
	}

	/* ---- 4. a store with a registry but no platform key --------------- */
	/* (the registry stays; only the missing platform key is put) */
	g_has_pkey = false;
	pkputs0 = g_pkputs;
	commits0 = g_commits;
	{
		app_keys_t k3;

		CHECK(app_keys_init(&k3, OWN_ROLE) == 0,
		      "a store with a registry but no platform key starts");
		CHECK(g_commits == commits0,
		      "the stored registry was not replaced");
		CHECK(g_has_pkey && g_pkputs == pkputs0 + 1,
		      "the provisioned platform key was put (REQ-R-14)");
	}

	if (g_fail == 0) {
		printf("all checks passed\n");
		return 0;
	}
	printf("%d check(s) failed\n", g_fail);
	return 1;
}
