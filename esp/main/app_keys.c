/* NTL firmware, ESP32-C6 — the key provider (see app_keys.h).
 * The counterpart of nordic/src/app_keys.c: the same logic and the same
 * console lines, printf in place of printk. */

#include "app_keys.h"

#include <stdio.h>
#include <string.h>


#include "app_demo_registry.h"
#include "app_store.h"
#include "ntl/ntl_bytes.h"
#include "ntl/ntl_crypto.h"

/* ---- the provisioned values in the store  - */

/* The provisioned registry (app_demo_registry.c: the demo registry of TC-21,
 * or the bench folder with CONFIG_NTL_BENCH_REGISTRY) committed with the
 * version of its own header (REQ-R-1, REQ-R-18). */
static int provision_registry(const ntl_store_t *store)
{
	ntl_registry_t view;
	int rc;

	if (app_provisioned_registry_len == 0) {
		printf("NTL PROVISION: no registry is provisioned (CONFIG_NTL_DEMO_REGISTRY=n and no bench folder); the store stays without a registry\n");
		return NTL_ERR_PARAM;
	}
	rc = ntl_registry_decode(app_provisioned_registry,
				 app_provisioned_registry_len, &view);
	if (rc != NTL_OK) {
		printf("NTL PROVISION: the provisioned registry is not a valid registry (%d); nothing committed\n",
		       rc);
		return rc;
	}
	if (!ntl_store_registry_commit(store, app_provisioned_registry,
				       app_provisioned_registry_len,
				       view.version)) {
		printf("NTL PROVISION: the store refused the provisioned registry (%u octets, version %u)\n",
		       (unsigned int)app_provisioned_registry_len,
		       (unsigned int)view.version);
		return NTL_OUTCOME_BAD_STATE;
	}
	printf("NTL PROVISION: the provisioned registry is committed: %u octets, version %u, %u entries (REQ-R-1, REQ-R-18)\n",
	       (unsigned int)app_provisioned_registry_len,
	       (unsigned int)view.version, (unsigned int)view.entry_count);
	return NTL_OK;
}

/* The provisioned platform key (REQ-R-14), 33 octets. */
static int provision_platform_key(const ntl_store_t *store)
{
	bool empty = true;

	for (size_t i = 0; i < NTL_REGISTRY_KEY_LEN; i++) {
		if (app_provisioned_platform_key[i] != 0u) {
			empty = false;
		}
	}
	if (empty) {
		printf("NTL PROVISION: no platform key is provisioned; none put in the store\n");
		return NTL_ERR_PARAM;
	}
	if (store == NULL || store->platform_key_put == NULL) {
		return NTL_ERR_PARAM;
	}
	if (!store->platform_key_put(store->ctx, app_provisioned_platform_key)) {
		printf("NTL PROVISION: the store refused the provisioned platform key (REQ-R-14)\n");
		return NTL_OUTCOME_BAD_STATE;
	}
	printf("NTL PROVISION: the provisioned platform key is put in the store (REQ-R-14)\n");
	return NTL_OK;
}

int app_keys_provision(void)
{
	const ntl_store_t *store = app_store();
	int rc;

	rc = provision_registry(store);
	if (rc != NTL_OK) {
		return rc;
	}
	return provision_platform_key(store);
}

/* ---- the registry the provider uses ------------------------------------- */

static const ntl_registry_t *current(const app_keys_t *k)
{
	return k->live != NULL ? k->live : &k->reg;
}

/* a signed change makes the registry of the
 * core a new version. The keys derived from the old one are dropped and the
 * own entry is read again from the current registry; the next provider call
 * derives the keys of a peer from its current entry (or answers "not found"
 * for a peer that was removed). */
static void sync_version(app_keys_t *k)
{
	const ntl_registry_t *reg = current(k);
	uint16_t was = k->cache_version;
	uint8_t dropped = k->cached_count;

	if (reg->version == was) {
		return;
	}
	if (k->cached_count != 0u) {
		ntl_memzero(k->cache, sizeof(k->cache));
	}
	k->cached_count = 0;
	k->cache_version = reg->version;
	if (ntl_registry_lookup(reg, k->own_id, k->role, &k->own) != NTL_OK) {
		printf("NTL KEYS: registry version %u: device %u has no %s entry any more; no own entry (REQ-R-7)\n",
		       (unsigned int)reg->version, (unsigned int)k->own_id,
		       k->role == NTL_REGISTRY_ROLE_WIRED ? "wired" : "battery");
		memset(&k->own, 0, sizeof(k->own));
	}
	printf("NTL KEYS: registry version %u (was %u): the %u derived key pair(s) of the old version are dropped; the own entry is read again (REQ-R-17)\n",
	       (unsigned int)reg->version, (unsigned int)was,
	       (unsigned int)dropped);
}

int app_keys_init(app_keys_t *k, uint8_t role)
{
	const ntl_store_t *store;
	uint8_t pk[NTL_REGISTRY_KEY_LEN];
	size_t len = 0;
	int rc;

	if (k == NULL) {
		return -1;
	}
	memset(k, 0, sizeof(*k));
	store = app_store();

	/* a new board has neither a registry
	 * nor the platform key in its store. Both provisioned values are
	 * written once, before the core reads them; a registry the store
	 * already holds is never replaced (REQ-R-12). */
	if (!ntl_store_registry_get(store, k->file, sizeof(k->file), &len) ||
	    len == 0u) {
		printf("NTL PROVISION: the store holds no valid registry; the provisioned one is committed (first start)\n");
		rc = provision_registry(store);
		if (rc != NTL_OK) {
			return rc;
		}
		len = 0;
		if (!ntl_store_registry_get(store, k->file, sizeof(k->file),
					    &len) ||
		    len == 0u) {
			printf("NTL PROVISION: the store holds no registry after the commit\n");
			return NTL_ERR_STATE;
		}
	} else {
		printf("NTL PROVISION: the store holds a registry (%u octets); the provisioned one is not committed (REQ-R-12)\n",
		       (unsigned int)len);
	}
	if (!ntl_store_platform_key_get(store, pk)) {
		printf("NTL PROVISION: the store holds no platform key; the provisioned one is put (REQ-R-14)\n");
		rc = provision_platform_key(store);
		if (rc != NTL_OK) {
			/* REQ-R-14: a registry without the key is usable; no
			 * change can be applied. */
			printf("NTL PROVISION: the platform key could not be stored (%d); no registry change can be applied (REQ-R-14)\n",
			       rc);
		}
	}

	rc = ntl_registry_decode(k->file, len, &k->reg);
	if (rc != NTL_OK) {
		printf("NTL KEYS: the registry of the store is not a valid registry (%d)\n",
		       rc);
		return rc;
	}
#if defined(CONFIG_NTL_BENCH_REGISTRY)
	/* the registry and the private scalar come from the bench folder
	 * (registry.bin, keys/<id>.key) and are compiled into the image. */
	printf("NTL KEYS: bench registry and bench private key (CONFIG_NTL_BENCH_REGISTRY=y; not for deployment, SEC-14)\n");
#endif
	k->own_id = (uint32_t)CONFIG_NTL_DEVICE_ID;
	k->role = role;
	memcpy(k->priv, app_provisioned_private_key, sizeof(k->priv));
	rc = ntl_registry_lookup(&k->reg, k->own_id, role, &k->own);
	if (rc != NTL_OK) {
		return rc;
	}
	k->cache_version = k->reg.version;
	printf("NTL KEYS: device %u is a %s entry; %u entries, registry version %u\n",
	       (unsigned int)k->own_id,
	       role == NTL_REGISTRY_ROLE_WIRED ? "wired" : "battery",
	       (unsigned int)k->reg.entry_count, (unsigned int)k->reg.version);
	return 0;
}

static app_keys_cached_t *cache_find(app_keys_t *k, uint32_t peer_id,
				     uint8_t role)
{
	for (uint8_t i = 0; i < k->cached_count && i < APP_KEYS_CACHE_MAX; i++) {
		if (k->cache[i].peer_id == peer_id && k->cache[i].role == role) {
			return &k->cache[i];
		}
	}
	return NULL;
}

/* REQ-C-2 (Z = x([d]Q), all-zero refused), REQ-C-3 (HKDF -> K_BW, K_WB):
 * the derivation without the cache. */
static int derive(void *ctx, const ntl_registry_entry_t *entry,
		  uint8_t k_bw[16], uint8_t k_wb[16])
{
	app_keys_t *k = ctx;
	uint8_t pub[NTL_P256_UNCOMPRESSED_LEN];
	uint8_t z[32];
	int rc;

	/* REQ-R-6: the validated public key, decompressed (P-256). */
	rc = ntl_registry_public_key(entry, pub);
	if (rc != NTL_OK) {
		return rc;
	}
	rc = ntl_ecdh_shared_secret(k->priv, pub, z);
	if (rc != NTL_OK) {
		return rc;
	}
	rc = ntl_key_schedule(z, k_bw, k_wb);
	ntl_memzero(z, sizeof(z));
	return rc;
}

int app_keys_cache_peers(app_keys_t *k)
{
	const ntl_registry_t *reg;
	uint16_t n;
	int cached = 0;

	if (k == NULL) {
		return NTL_ERR_PARAM;
	}
	sync_version(k);
	reg = current(k);
	n = reg->entry_count;
	for (uint16_t i = 0; i < n; i++) {
		ntl_registry_entry_t entry;
		uint8_t k_bw[16];
		uint8_t k_wb[16];

		if (ntl_registry_entry_at(reg, i, &entry) != NTL_OK) {
			continue;
		}
		/* The other side of the pair: a wired device keeps the keys of
		 * its battery peers, a battery device those of the wired
		 * devices (the role_required its core passes). */
		if (entry.role == k->role) {
			continue;
		}
		if (cache_find(k, entry.device_id, entry.role) != NULL) {
			cached++;
			continue;
		}
		if (k->cached_count >= APP_KEYS_CACHE_MAX) {
			continue;
		}
		if (derive(k, &entry, k_bw, k_wb) != NTL_OK) {
			printf("NTL KEYS: session keys of peer %u not derived at boot (REQ-C-2, REQ-C-3)\n",
			       (unsigned int)entry.device_id);
			continue;
		}
		{
			app_keys_cached_t *c = &k->cache[k->cached_count];

			c->peer_id = entry.device_id;
			c->role = entry.role;
			memcpy(c->k_bw, k_bw, sizeof(c->k_bw));
			memcpy(c->k_wb, k_wb, sizeof(c->k_wb));
			k->cached_count++;
			cached++;
		}
		ntl_memzero(k_bw, sizeof(k_bw));
		ntl_memzero(k_wb, sizeof(k_wb));
	}
	printf("NTL KEYS: %d peer key pair(s) derived at boot and cached (REQ-C-4; the exchange path derives nothing)\n",
	       cached);
	return cached;
}

int app_keys_provider(void *ctx, uint32_t peer_id, uint8_t role_required,
		      uint8_t k_bw[16], uint8_t k_wb[16])
{
	app_keys_t *k = ctx;
	const ntl_registry_t *reg;
	ntl_registry_entry_t entry;
	app_keys_cached_t *hit;
	int rc;

	if (k == NULL) {
		return NTL_ERR_PARAM;
	}
	sync_version(k);
	reg = current(k);
	/* REQ-R-7: the peer is a registry entry of the role required of the
	 * registry the core uses now. */
	rc = ntl_registry_lookup(reg, peer_id, role_required, &entry);
	if (rc != NTL_OK) {
		return rc;
	}
	hit = cache_find(k, peer_id, role_required);
	if (hit != NULL) {
		memcpy(k_bw, hit->k_bw, sizeof(hit->k_bw));
		memcpy(k_wb, hit->k_wb, sizeof(hit->k_wb));
		return NTL_OK;
	}
	/* Not derived at boot (a peer added later, or the cache full): derive
	 * now and keep it. REQ-C-2, REQ-C-3; REQ-C-4 allows the storage. This
	 * path needs the ECDH chain (CONFIG_MAIN_STACK_SIZE) and is not the
	 * exchange path of the demo registry. */
	printf("NTL KEYS: peer %u derived on first use (not cached at boot)\n",
	       (unsigned int)peer_id);
	rc = derive(k, &entry, k_bw, k_wb);
	if (rc != NTL_OK) {
		return rc;
	}
	if (k->cached_count < APP_KEYS_CACHE_MAX) {
		app_keys_cached_t *c = &k->cache[k->cached_count];

		c->peer_id = peer_id;
		c->role = role_required;
		memcpy(c->k_bw, k_bw, sizeof(c->k_bw));
		memcpy(c->k_wb, k_wb, sizeof(c->k_wb));
		k->cached_count++;
	}
	return NTL_OK;
}
