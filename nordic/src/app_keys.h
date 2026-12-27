/*
 * NTL firmware — the registry, this device's own entry and the key
 * agreement of the protocol core (REQ-A-1, REQ-C-1, REQ-C-2, REQ-C-3, REQ-R-7).
 *
 * The protocol core never sees a key: its key provider callback
 * (ntl_key_provider_t, ntl_session.h) is implemented here with the registry
 * public key of the peer, the device's own private scalar (app_demo_registry,
 * test credentials) and the PSA Crypto ECDH of ntl_crypto.c.
 *
 * The two directional keys of a pair depend only on the two static registry
 * keys (REQ-C-2, REQ-C-3) and the key pairs do not rotate (REQ-C-4: "Both
 * directional keys are derived from the same Z each time they are needed
 * (they need not be stored)"). They are therefore derived once, at boot, for
 * every peer of the other role in the registry (app_keys_cache_peers()) and
 * kept here: the exchange path of both roles then carries no ECDH and no
 * P-256 decompression (on the nRF5340 the CC3XX ECDH alone uses
 * a 2584-byte stack frame).
 *
 *
 *   - the registry is the one of the store (a first start commits the
 *     provisioned registry and the provisioned platform key, app_keys_init());
 *   - the provider uses the registry the core uses NOW (app_keys_follow()):
 *     after a signed change was applied the derived keys of the old version
 *     are dropped and the own entry is read again;
 *   - app_keys_provision() writes the provisioned registry and platform key
 *     into the store again (the bench command "clean").
 */
#ifndef APP_KEYS_H
#define APP_KEYS_H

#include <stdint.h>

#include "ntl/ntl_registry.h"

/* The peers whose session keys are held. One wired device talks to one
 * battery device in the demo (REQ-G-6, MAX_SESSIONS = 1); a registry may
 * hold more than one peer. */
#define APP_KEYS_CACHE_MAX 4

typedef struct {
	uint32_t peer_id;
	uint8_t role; /* the registry role the peer was looked up with */
	uint8_t k_bw[16];
	uint8_t k_wb[16];
} app_keys_cached_t;

typedef struct {
	ntl_registry_t reg;      /* the registry of the store, read at init */
	const ntl_registry_t *live; /* the core's registry view (app_keys_follow) */
	uint8_t file[NTL_REGISTRY_MAX]; /* the file that `reg` is a view of */
	ntl_registry_entry_t own; /* this device's own entry (current registry) */
	uint32_t own_id;
	uint8_t role;       /* NTL_REGISTRY_ROLE_WIRED / _BATTERY */
	uint8_t priv[32];   /* the device's own private scalar */
	uint16_t cache_version; /* registry version the cached keys belong to */
	uint8_t cached_count;
	app_keys_cached_t cache[APP_KEYS_CACHE_MAX];
} app_keys_t;

/* a new board's store has no
 * registry and no platform key. app_keys_init() provisions the store before
 * the core reads it:
 *   store has no valid registry -> the provisioned registry is committed, with
 *                                  the version of its header (REQ-R-18)
 *   store has no platform key   -> the provisioned platform key is put
 *                                  (REQ-R-14)
 * A registry the store already holds is NEVER replaced by the provisioned one:
 * only a signed change (REQ-R-12) or the bench command "clean"
 * (app_keys_provision()) rewrites it. Returns 0 or a negative code. */
int app_keys_provision(void);

/* Read the registry of the store (provisioning the store first, see above),
 * decode it and require this device's own entry of the role (REQ-R-1,
 * REQ-M-6). Returns 0 or a negative code. */
int app_keys_init(app_keys_t *k, uint8_t role);

/* The core's registry view (its ntl_registry_holder_t.view): from now on the
 * provider looks the peers up in it and the own entry is read from it. Call it
 * right after ntl_wired_init() / ntl_battery_init(). Static inline: an
 * assignment only, so a host test that stands in for app_keys_provider() needs
 * no symbol for it. */
static inline void app_keys_follow(app_keys_t *k, const ntl_registry_t *view)
{
	if (k != NULL && view != NULL) {
		k->live = view;
	}
}

/* Derive K_BW and K_WB (REQ-C-2, REQ-C-3) once for every peer of the other
 * role in the registry and keep them; prints one summary line. Call it at
 * boot, on the main thread (CONFIG_MAIN_STACK_SIZE; the derivation needs the
 * CC3XX ECDH chain, see Kconfig). Returns the number of peers cached or a
 * negative code. */
int app_keys_cache_peers(app_keys_t *k);

/* The key provider of ntl_session.h: the peer must be a registry entry of
 * role_required; returns K_BW and K_WB of the pair (REQ-C-3: two keys, the
 * HKDF info strings "NTL-v1 B-to-W" and "NTL-v1 W-to-B") from the cache of app_keys_cache_peers(), or derives and caches them
 * on the first use. The registry is the one the core uses now: after a signed
 * change the cache of the old version is dropped and the keys are derived from
 * the current entry again. */
int app_keys_provider(void *ctx, uint32_t peer_id, uint8_t role_required,
		      uint8_t k_bw[16], uint8_t k_wb[16]);

#endif /* APP_KEYS_H */
