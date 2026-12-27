/*
 * NTL protocol core — the persistent store interface (spec 1.0.0,
 * doc/implementing.md §2.4, REQ-R-18, REQ-R-19, REQ-A-1).
 *
 * The persistent values of 1.0.0 are: the registry file (registry.md §4), the
 * platform's public key (REQ-R-14) and, on a wired device, the signed changes
 * it keeps (REQ-R-19). Nothing of an exchange is stored: no time, no counter,
 * no nonce. A device whose storage was
 * erased starts normally (SEC-13); it does not find a registry through this
 * interface and must be provisioned again.
 *
 * The contract of every write: when it returns true the value is durable. A
 * write that returns false is not retried by the core: the change is a failed
 * change and the device stops (REQ-R-17, REQ-R-18). The platform adapter
 * (Zephyr settings/NVS in the firmware, a fake in the tests) provides the
 * functions. No I/O here.
 */
#ifndef NTL_STORE_H
#define NTL_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The four operations of the store of 1.0.0:
 *
 *   registry_get    read the stored registry file (the provisioned file, and
 *                   after a committed change the new one) into buf
 *   registry_commit commit one applied change with its version in one atomic
 *                   write (REQ-R-18): the new registry file (header carries
 *                   the new version) and its version; after a power loss the
 *                   store holds the old file (version n) or the new one
 *                   (version n + 1), never a version whose change is not
 *                   stored and never a mixture
 *   changes_get     the signed changes a wired device keeps (REQ-R-19): the
 *                   octets of the list, valid until the next call
 *   changes_append  append signed changes to the kept list in one write
 *   platform_key_get / platform_key_put   the platform's public key, 33-octet
 *                   compressed point (REQ-R-14)
 */
typedef struct ntl_store {
	bool (*registry_get)(void *ctx, uint8_t *buf, size_t cap, size_t *len);
	bool (*registry_commit)(void *ctx, const uint8_t *file, size_t len,
				uint16_t version);
	const uint8_t *(*changes_get)(void *ctx, size_t *len);
	bool (*changes_append)(void *ctx, const uint8_t *list, size_t len);
	bool (*platform_key_get)(void *ctx, uint8_t out[33]);
	bool (*platform_key_put)(void *ctx, const uint8_t key[33]);
	void *ctx;
} ntl_store_t;

/* Thin helpers: false for a NULL store or NULL argument, and never call a
 * NULL function pointer. */
bool ntl_store_registry_get(const ntl_store_t *store, uint8_t *buf, size_t cap,
			    size_t *len);
bool ntl_store_registry_commit(const ntl_store_t *store, const uint8_t *file,
			       size_t len, uint16_t version);
const uint8_t *ntl_store_changes_get(const ntl_store_t *store, size_t *len);
bool ntl_store_changes_append(const ntl_store_t *store, const uint8_t *list,
			      size_t len);
bool ntl_store_platform_key_get(const ntl_store_t *store, uint8_t out[33]);

#endif /* NTL_STORE_H */
