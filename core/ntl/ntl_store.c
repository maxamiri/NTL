/* NTL protocol core — the store interface helpers (ntl_store.h, spec
 * 1.0.0). */

#include "ntl_store.h"

#include <stddef.h>

bool ntl_store_registry_get(const ntl_store_t *store, uint8_t *buf, size_t cap,
			    size_t *len)
{
	if (store == NULL || store->registry_get == NULL || buf == NULL ||
	    len == NULL) {
		return false;
	}
	return store->registry_get(store->ctx, buf, cap, len);
}

bool ntl_store_registry_commit(const ntl_store_t *store, const uint8_t *file,
			       size_t len, uint16_t version)
{
	if (store == NULL || store->registry_commit == NULL || file == NULL) {
		return false;
	}
	return store->registry_commit(store->ctx, file, len, version);
}

const uint8_t *ntl_store_changes_get(const ntl_store_t *store, size_t *len)
{
	if (store == NULL || store->changes_get == NULL) {
		return NULL;
	}
	return store->changes_get(store->ctx, len);
}

bool ntl_store_changes_append(const ntl_store_t *store, const uint8_t *list,
			      size_t len)
{
	if (store == NULL || store->changes_append == NULL || list == NULL) {
		return false;
	}
	return store->changes_append(store->ctx, list, len);
}

bool ntl_store_platform_key_get(const ntl_store_t *store, uint8_t out[33])
{
	if (store == NULL || store->platform_key_get == NULL || out == NULL) {
		return false;
	}
	return store->platform_key_get(store->ctx, out);
}
