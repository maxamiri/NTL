/* NTL protocol core — the acceptance rule of a broadcast (spec 1.0.0,
 * REQ-M-7, REQ-M-8). Four steps; no stored time, no clock check. */

#include "ntl_accept.h"

#include <stddef.h>

#include "ntl_codec.h"

ntl_verdict_t ntl_accept_broadcast(const ntl_registry_t *reg,
				   const uint8_t *payload, size_t len,
				   ntl_record_t *out_record)
{
	ntl_registry_entry_t entry;

	/* 1. length (REQ-M-3) */
	if (payload == NULL ||
	    ntl_broadcast_length_verdict(len) != NTL_VERDICT_ACCEPT) {
		return NTL_VERDICT_BAD_LENGTH;
	}
	if (ntl_record_decode(payload, NTL_BROADCAST_RECORD_LEN, out_record) !=
	    NTL_OK) {
		return NTL_VERDICT_BAD_LENGTH;
	}
	/* 2. known wired device (REQ-R-7) */
	if (reg == NULL || out_record == NULL ||
	    ntl_registry_lookup(reg, out_record->device_id,
				NTL_REGISTRY_ROLE_WIRED, &entry) != NTL_OK) {
		return NTL_VERDICT_UNKNOWN_DEVICE;
	}
	/* 3. code under the entry's broadcastKey, constant time (REQ-M-1) */
	if (!ntl_broadcast_mac_ok(entry.broadcast_key, payload)) {
		return NTL_VERDICT_BAD_MAC;
	}
	/* 4. all passed; nothing is stored */
	return NTL_VERDICT_ACCEPT;
}

const char *ntl_verdict_name(ntl_verdict_t v)
{
	switch (v) {
	case NTL_VERDICT_ACCEPT:
		return "ACCEPT";
	case NTL_VERDICT_BAD_LENGTH:
		return "BAD_LENGTH";
	case NTL_VERDICT_UNKNOWN_DEVICE:
		return "UNKNOWN_DEVICE";
	case NTL_VERDICT_BAD_MAC:
		return "BAD_MAC";
	default:
		return "?";
	}
}
