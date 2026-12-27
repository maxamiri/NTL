/* NTL protocol core — the BLE binding's helpers (spec 1.0.0, gatt.md §5):
 * the length arithmetic of REQ-M-27 / REQ-M-29, the derived characteristic
 * UUIDs of REQ-R-5 and the wire octet order of REQ-G-1. Pure C, no platform
 * type. */

#include "ntl_ble.h"

#include <string.h>

#include "ntl_types.h"

size_t ntl_ble_max_piece(uint16_t mtu)
{
	size_t m;

	if (mtu < 4u) {
		return 0;
	}
	m = (size_t)mtu - 3u;
	return m > NTL_BLE_MAX_ATTRIBUTE_VALUE ? NTL_BLE_MAX_ATTRIBUTE_VALUE
					       : m;
}

struct ntl_binding ntl_ble_binding(uint16_t mtu)
{
	struct ntl_binding b;
	size_t m = ntl_ble_max_piece(mtu);

	b.max_piece = (uint16_t)m;
	b.pulled = true;
	return b;
}

int ntl_ble_characteristic_uuid(const uint8_t service_uuid[NTL_REGISTRY_UUID_LEN],
				uint8_t tag,
				uint8_t out[NTL_REGISTRY_UUID_LEN])
{
	if (service_uuid == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (tag != NTL_REGISTRY_TAG_NONCE && tag != NTL_REGISTRY_TAG_DATA &&
	    tag != NTL_REGISTRY_TAG_ACK) {
		return NTL_ERR_FORMAT;
	}
	memcpy(out, service_uuid, NTL_REGISTRY_UUID_LEN);
	out[NTL_REGISTRY_UUID_LEN - 1] = tag;
	return NTL_OK;
}

void ntl_ble_uuid128_wire_order(const uint8_t rfc4122[NTL_REGISTRY_UUID_LEN],
				uint8_t wire[NTL_REGISTRY_UUID_LEN])
{
	if (rfc4122 == NULL || wire == NULL) {
		return;
	}
	for (size_t i = 0; i < NTL_REGISTRY_UUID_LEN; i++) {
		wire[i] = rfc4122[NTL_REGISTRY_UUID_LEN - 1u - i];
	}
}
