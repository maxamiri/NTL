/*
 * NTL protocol core — the advertising data of the BLE binding (gatt.md §5.6, REQ-M-2, REQ-G-16). The 31-octet legacy advertising
 * data: the 3-octet Flags AD followed by the 28-octet Manufacturer Specific
 * Data AD structure that carries the 24-octet broadcast payload (DEF-M-1)
 * under company identifier 0xFFFF. Pure C: no platform type and no radio API.
 *
 * This is the Bluetooth Low Energy binding's code (DEF-15): the core files
 * without `ble` in the name know no radio.
 */
#include "ntl_ble.h"

#include <string.h>

int ntl_ad_encode(const uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN],
		  uint8_t out[NTL_AD_LEN])
{
	if (payload == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}

	/* Flags AD: length 2, type 0x01, general discoverable, BR/EDR not
	 * supported: 02 01 06. */
	out[NTL_AD_FLAGS_OFFSET] = 2u;
	out[NTL_AD_FLAGS_TYPE_OFFSET] = NTL_AD_TYPE_FLAGS;
	out[NTL_AD_FLAGS_VALUE_OFFSET] = NTL_AD_FLAGS_VALUE;

	/* Manufacturer Specific Data: length 27 = 1 type octet + 2 company
	 * octets + 24 payload octets; type 0xFF; company 0xFFFF little-endian
	 * (FF FF); then the payload. */
	out[NTL_AD_MFG_OFFSET] =
		(uint8_t)(1u + NTL_AD_COMPANY_LEN + NTL_BROADCAST_PAYLOAD_LEN);
	out[NTL_AD_MFG_TYPE_OFFSET] = NTL_AD_TYPE_MANUFACTURER;
	out[NTL_AD_MFG_COMPANY_OFFSET] = (uint8_t)(NTL_AD_COMPANY_ID & 0xFFu);
	out[NTL_AD_MFG_COMPANY_OFFSET + 1u] =
		(uint8_t)((NTL_AD_COMPANY_ID >> 8) & 0xFFu);
	memcpy(out + NTL_AD_PAYLOAD_OFFSET, payload, NTL_BROADCAST_PAYLOAD_LEN);
	return NTL_OK;
}

const uint8_t *ntl_ad_manufacturer_payload(const uint8_t *ad, size_t len,
					   size_t *out_payload_len)
{
	size_t i = 0;

	if (out_payload_len != NULL) {
		*out_payload_len = 0;
	}
	if (ad == NULL) {
		return NULL;
	}
	while (i + 1u < len) {
		uint8_t l = ad[i]; /* length of the fields that follow */

		if (l == 0u) {
			break; /* a zero length ends the AD structures */
		}
		if (1u + (size_t)l > len - i) {
			break; /* malformed: the declared length overruns */
		}
		if (ad[i + 1u] == NTL_AD_TYPE_MANUFACTURER &&
		    (size_t)l >= 1u + NTL_AD_COMPANY_LEN) {
			uint16_t company = (uint16_t)ad[i + 2u] |
					   (uint16_t)((uint16_t)ad[i + 3u] << 8);

			if (company == NTL_AD_COMPANY_ID) {
				if (out_payload_len != NULL) {
					*out_payload_len =
						(size_t)l - 1u - NTL_AD_COMPANY_LEN;
				}
				return ad + i + 4u;
			}
		}
		i += 1u + (size_t)l;
	}
	return NULL;
}
