/*
 * NTL protocol core — the BLE binding's constants and helpers (spec 1.0.0,
 * gatt.md §5). Everything that names the Bluetooth Low Energy binding stands
 * in this file and in ntl_ble.c / ntl_ble_adv.c; the core files of src/ntl/
 * (the ones without `ble` in the name) know no radio.
 */
#ifndef NTL_BLE_H
#define NTL_BLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_binding.h"
#include "ntl_registry.h"
#include "ntl_types.h"

/* ---- REQ-G-19: the constants of the BLE binding ------------------------ */
#define NTL_BLE_MIN_MTU              67u  /* REQ-M-28: the required minimum */
#define NTL_BLE_MAX_ATTRIBUTE_VALUE  512u /* the ATT limit (Core v5.4 Vol 3 Part F §3.2.9) */
#define NTL_BLE_MAX_PIECE            512u /* REQ-BC-6: maxPiece(515) */
#define NTL_BLE_MAX_PIECE_AT_MIN_MTU 64u  /* REQ-M-29: maxPiece(67) */
#define NTL_BLE_MTU_MAX              515u

/* gatt.md §5.5: the ATT error codes (REQ-G-14, REQ-M-22). */
#define NTL_BLE_ATT_ERROR_INVALID_LENGTH 0x0Du
#define NTL_BLE_ATT_ERROR_APPLICATION    0x80u

/* The struct ntl_binding of this binding: pulled (REQ-BC-10), the largest
 * piece maxPiece(MTU) = min(MTU - 3, 512) (REQ-M-27). */
struct ntl_binding ntl_ble_binding(uint16_t mtu);

/* REQ-M-27: maxPiece(MTU) = min(MTU - 3, 512) octets; 0 when MTU < 4. */
size_t ntl_ble_max_piece(uint16_t mtu);

/* ---- REQ-R-5: the derived characteristic UUIDs -------------------------- */
/* The UUIDs obtained by replacing octet 15 of the service UUID with 0xF1
 * (nonce / fetch), 0xF2 (data) and 0xF3 (ack); NTL_ERR_FORMAT for any other
 * tag. */
int ntl_ble_characteristic_uuid(const uint8_t service_uuid[NTL_REGISTRY_UUID_LEN],
				uint8_t tag,
				uint8_t out[NTL_REGISTRY_UUID_LEN]);
/* REQ-G-1: the 16-octet UUID in the octet order a 128-bit GATT UUID goes on
 * air in (the reverse of the RFC 4122 order of the registry). */
void ntl_ble_uuid128_wire_order(const uint8_t rfc4122[NTL_REGISTRY_UUID_LEN],
				uint8_t wire[NTL_REGISTRY_UUID_LEN]);

/* ---- REQ-M-2 / REQ-G-16: the advertising data --------------------------- */
#define NTL_AD_FLAGS_LEN         3u  /* 02 01 06 */
#define NTL_AD_MFG_LEN           28u /* 1B FF FF FF ‖ payload */
#define NTL_AD_LEN               (NTL_AD_FLAGS_LEN + NTL_AD_MFG_LEN) /* 31 */

#define NTL_AD_TYPE_FLAGS        0x01u
#define NTL_AD_TYPE_MANUFACTURER 0xFFu
#define NTL_AD_FLAGS_VALUE       0x06u
#define NTL_AD_COMPANY_ID        0xFFFFu
#define NTL_AD_COMPANY_LEN       2u

#define NTL_AD_FLAGS_OFFSET        0u
#define NTL_AD_FLAGS_TYPE_OFFSET   1u
#define NTL_AD_FLAGS_VALUE_OFFSET  2u
#define NTL_AD_MFG_OFFSET          NTL_AD_FLAGS_LEN
#define NTL_AD_MFG_TYPE_OFFSET     (NTL_AD_MFG_OFFSET + 1u)
#define NTL_AD_MFG_COMPANY_OFFSET  (NTL_AD_MFG_OFFSET + 2u)
#define NTL_AD_PAYLOAD_OFFSET      (NTL_AD_MFG_OFFSET + 4u)

/* Builds the 31 octets of REQ-M-2 from the 24-octet broadcast payload. */
int ntl_ad_encode(const uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN],
		  uint8_t out[NTL_AD_LEN]);
/* Walks the AD structures and returns a pointer to the payload of the first
 * Manufacturer Specific Data structure with company identifier 0xFFFF, or
 * NULL. */
const uint8_t *ntl_ad_manufacturer_payload(const uint8_t *ad, size_t len,
					   size_t *out_payload_len);

#endif /* NTL_BLE_H */
