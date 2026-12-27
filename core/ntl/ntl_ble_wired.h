/*
 * NTL firmware — the BLE wired device's request path (gatt.md §5.4, §5.5,
 * REQ-G-12, REQ-G-20). Pure C: no Zephyr type, no Bluetooth call. app_wired.c
 * supplies the core, the connection and the command executer; the host test
 * tests/ble_wired/ supplies fakes.
 *
 * The path: one request event of the GATT server — a write of the data
 * characteristic (one piece, kind DATA), a read of the nonce / fetch
 * characteristic (Requested, kind NONCE_MESSAGE or FETCHED_DATA) — goes to the
 * core; the reply of that request (the 21-octet nonce message, one piece of
 * the fetched data, or an ATT error code) is picked out of the command list,
 * and the other commands (the ACK notification, the refusal byte, the
 * delivered payload, the timers) go to the adapter through on_cmds.
 */
#ifndef NTL_BLE_WIRED_H
#define NTL_BLE_WIRED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_binding.h"
#include "ntl_ble.h"
#include "ntl_session.h"

/* The reply of one request: the 21-octet nonce message or one piece of the
 * fetched data (at most maxPiece(MTU) octets), or the ATT error code of a
 * refusal (REQ-BC-7; gatt.md §5.5: 0x80 for Refuse(NOT_NOW), 0x0D for a write
 * value of 0 or of more than maxPiece(MTU) octets). */
typedef struct {
	uint8_t buf[NTL_BLE_MAX_PIECE];
	size_t len;
	bool has_reply;
	int att_error;
	bool no_session; /* the request belongs to no exchange of this device */
} ntl_ble_wired_reply_t;

/* The commands other than the reply, in order (carried out by the adapter). */
typedef void (*ntl_ble_wired_cmds_fn)(void *ctx, const ntl_wcommands_t *cmds);

/* Feeds one request event to the wired core. `peer` is the identity of the
 * connection the event belongs to; `mtu` the negotiated ATT MTU of the
 * connection (REQ-M-28: below 67 every request is answered 0x80). A request of
 * a connection that is not the exchange of this device (a second connection,
 * REQ-G-6) is answered "not now" and changes nothing (REQ-BC-7, REQ-G-14). */
void ntl_ble_wired_request(ntl_wired_t *w, const ntl_wevent_t *ev, uint16_t mtu,
			   ntl_ble_wired_reply_t *r,
			   ntl_ble_wired_cmds_fn on_cmds, void *ctx);

#endif /* NTL_BLE_WIRED_H */
