/*
 * NTL firmware — the BLE wired device's request path (gatt.md §5.4, §5.5,
 * REQ-G-12, REQ-G-20). Pure C, no Zephyr and no Bluetooth call.
 */
#include "ntl_ble_wired.h"

#include <string.h>

#include "ntl_ble.h"
#include "ntl_bytes.h"

static bool same_peer(const ntl_wired_t *w, const ntl_wevent_t *ev)
{
	if (ev->peer == NULL) {
		return true;
	}
	return ev->peer_len == w->peer_len &&
	       ntl_ct_equal(w->peer, ev->peer, w->peer_len);
}

void ntl_ble_wired_request(ntl_wired_t *w, const ntl_wevent_t *ev, uint16_t mtu,
			   ntl_ble_wired_reply_t *r,
			   ntl_ble_wired_cmds_fn on_cmds, void *ctx)
{
	const ntl_wcommands_t *cmds;
	ntl_wevent_t e;
	size_t max_piece;

	if (w == NULL || ev == NULL || r == NULL) {
		return;
	}
	memset(r, 0, sizeof(*r));
	e = *ev;

	/* REQ-M-28: a connection whose MTU is below 67 is answered 0x80 for
	 * every request (the MTU exchange itself is the adapter's). */
	if (mtu < NTL_BLE_MIN_MTU) {
		r->att_error = (int)NTL_BLE_ATT_ERROR_APPLICATION;
		return;
	}
	if (!w->active || !same_peer(w, &e)) {
		r->no_session = true;
		if (e.type == NTL_WEV_REQUESTED ||
		    e.type == NTL_WEV_MESSAGE_RECEIVED) {
			r->att_error = (int)NTL_BLE_ATT_ERROR_APPLICATION;
		}
		return;
	}
	max_piece = ntl_ble_max_piece(mtu);

	if (e.type == NTL_WEV_MESSAGE_RECEIVED &&
	    e.kind == (uint8_t)NTL_KIND_DATA) {
		/* REQ-M-20, REQ-M-22, REQ-M-31: a write value of 0 octets or
		 * longer than maxPiece(MTU) is answered 0x0D; no notification,
		 * no state change. */
		if (e.len == 0 || e.len > max_piece) {
			r->att_error = (int)NTL_BLE_ATT_ERROR_INVALID_LENGTH;
			return;
		}
	} else if (e.type == NTL_WEV_MESSAGE_RECEIVED &&
		   e.kind == (uint8_t)NTL_KIND_ACK8) {
		/* REQ-G-3, REQ-M-60, REQ-M-66: the last ACK (16 octets) or
		 * the ACK without a download (28 octets), written on the ack
		 * characteristic; the two are told apart by their length and
		 * the core checks them and reports the delivery (REQ-A-27).
		 * Any other length: 0x0D. */
		if (e.len != NTL_ACK8_LEN && e.len != NTL_HELD_LEN) {
			r->att_error = (int)NTL_BLE_ATT_ERROR_INVALID_LENGTH;
			return;
		}
	} else if (e.type == NTL_WEV_REQUESTED) {
		e.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
	} else {
		return;
	}

	cmds = ntl_wired_handle(w, &e);
	if (cmds == NULL) {
		return;
	}
	for (size_t i = 0; i < cmds->count; i++) {
		const ntl_wcommand_t *c = &cmds->cmd[i];

		if (c->type == NTL_WCMD_SEND_MESSAGE && e.type == NTL_WEV_REQUESTED &&
		    (c->kind == (uint8_t)NTL_KIND_NONCE_MESSAGE ||
		     c->kind == (uint8_t)NTL_KIND_FETCHED_DATA) &&
		    c->data != NULL && c->len <= sizeof(r->buf)) {
			memcpy(r->buf, c->data, c->len);
			r->len = c->len;
			r->has_reply = true;
		} else if (c->type == NTL_WCMD_REFUSE) {
			r->att_error = (int)NTL_BLE_ATT_ERROR_APPLICATION;
		}
	}
	if (on_cmds != NULL) {
		on_cmds(ctx, cmds);
	}
}
