/*
 * NTL protocol core — the battery device's IEEE 802.15.4 binding layer
 * (spec 1.0.0, ieee802154.md §9.5, §9.7, §9.8). See ntl_154_battery.h.
 */
#include "ntl_154_battery.h"

#include <string.h>

#include "ntl_codec.h"
#include "ntl_types.h"

static void emit(ntl_154_battery_t *b, const ntl_154_battery_ev_t *ev)
{
	if (b->ev != NULL) {
		b->ev(b->ev_ctx, ev);
	}
}

static void emit_drop(ntl_154_battery_t *b, ntl_154_drop_t d,
		      const uint8_t *src)
{
	ntl_154_battery_ev_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_154_BEV_DROPPED;
	ev.code = (uint32_t)d;
	if (src != NULL) {
		memcpy(ev.peer, src, NTL_154_ADDR_LEN);
	}
	emit(b, &ev);
}

static ntl_154_bop_entry_t *add_op(ntl_154_battery_t *b, ntl_154_bops_t *ops,
				   uint8_t op)
{
	ntl_154_bop_entry_t *e;

	if (ops == NULL) {
		return NULL;
	}
	if (ops->count >= NTL_154_BOP_MAX) {
		b->ops_dropped++;
		return NULL;
	}
	e = &ops->op[ops->count++];
	memset(e, 0, sizeof(*e));
	e->op = op;
	return e;
}

static int add_send(ntl_154_battery_t *b, ntl_154_bops_t *ops, uint8_t ft,
		    const uint8_t *msg, size_t msg_len)
{
	uint8_t frame[NTL_154_BF_MAX];
	ntl_154_bop_entry_t *e;
	size_t len;
	int rc;

	rc = ntl_frame154_encode(ft, b->peer, b->own, b->pan_id, b->seq, msg,
				 msg_len, frame, sizeof(frame));
	if (rc != NTL_OK) {
		return rc;
	}
	len = 24u + msg_len;
	e = add_op(b, ops, NTL_154_BOP_SEND);
	if (e == NULL) {
		return NTL_ERR_NO_SPACE;
	}
	e->frame_type = ft;
	e->len = (uint8_t)len;
	memcpy(e->data, frame, len);
	b->seq++;
	return NTL_OK;
}

static uint8_t kind_of_frame_type(uint8_t ft)
{
	switch (ft) {
	case NTL_FT_154_NONCE_MESSAGE:
		return (uint8_t)NTL_KIND_NONCE_MESSAGE;
	case NTL_FT_154_ACK:
		return (uint8_t)NTL_KIND_ACK;
	case NTL_FT_154_FETCHED_PIECE:
		return (uint8_t)NTL_KIND_FETCHED_DATA;
	case NTL_FT_154_ACK8:
		return (uint8_t)NTL_KIND_ACK8;
	case NTL_FT_154_REFUSAL:
		return (uint8_t)NTL_KIND_REFUSAL;
	default:
		return 0xffu;
	}
}

static void apply_cmds(ntl_154_battery_t *b, const ntl_bcommands_t *cmds,
		       ntl_154_bops_t *ops)
{
	/* The core's command list is overwritten by every call of
	 * ntl_battery_handle(). ExchangeOpened and ExchangeClosed (REQ-I-14,
	 * REQ-I-11 (c)) are fed to the core after the current list has been
	 * walked, not from inside the walk. */
	for (unsigned int pass = 0; pass < 4u && cmds != NULL; pass++) {
		ntl_154_battery_ev_t ev;
		ntl_bevent_t be;
		uint8_t next = 0;
		size_t n = cmds->count;

		for (size_t i = 0; i < n; i++) {
			const ntl_bcommand_t *c = &cmds->cmd[i];
			ntl_154_bop_entry_t *e;

			switch (c->type) {
			case NTL_BCMD_OPEN_EXCHANGE:
				/* REQ-I-14: ExchangeOpened(peer) at once, peer
				 * = the source address of the broadcast. */
				b->open = true;
				b->pair_xchg.has_pair = false; /* a new exchange */
				memcpy(b->peer, c->peer, NTL_154_ADDR_LEN);
				memset(&ev, 0, sizeof(ev));
				ev.type = NTL_154_BEV_OPENED;
				memcpy(ev.peer, c->peer, NTL_154_ADDR_LEN);
				emit(b, &ev);
				next = 1;
				break;
			case NTL_BCMD_CLOSE_EXCHANGE:
				/* REQ-I-11 (c): local, nothing is sent. */
				if (b->open) {
					b->open = false;
					/* REQ-I-15, REQ-I-16: the pair of
					 * the exchange's peer is forgotten
					 * when the exchange ends. */
					b->pair_xchg.has_pair = false;
					memset(&ev, 0, sizeof(ev));
					ev.type = NTL_154_BEV_CLOSED;
					emit(b, &ev);
					next = 2;
				}
				break;
			case NTL_BCMD_SEND_MESSAGE:
				if (c->kind == (uint8_t)NTL_KIND_READ) {
					(void)add_send(b, ops,
						       NTL_FT_154_REQUEST,
						       c->data, c->len);
				} else if (c->kind ==
					   (uint8_t)NTL_KIND_DATA) {
					memset(&ev, 0, sizeof(ev));
					ev.type = NTL_154_BEV_DATA_WRITTEN;
					ev.len = c->len;
					emit(b, &ev);
					(void)add_send(b, ops,
						       NTL_FT_154_DATA_PIECE,
						       c->data, c->len);
				} else if (c->kind ==
					   (uint8_t)NTL_KIND_ACK8) {
					(void)add_send(b, ops, NTL_FT_154_ACK8,
						       c->data, c->len);
				}
				break;
			case NTL_BCMD_REQUEST:
				/* REQ-I-13: never on this binding. */
				break;
			case NTL_BCMD_START_TIMER:
				e = add_op(b, ops, NTL_154_BOP_TIMER_START);
				if (e != NULL) {
					e->code = c->code;
					e->arg = (uint32_t)c->arg;
				}
				break;
			case NTL_BCMD_CANCEL_TIMER:
				e = add_op(b, ops, NTL_154_BOP_TIMER_CANCEL);
				if (e != NULL) {
					e->code = c->code;
				}
				break;
			case NTL_BCMD_REPORT_OUTCOME:
				memset(&ev, 0, sizeof(ev));
				ev.type = NTL_154_BEV_OUTCOME;
				ev.code = (uint32_t)c->arg;
				emit(b, &ev);
				break;
			default:
				break;
			}
		}
		if (next == 0u) {
			break;
		}
		memset(&be, 0, sizeof(be));
		if (next == 1u) {
			be.type = NTL_BEV_EXCHANGE_OPENED;
			memcpy(be.addr, b->peer, NTL_154_ADDR_LEN);
			be.addr_len = NTL_154_ADDR_LEN;
		} else {
			be.type = NTL_BEV_EXCHANGE_CLOSED;
		}
		cmds = ntl_battery_handle(b->core, &be);
	}
}

void ntl_154_battery_init(ntl_154_battery_t *b, ntl_battery_t *core,
			  uint16_t pan_id, const uint8_t own[NTL_154_ADDR_LEN],
			  uint8_t first_seq, ntl_154_battery_ev_fn ev, void *ctx)
{
	if (b == NULL) {
		return;
	}
	memset(b, 0, sizeof(*b));
	b->core = core;
	b->pan_id = pan_id;
	if (own != NULL) {
		memcpy(b->own, own, NTL_154_ADDR_LEN);
	}
	b->seq = first_seq;
	b->ev = ev;
	b->ev_ctx = ctx;
}

ntl_154_drop_t ntl_154_battery_on_frame(ntl_154_battery_t *b,
					const uint8_t *frame, size_t len,
					int8_t rssi, ntl_154_bops_t *ops)
{
	ntl_frame154_frame_t f;
	ntl_154_drop_t d;
	bool listening;

	if (ops != NULL) {
		ops->count = 0;
	}
	if (b == NULL || b->core == NULL) {
		return NTL_154_DROP_FILTER;
	}
	if (ntl_frame154_decode(frame, len, &f) != NTL_OK) {
		return NTL_154_DROP_FCS; /* not a frame of DEF-I-1 */
	}
	listening = ntl_battery_state(b->core) == NTL_BATTERY_LISTENING;
	d = ntl_frame154_battery_check(&f, b->pan_id, b->own, listening,
				       b->open, b->peer, &b->pair,
				       &b->pair_xchg, &b->c);
	if (d != NTL_154_OK) {
		emit_drop(b, d, f.src);
		return d;
	}
	if (f.frame_type == NTL_FT_154_BROADCAST) {
		ntl_verdict_t v;
		const ntl_bcommands_t *cmds;
		ntl_154_battery_ev_t ev;

		v = ntl_battery_on_broadcast(b->core, f.msg, f.msg_len, f.src,
					     NTL_154_ADDR_LEN, rssi);
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_154_BEV_VERDICT;
		ev.code = (uint32_t)v;
		memcpy(ev.peer, f.src, NTL_154_ADDR_LEN);
		ev.len = f.msg_len;
		emit(b, &ev);
		/* REQ-I-16: the pair of the last broadcast frame it accepted
		 * (verdict ACCEPT); volatile, kept across exchanges. */
		if (v == NTL_VERDICT_ACCEPT) {
			b->pair.has_pair = true;
			memcpy(b->pair.src, f.src, NTL_154_ADDR_LEN);
			b->pair.seq = f.seq;
		}
		cmds = &b->core->out;
		apply_cmds(b, cmds, ops);
		return NTL_154_OK;
	}
	{
		ntl_bevent_t be;
		const ntl_bcommands_t *cmds;
		ntl_154_battery_ev_t ev;

		/* REQ-I-15, REQ-I-16: the pair of the last frame accepted from
		 * the peer in this exchange (a broadcast frame is compared with
		 * b->pair, the pair of the last broadcast accepted). */
		b->pair_xchg.has_pair = true;
		memcpy(b->pair_xchg.src, f.src, NTL_154_ADDR_LEN);
		b->pair_xchg.seq = f.seq;
		memset(&be, 0, sizeof(be));
		be.type = NTL_BEV_MESSAGE_RECEIVED;
		be.kind = kind_of_frame_type(f.frame_type);
		be.data = f.msg;
		be.len = f.msg_len;
		if (be.kind == 0xffu) {
			return NTL_154_OK;
		}
		if (f.frame_type == NTL_FT_154_FETCHED_PIECE) {
			memset(&ev, 0, sizeof(ev));
			ev.type = NTL_154_BEV_FETCH_RECV;
			ev.len = f.msg_len;
			emit(b, &ev);
		}
		cmds = ntl_battery_handle(b->core, &be);
		apply_cmds(b, cmds, ops);
	}
	return NTL_154_OK;
}

void ntl_154_battery_on_confirm(ntl_154_battery_t *b, uint8_t frame_type,
				ntl_154_tx_t result, ntl_154_bops_t *ops)
{
	ntl_bevent_t be;
	const ntl_bcommands_t *cmds;

	if (ops != NULL) {
		ops->count = 0;
	}
	if (b == NULL || b->core == NULL) {
		return;
	}
	memset(&be, 0, sizeof(be));
	if (frame_type == NTL_FT_154_REQUEST) {
		be.kind = (uint8_t)NTL_KIND_READ;
	} else if (frame_type == NTL_FT_154_DATA_PIECE) {
		be.kind = (uint8_t)NTL_KIND_DATA;
	} else if (frame_type == NTL_FT_154_ACK8) {
		be.kind = (uint8_t)NTL_KIND_ACK8;
	} else {
		b->late_confirm++;
		return;
	}
	if (result == NTL_154_TX_ACKED) {
		be.type = NTL_BEV_MESSAGE_DELIVERED;
	} else {
		be.type = NTL_BEV_DELIVERY_FAILED;
		be.issued = result == NTL_154_TX_NO_ACK;
	}
	cmds = ntl_battery_handle(b->core, &be);
	apply_cmds(b, cmds, ops);
}

void ntl_154_battery_on_radio_unavailable(ntl_154_battery_t *b,
					  ntl_154_bops_t *ops)
{
	ntl_bevent_t be;
	const ntl_bcommands_t *cmds;

	if (ops != NULL) {
		ops->count = 0;
	}
	if (b == NULL || b->core == NULL) {
		return;
	}
	memset(&be, 0, sizeof(be));
	be.type = NTL_BEV_RADIO_UNAVAILABLE;
	cmds = ntl_battery_handle(b->core, &be);
	apply_cmds(b, cmds, ops);
}

void ntl_154_battery_on_timer(ntl_154_battery_t *b, uint8_t timer,
			      ntl_154_bops_t *ops)
{
	ntl_bevent_t be;
	const ntl_bcommands_t *cmds;

	if (ops != NULL) {
		ops->count = 0;
	}
	if (b == NULL || b->core == NULL) {
		return;
	}
	memset(&be, 0, sizeof(be));
	be.type = NTL_BEV_TIMER_FIRED;
	be.timer = timer;
	cmds = ntl_battery_handle(b->core, &be);
	apply_cmds(b, cmds, ops);
}

bool ntl_154_battery_open(const ntl_154_battery_t *b)
{
	return b != NULL && b->open;
}
