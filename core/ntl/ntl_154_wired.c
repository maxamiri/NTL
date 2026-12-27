/*
 * NTL protocol core — the wired device's IEEE 802.15.4 binding layer
 * (spec 1.0.0, ieee802154.md §9.5, §9.6, §9.8). See ntl_154_wired.h.
 */
#include "ntl_154_wired.h"

#include <string.h>

#include "ntl_codec.h"
#include "ntl_types.h"

static void emit(ntl_154_wired_t *b, const ntl_154_wired_ev_t *ev)
{
	if (b->ev != NULL) {
		b->ev(b->ev_ctx, ev);
	}
}

static void emit_simple(ntl_154_wired_t *b, ntl_154_wev_t type)
{
	ntl_154_wired_ev_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = type;
	emit(b, &ev);
}

static ntl_154_wop_entry_t *add_op(ntl_154_wired_t *b, ntl_154_wops_t *ops,
				   uint8_t op)
{
	ntl_154_wop_entry_t *e;

	if (ops == NULL) {
		return NULL;
	}
	if (ops->count >= NTL_154_WOP_MAX) {
		b->ops_dropped++;
		return NULL;
	}
	e = &ops->op[ops->count++];
	memset(e, 0, sizeof(*e));
	e->op = op;
	return e;
}

/* Builds the frame of one SEND operation: MHR || frame-type octet || message ||
 * FCS, destination the record's peer, source own, sequence number the next
 * (REQ-I-16). */
static int add_send(ntl_154_wired_t *b, ntl_154_wops_t *ops, uint8_t ft,
		    const uint8_t *msg, size_t msg_len)
{
	uint8_t frame[NTL_154_WF_MAX];
	ntl_154_wop_entry_t *e;
	size_t len;
	int rc;

	rc = ntl_frame154_encode(ft, b->rec.peer, b->own, b->pan_id, b->seq, msg,
				 msg_len, frame, sizeof(frame));
	if (rc != NTL_OK) {
		return rc;
	}
	len = 24u + msg_len;
	e = add_op(b, ops, NTL_154_WOP_SEND);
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
	case NTL_FT_154_REQUEST:
		return (uint8_t)NTL_KIND_READ;
	case NTL_FT_154_DATA_PIECE:
		return (uint8_t)NTL_KIND_DATA;
	case NTL_FT_154_ACK:
		return (uint8_t)NTL_KIND_ACK;
	case NTL_FT_154_ACK8:
		return (uint8_t)NTL_KIND_ACK8;
	default:
		return 0xffu;
	}
}

static void record_close(ntl_154_wired_t *b)
{
	/* REQ-I-11, REQ-I-16: the pair is forgotten when the record closes. */
	b->rec.open = false;
	b->rec.pair.has_pair = false;
}

/* Tells the core ExchangeClosed and carries out what it answers (the broadcast
 * restart delay). */
static void apply_cmds(ntl_154_wired_t *b, const ntl_wcommands_t *cmds,
		       ntl_154_wops_t *ops)
{
	ntl_154_wired_ev_t ev;

	for (size_t i = 0; cmds != NULL && i < cmds->count; i++) {
		const ntl_wcommand_t *c = &cmds->cmd[i];
		ntl_154_wop_entry_t *e;

		switch (c->type) {
		case NTL_WCMD_STOP_BROADCAST:
			b->broadcasting = false;
			(void)add_op(b, ops, NTL_154_WOP_STOP_BROADCAST);
			break;
		case NTL_WCMD_RESTART_BROADCAST_IN:
			b->broadcasting = false;
			b->rec.restart_delay = true;
			e = add_op(b, ops, NTL_154_WOP_BROADCAST_IN);
			if (e != NULL) {
				e->arg = (uint32_t)c->arg;
			}
			break;
		case NTL_WCMD_SEND_MESSAGE:
			if (c->kind == (uint8_t)NTL_KIND_NONCE_MESSAGE) {
				uint8_t version = 0;
				uint32_t id = 0;
				uint8_t w[NTL_CHALLENGE_LEN];
				uint8_t code[NTL_MAC8_LEN];

				memset(&ev, 0, sizeof(ev));
				ev.type = NTL_154_WEV_NONCE_ISSUED;
				if (ntl_nonce_message_decode(c->data, c->len,
							     &version, &id, w,
							     code) == NTL_OK) {
					memcpy(ev.w, w, NTL_CHALLENGE_LEN);
					ev.id = id;
				}
				emit(b, &ev);
				(void)add_send(b, ops, NTL_FT_154_NONCE_MESSAGE,
					       c->data, c->len);
			} else if (c->kind == (uint8_t)NTL_KIND_ACK) {
				(void)add_send(b, ops, NTL_FT_154_ACK, c->data,
					       c->len);
			} else if (c->kind ==
				   (uint8_t)NTL_KIND_FETCHED_DATA) {
				(void)add_send(b, ops,
					       NTL_FT_154_FETCHED_PIECE, c->data,
					       c->len);
			} else if (c->kind == (uint8_t)NTL_KIND_REFUSAL) {
				(void)add_send(b, ops, NTL_FT_154_REFUSAL,
					       c->data, c->len);
			}
			break;
		case NTL_WCMD_REFUSE:
			/* REQ-I-6: a refusal is no frame; it is counted. */
			b->c.refused++;
			memset(&ev, 0, sizeof(ev));
			ev.type = NTL_154_WEV_REFUSED;
			ev.code = c->code;
			ev.count = b->c.refused;
			emit(b, &ev);
			break;
		case NTL_WCMD_START_TIMER:
			e = add_op(b, ops, NTL_154_WOP_TIMER_START);
			if (e != NULL) {
				e->code = (uint8_t)c->code;
				e->arg = (uint32_t)c->arg;
			}
			break;
		case NTL_WCMD_CANCEL_TIMER:
			e = add_op(b, ops, NTL_154_WOP_TIMER_CANCEL);
			if (e != NULL) {
				e->code = (uint8_t)c->code;
			}
			break;
		case NTL_WCMD_CLOSE_EXCHANGE:
			record_close(b);
			(void)add_op(b, ops, NTL_154_WOP_CLOSE);
			if (b->pending_close >= 0) {
				memset(&ev, 0, sizeof(ev));
				ev.type = NTL_154_WEV_CLOSED;
				ev.code = (uint32_t)b->pending_close;
				emit(b, &ev);
				b->pending_close = -1;
			}
			break;
		case NTL_WCMD_DELIVER_DATA:
			e = add_op(b, ops, NTL_154_WOP_DELIVER);
			if (e != NULL) {
				e->arg = c->sender_id;
				e->registry_version = c->registry_version;
				e->length = (uint32_t)c->len;
			}
			memset(&ev, 0, sizeof(ev));
			ev.type = NTL_154_WEV_DELIVERED;
			ev.id = c->sender_id;
			ev.len = c->len;
			emit(b, &ev);
			break;
		case NTL_WCMD_DELIVERY:
			e = add_op(b, ops, NTL_154_WOP_DELIVERY);
			if (e != NULL) {
				e->arg = c->battery_id;
				e->number = c->message_number;
				e->delivered = c->delivered;
			}
			memset(&ev, 0, sizeof(ev));
			ev.type = NTL_154_WEV_DELIVERY;
			ev.id = c->battery_id;
			ev.count = c->message_number;
			ev.code = c->delivered ? 1u : 0u;
			emit(b, &ev);
			if (c->delivered) {
				/* REQ-I-11 (b): the last ACK is the last
				 * message of the exchange. */
				record_close(b);
				memset(&ev, 0, sizeof(ev));
				ev.type = NTL_154_WEV_CLOSED;
				ev.code = (uint32_t)NTL_154_CLOSE_LAST_ACK;
				emit(b, &ev);
				{
					ntl_wevent_t we;
					const ntl_wcommands_t *cmds2;

					memset(&we, 0, sizeof(we));
					we.type = NTL_WEV_EXCHANGE_CLOSED;
					we.peer = b->peer_id;
					we.peer_len = b->peer_id_len;
					cmds2 = ntl_wired_handle(b->core, &we);
					apply_cmds(b, cmds2, ops);
				}
			}
			break;
		default:
			break;
		}
	}
}

void ntl_154_wired_init(ntl_154_wired_t *b, ntl_wired_t *core, uint16_t pan_id,
			const uint8_t own[NTL_154_ADDR_LEN], uint8_t first_seq,
			ntl_154_wired_ev_fn ev, void *ctx)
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
	b->broadcasting = true;
	b->pending_close = -1;
	b->peer_id_len = NTL_PEER_LEN;
	b->ev = ev;
	b->ev_ctx = ctx;
}

ntl_154_drop_t ntl_154_wired_on_frame(ntl_154_wired_t *b, const uint8_t *frame,
				      size_t len, ntl_154_wops_t *ops)
{
	ntl_frame154_frame_t f;
	ntl_154_drop_t d;
	ntl_wevent_t we;
	const ntl_wcommands_t *cmds;
	ntl_154_wired_ev_t ev;

	if (ops != NULL) {
		ops->count = 0;
	}
	if (b == NULL || b->core == NULL) {
		return NTL_154_DROP_FILTER;
	}
	if (ntl_frame154_decode(frame, len, &f) != NTL_OK) {
		return NTL_154_DROP_FCS; /* not a frame of DEF-I-1 */
	}
	d = ntl_frame154_wired_check(&f, b->pan_id, b->own, &b->rec, &b->c);
	if (d != NTL_154_OK) {
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_154_WEV_DROPPED;
		ev.code = (uint32_t)d;
		memcpy(ev.peer, f.src, NTL_154_ADDR_LEN);
		emit(b, &ev);
		return d;
	}
	if (!b->rec.open && f.frame_type == NTL_FT_154_REQUEST) {
		/* REQ-I-11: the first acceptable frame opens the record; the
		 * first frame of an exchange is the request (REQ-M-45). */
		b->rec.open = true;
		memcpy(b->rec.peer, f.src, NTL_154_ADDR_LEN);
		memcpy(b->peer_id, f.src, NTL_PEER_LEN);
		b->peer_id_len = NTL_PEER_LEN;
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_154_WEV_OPENED;
		memcpy(ev.peer, f.src, NTL_154_ADDR_LEN);
		emit(b, &ev);
		memset(&we, 0, sizeof(we));
		we.type = NTL_WEV_EXCHANGE_OPENED;
		we.peer = b->peer_id;
		we.peer_len = b->peer_id_len;
		cmds = ntl_wired_handle(b->core, &we);
		apply_cmds(b, cmds, ops);
	}
	/* REQ-I-15, REQ-I-16: the pair of the last frame accepted from the peer
	 * of the open record. */
	b->rec.pair.has_pair = true;
	memcpy(b->rec.pair.src, f.src, NTL_154_ADDR_LEN);
	b->rec.pair.seq = f.seq;

	memset(&we, 0, sizeof(we));
	we.type = NTL_WEV_MESSAGE_RECEIVED;
	we.peer = b->peer_id;
	we.peer_len = b->peer_id_len;
	we.kind = kind_of_frame_type(f.frame_type);
	we.data = f.msg;
	we.len = f.msg_len;
	if (we.kind == 0xffu) {
		return NTL_154_OK;
	}
	cmds = ntl_wired_handle(b->core, &we);
	apply_cmds(b, cmds, ops);
	return NTL_154_OK;
}

void ntl_154_wired_on_confirm(ntl_154_wired_t *b, uint8_t frame_type,
			      bool acked, ntl_154_wops_t *ops)
{
	ntl_154_wired_ev_t ev;
	ntl_wired_state_t st;
	ntl_wevent_t we;
	const ntl_wcommands_t *cmds;

	if (ops != NULL) {
		ops->count = 0;
	}
	if (b == NULL || b->core == NULL) {
		return;
	}
	memset(&ev, 0, sizeof(ev));
	st = ntl_wired_state(b->core);

	switch (frame_type) {
	case NTL_FT_154_NONCE_MESSAGE:
		if (!acked) {
			b->frame_lost++;
			ev.type = NTL_154_WEV_FRAME_LOST;
			ev.count = b->frame_lost;
			emit(b, &ev);
		}
		break;
	case NTL_FT_154_ACK:
		if (st == NTL_WIRED_ACK_SENT) {
			if (!acked) {
				b->ack_lost++;
				ev.type = NTL_154_WEV_ACK_LOST;
				ev.count = b->ack_lost;
				emit(b, &ev);
			} else if (!b->core->fetch_pending) {
				/* REQ-I-11 (b): the ACK was the last message
				 * of the exchange (no fetch follows). */
				record_close(b);
				ev.type = NTL_154_WEV_CLOSED;
				ev.code = (uint32_t)NTL_154_CLOSE_ACK;
				emit(b, &ev);
				memset(&we, 0, sizeof(we));
				we.type = NTL_WEV_EXCHANGE_CLOSED;
				we.peer = b->peer_id;
				we.peer_len = b->peer_id_len;
				cmds = ntl_wired_handle(b->core, &we);
				apply_cmds(b, cmds, ops);
			}
		} else {
			b->late_confirm++;
			emit_simple(b, NTL_154_WEV_LATE_CONFIRM);
		}
		break;
	case NTL_FT_154_FETCHED_PIECE:
		if (acked) {
			memset(&we, 0, sizeof(we));
			we.type = NTL_WEV_MESSAGE_DELIVERED;
			we.kind = (uint8_t)NTL_KIND_FETCHED_DATA;
			cmds = ntl_wired_handle(b->core, &we);
			apply_cmds(b, cmds, ops);
		} else {
			b->fetch_lost++;
			ev.type = NTL_154_WEV_FETCH_LOST;
			ev.count = b->fetch_lost;
			emit(b, &ev);
		}
		break;
	case NTL_FT_154_REFUSAL:
		if (st == NTL_WIRED_REJECTED) {
			if (acked) {
				record_close(b);
				ev.type = NTL_154_WEV_CLOSED;
				ev.code = (uint32_t)NTL_154_CLOSE_REFUSAL;
				emit(b, &ev);
				memset(&we, 0, sizeof(we));
				we.type = NTL_WEV_EXCHANGE_CLOSED;
				we.peer = b->peer_id;
				we.peer_len = b->peer_id_len;
				cmds = ntl_wired_handle(b->core, &we);
				apply_cmds(b, cmds, ops);
			} else {
				b->frame_lost++;
				ev.type = NTL_154_WEV_FRAME_LOST;
				ev.count = b->frame_lost;
				emit(b, &ev);
			}
		} else {
			b->late_confirm++;
			emit_simple(b, NTL_154_WEV_LATE_CONFIRM);
		}
		break;
	default:
		b->late_confirm++;
		emit_simple(b, NTL_154_WEV_LATE_CONFIRM);
		break;
	}
}

void ntl_154_wired_on_timer(ntl_154_wired_t *b, uint8_t timer,
			    ntl_154_wops_t *ops)
{
	ntl_wevent_t we;
	const ntl_wcommands_t *cmds;

	if (ops != NULL) {
		ops->count = 0;
	}
	if (b == NULL || b->core == NULL) {
		return;
	}
	b->pending_close = timer == NTL_WTIMER_SETUP ? NTL_154_CLOSE_SETUP
						      : NTL_154_CLOSE_IDLE;
	memset(&we, 0, sizeof(we));
	we.type = NTL_WEV_TIMER_FIRED;
	we.timer = timer;
	cmds = ntl_wired_handle(b->core, &we);
	apply_cmds(b, cmds, ops);
	b->pending_close = -1;
}

void ntl_154_wired_on_broadcast_start(ntl_154_wired_t *b, ntl_154_wops_t *ops)
{
	ntl_wevent_t we;
	const ntl_wcommands_t *cmds;

	if (ops != NULL) {
		ops->count = 0;
	}
	if (b == NULL || b->core == NULL) {
		return;
	}
	b->rec.restart_delay = false;
	b->broadcasting = true;
	memset(&we, 0, sizeof(we));
	we.type = NTL_WEV_BROADCAST_STARTED;
	cmds = ntl_wired_handle(b->core, &we);
	apply_cmds(b, cmds, ops);
}

int ntl_154_wired_broadcast_frame(ntl_154_wired_t *b,
				  const uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN],
				  uint8_t *out, size_t out_size, size_t *len)
{
	uint8_t frame[NTL_154_WF_MAX];
	int rc;

	if (b == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	rc = ntl_frame154_encode_broadcast(b->own, b->pan_id, b->seq, payload,
					   frame, sizeof(frame));
	if (rc != NTL_OK) {
		return rc;
	}
	if (out_size < 42u) {
		return NTL_ERR_NO_SPACE;
	}
	memcpy(out, frame, 42u);
	if (len != NULL) {
		*len = 42u;
	}
	b->seq++;
	return NTL_OK;
}

void ntl_154_wired_broadcast_result(ntl_154_wired_t *b, bool ok)
{
	if (b != NULL && !ok) {
		b->bcast_failed++;
	}
}

bool ntl_154_wired_broadcasting(const ntl_154_wired_t *b)
{
	return b != NULL && b->broadcasting;
}
