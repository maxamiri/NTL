/*
 * NTL protocol core — the IEEE 802.15.4 binding's frame codec and receive
 * checks (spec 1.0.0, ieee802154.md §9.2, §9.3, §9.6, §9.7). Pure C.
 */

#include "ntl_frame154.h"

#include <string.h>

#include "ntl_bytes.h"
#include "ntl_codec.h"
#include "ntl_types.h"

struct ntl_binding ntl_frame154_binding(void)
{
	struct ntl_binding b;

	b.max_piece = NTL_154_MAX_PIECE; /* REQ-I-9 */
	b.pulled = false;                /* REQ-I-13, REQ-BC-10 */
	return b;
}

/* REQ-I-7: CRC-16/KERMIT — generator x^16 + x^12 + x^5 + 1, initial value
 * 0x0000, reflected bit order, no final complement. */
uint16_t ntl_frame154_crc16(const uint8_t *buf, size_t len)
{
	uint16_t crc = 0x0000u;

	if (buf == NULL) {
		return 0u;
	}
	for (size_t i = 0; i < len; i++) {
		crc ^= (uint16_t)buf[i];
		for (unsigned int bit = 0; bit < 8u; bit++) {
			if ((crc & 1u) != 0u) {
				crc = (uint16_t)((crc >> 1) ^ 0x8408u);
			} else {
				crc = (uint16_t)(crc >> 1);
			}
		}
	}
	return crc;
}

void ntl_frame154_fcs(const uint8_t *buf, size_t len, uint8_t out[2])
{
	uint16_t crc = ntl_frame154_crc16(buf, len);

	out[0] = (uint8_t)(crc & 0xFFu); /* low octet first */
	out[1] = (uint8_t)((crc >> 8) & 0xFFu);
}

static size_t mhr_unicast(const uint8_t dst[NTL_154_ADDR_LEN],
			  const uint8_t src[NTL_154_ADDR_LEN], uint16_t pan_id,
			  uint8_t seq, uint8_t *out)
{
	ntl_put_u16le(out, NTL_154_FRAME_CONTROL_UNICAST);
	out[2] = seq;
	ntl_put_u16le(out + 3, pan_id);
	memcpy(out + 5, dst, NTL_154_ADDR_LEN);
	memcpy(out + 13, src, NTL_154_ADDR_LEN);
	return NTL_154_MHR_UNICAST;
}

static int finish_frame(uint8_t *out, size_t body_len, size_t out_size)
{
	uint8_t fcs[2];

	if (body_len + NTL_154_FCS_LEN > NTL_154_MAX_PSDU ||
	    body_len + NTL_154_FCS_LEN > out_size) {
		return NTL_ERR_NO_SPACE;
	}
	ntl_frame154_fcs(out, body_len, fcs);
	out[body_len] = fcs[0];
	out[body_len + 1] = fcs[1];
	return NTL_OK;
}

static bool frame_type_known(uint8_t t)
{
	return t >= NTL_FT_154_BROADCAST && t <= NTL_FT_154_REFUSAL;
}

int ntl_frame154_encode(uint8_t frame_type, const uint8_t dst[NTL_154_ADDR_LEN],
			const uint8_t src[NTL_154_ADDR_LEN], uint16_t pan_id,
			uint8_t seq, const uint8_t *msg, size_t msg_len,
			uint8_t *out, size_t out_size)
{
	size_t n;

	if (dst == NULL || src == NULL || out == NULL ||
	    (msg == NULL && msg_len > 0u)) {
		return NTL_ERR_PARAM;
	}
	if (!frame_type_known(frame_type) || frame_type == NTL_FT_154_BROADCAST) {
		return NTL_ERR_FORMAT;
	}
	if (msg_len > NTL_154_MAX_PIECE) {
		return NTL_ERR_LENGTH;
	}
	n = mhr_unicast(dst, src, pan_id, seq, out);
	out[n++] = frame_type;
	if (msg_len > 0u) {
		memcpy(out + n, msg, msg_len);
		n += msg_len;
	}
	if (n + NTL_154_FCS_LEN > out_size) {
		return NTL_ERR_NO_SPACE;
	}
	return finish_frame(out, n, out_size);
}

int ntl_frame154_encode_broadcast(const uint8_t src[NTL_154_ADDR_LEN],
				  uint16_t pan_id, uint8_t seq,
				  const uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN],
				  uint8_t *out, size_t out_size)
{
	size_t n = 0;

	if (src == NULL || payload == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (NTL_154_MHR_BROADCAST + 1u + NTL_BROADCAST_PAYLOAD_LEN +
		    NTL_154_FCS_LEN >
	    out_size) {
		return NTL_ERR_NO_SPACE;
	}
	ntl_put_u16le(out, NTL_154_FRAME_CONTROL_BROADCAST);
	out[2] = seq;
	ntl_put_u16le(out + 3, pan_id);
	out[5] = 0xFFu; /* the short broadcast address, little-endian */
	out[6] = 0xFFu;
	memcpy(out + 7, src, NTL_154_ADDR_LEN);
	n = NTL_154_MHR_BROADCAST;
	out[n++] = NTL_FT_154_BROADCAST;
	memcpy(out + n, payload, NTL_BROADCAST_PAYLOAD_LEN);
	n += NTL_BROADCAST_PAYLOAD_LEN;
	return finish_frame(out, n, out_size);
}

int ntl_frame154_decode(const uint8_t *buf, size_t len,
			ntl_frame154_frame_t *out)
{
	uint16_t fc;
	size_t mhr;

	if (buf == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	memset(out, 0, sizeof(*out));
	if (len < NTL_154_MHR_BROADCAST + 1u + NTL_154_FCS_LEN) {
		return NTL_ERR_LENGTH;
	}
	fc = ntl_get_u16le(buf);
	if (fc == NTL_154_FRAME_CONTROL_BROADCAST) {
		mhr = NTL_154_MHR_BROADCAST;
		if (len < mhr + 1u + NTL_154_FCS_LEN) {
			return NTL_ERR_LENGTH;
		}
		out->broadcast = true;
		out->dst_len = 2u;
		out->dst[0] = buf[5];
		out->dst[1] = buf[6];
		memcpy(out->src, buf + 7, NTL_154_ADDR_LEN);
	} else if (fc == NTL_154_FRAME_CONTROL_UNICAST) {
		mhr = NTL_154_MHR_UNICAST;
		if (len < mhr + 1u + NTL_154_FCS_LEN) {
			return NTL_ERR_LENGTH;
		}
		out->broadcast = false;
		out->dst_len = NTL_154_ADDR_LEN;
		memcpy(out->dst, buf + 5, NTL_154_ADDR_LEN);
		memcpy(out->src, buf + 13, NTL_154_ADDR_LEN);
	} else {
		return NTL_ERR_FORMAT;
	}
	out->seq = buf[2];
	out->pan_id = ntl_get_u16le(buf + 3);
	out->frame_type = buf[mhr];
	out->msdu_len = len - mhr - NTL_154_FCS_LEN;
	out->msg = buf + mhr + 1u;
	out->msg_len = out->msdu_len - 1u;
	out->fcs_ok = ntl_frame154_crc16(buf, len) == 0u &&
		      ntl_frame154_crc16(buf, len - NTL_154_FCS_LEN) ==
			      ntl_get_u16le(buf + len - NTL_154_FCS_LEN);
	return NTL_OK;
}

/* REQ-BC-4: the counters */
static void count(ntl_154_counters_t *c, ntl_154_drop_t r)
{
	if (c == NULL) {
		return;
	}
	switch (r) {
	case NTL_154_DROP_BAD_LENGTH:
		c->bad_length++;
		break;
	case NTL_154_DROP_WRONG_DIRECTION:
		c->wrong_direction++;
		break;
	case NTL_154_DROP_UNKNOWN_TYPE:
		c->unknown_type++;
		break;
	case NTL_154_DROP_DUPLICATE:
		c->duplicate++;
		break;
	case NTL_154_DROP_OTHER_ADDRESS:
		c->other_address++;
		break;
	case NTL_154_DROP_NO_EXCHANGE:
		c->no_exchange++;
		break;
	case NTL_154_DROP_RESTART_DELAY:
		c->restart_delay++;
		break;
	case NTL_154_DROP_REFUSED:
		c->refused++;
		break;
	case NTL_154_DROP_WRONG_STATE:
		c->wrong_state++;
		break;
	default:
		break;
	}
}

static bool addressed_to(const ntl_frame154_frame_t *f, uint16_t pan_id,
			 const uint8_t own[NTL_154_ADDR_LEN], bool accept_broadcast)
{
	if (f->pan_id != pan_id) {
		return false;
	}
	if (f->dst_len == 2u) {
		return accept_broadcast && f->dst[0] == 0xFFu &&
		       f->dst[1] == 0xFFu;
	}
	return memcmp(f->dst, own, NTL_154_ADDR_LEN) == 0;
}

static bool is_duplicate(const ntl_frame154_frame_t *f,
			 const ntl_154_pair_t *pair)
{
	return pair != NULL && pair->has_pair && pair->seq == f->seq &&
	       memcmp(pair->src, f->src, NTL_154_ADDR_LEN) == 0;
}

ntl_154_drop_t ntl_frame154_wired_check(const ntl_frame154_frame_t *f,
					uint16_t pan_id,
					const uint8_t own[NTL_154_ADDR_LEN],
					const ntl_154_record_t *rec,
					ntl_154_counters_t *counters)
{
	ntl_154_drop_t r;

	if (f == NULL || own == NULL) {
		return NTL_154_DROP_FILTER;
	}
	/* 1. FCS (the radio): not counted. */
	if (!f->fcs_ok) {
		return NTL_154_DROP_FCS;
	}
	/* 2. the address filter (the radio): not counted. */
	if (!addressed_to(f, pan_id, own, false)) {
		return NTL_154_DROP_FILTER;
	}
	/* 3. MSDU length >= 2 (a frame-type octet and at least one octet). */
	if (f->msdu_len < 2u) {
		r = NTL_154_DROP_BAD_LENGTH;
		goto drop;
	}
	/* 4. frame-type octet 0x83 (request), 0x84 (data piece) or 0x87 (the
	 * last ACK) — the three kinds the wired device receives — and a 0x83
	 * frame carries exactly the one octet 0x01 (REQ-M-45). */
	if (f->frame_type != NTL_FT_154_REQUEST &&
	    f->frame_type != NTL_FT_154_DATA_PIECE &&
	    f->frame_type != NTL_FT_154_ACK8) {
		if (!frame_type_known(f->frame_type)) {
			r = NTL_154_DROP_UNKNOWN_TYPE;
		} else {
			r = NTL_154_DROP_WRONG_DIRECTION;
		}
		goto drop;
	}
	if (f->frame_type == NTL_FT_154_REQUEST &&
	    (f->msg_len != 1u || f->msg[0] != NTL_READ_REQUEST_OCTET)) {
		r = NTL_154_DROP_BAD_LENGTH; /* REQ-M-45: not the read */
		goto drop;
	}
	/* 5. not a duplicate. */
	if (rec != NULL && is_duplicate(f, &rec->pair)) {
		r = NTL_154_DROP_DUPLICATE;
		goto drop;
	}
	/* 6. an exchange is open and its peer is this source address; or no
	 * exchange is open, this is a first frame of an acceptable kind (the
	 * request only, REQ-I-11, §9.5) and no restart delay is running. A
	 * data piece or a last ACK with no record is noExchange. */
	if (rec != NULL && rec->open) {
		if (memcmp(rec->peer, f->src, NTL_154_ADDR_LEN) != 0) {
			r = NTL_154_DROP_OTHER_ADDRESS;
			goto drop;
		}
		return NTL_154_OK;
	}
	if (f->frame_type == NTL_FT_154_DATA_PIECE ||
	    f->frame_type == NTL_FT_154_ACK8) {
		r = NTL_154_DROP_NO_EXCHANGE; /* no record */
		goto drop;
	}
	if (rec != NULL && rec->restart_delay) {
		r = NTL_154_DROP_RESTART_DELAY;
		goto drop;
	}
	return NTL_154_OK;
drop:
	count(counters, r);
	return r;
}

ntl_154_drop_t ntl_frame154_battery_check(const ntl_frame154_frame_t *f,
					  uint16_t pan_id,
					  const uint8_t own[NTL_154_ADDR_LEN],
					  bool listening, bool open,
					  const uint8_t peer[NTL_154_ADDR_LEN],
					  const ntl_154_pair_t *bcast_pair,
					  const ntl_154_pair_t *xchg_pair,
					  ntl_154_counters_t *counters)
{
	ntl_154_drop_t r;

	if (f == NULL || own == NULL) {
		return NTL_154_DROP_FILTER;
	}
	/* 1. FCS (the radio): not counted. */
	if (!f->fcs_ok) {
		return NTL_154_DROP_FCS;
	}
	/* 2. destination PAN ID, destination address (the radio's filter). */
	if (!addressed_to(f, pan_id, own, true)) {
		return NTL_154_DROP_FILTER;
	}
	/* 3. MSDU length >= 2. */
	if (f->msdu_len < 2u) {
		r = NTL_154_DROP_BAD_LENGTH;
		goto drop;
	}
	/* 4. frame-type octet 0x81 in LISTENING; or 0x82, 0x85, 0x86, 0x88 in
	 * an open exchange and the source address is the peer's. 0x83, 0x84
	 * and 0x87 belong to the wired device. */
	switch (f->frame_type) {
	case NTL_FT_154_BROADCAST:
		if (!listening) {
			r = NTL_154_DROP_WRONG_STATE;
			goto drop;
		}
		break;
	case NTL_FT_154_NONCE_MESSAGE:
	case NTL_FT_154_ACK:
	case NTL_FT_154_FETCHED_PIECE:
	case NTL_FT_154_REFUSAL:
		if (!open) {
			r = NTL_154_DROP_WRONG_STATE;
			goto drop;
		}
		if (peer == NULL ||
		    memcmp(peer, f->src, NTL_154_ADDR_LEN) != 0) {
			r = NTL_154_DROP_OTHER_ADDRESS;
			goto drop;
		}
		break;
	case NTL_FT_154_REQUEST:
	case NTL_FT_154_DATA_PIECE:
	case NTL_FT_154_ACK8:
		/* the three the wired device receives: the other direction */
		r = NTL_154_DROP_WRONG_STATE;
		goto drop;
	default:
		r = NTL_154_DROP_UNKNOWN_TYPE;
		goto drop;
	}
	/* 5. not a duplicate (REQ-I-15, REQ-I-16): a broadcast frame is
	 * compared with the pair of the last broadcast frame accepted, a frame
	 * of an open exchange with the pair of the last frame accepted from
	 * the peer in this exchange. */
	if (f->frame_type == NTL_FT_154_BROADCAST) {
		if (is_duplicate(f, bcast_pair)) {
			r = NTL_154_DROP_DUPLICATE;
			goto drop;
		}
	} else if (is_duplicate(f, xchg_pair)) {
		r = NTL_154_DROP_DUPLICATE;
		goto drop;
	}
	return NTL_154_OK;
drop:
	count(counters, r);
	return r;
}

const char *ntl_154_drop_name(ntl_154_drop_t d)
{
	switch (d) {
	case NTL_154_DROP_BAD_LENGTH:
		return "bad_length";
	case NTL_154_DROP_WRONG_DIRECTION:
		return "wrong_direction";
	case NTL_154_DROP_UNKNOWN_TYPE:
		return "unknown_type";
	case NTL_154_DROP_DUPLICATE:
		return "duplicate";
	case NTL_154_DROP_OTHER_ADDRESS:
		return "other_address";
	case NTL_154_DROP_NO_EXCHANGE:
		return "no_exchange";
	case NTL_154_DROP_RESTART_DELAY:
		return "restart_delay";
	case NTL_154_DROP_REFUSED:
		return "refused";
	case NTL_154_DROP_WRONG_STATE:
		return "wrong_state";
	case NTL_154_DROP_FCS:
		return "fcs";
	case NTL_154_DROP_FILTER:
		return "filter";
	case NTL_154_OK:
	default:
		return "ok";
	}
}

const char *ntl_154_refuse_name(uint32_t refuse)
{
	switch (refuse) {
	case NTL_REFUSE_NOT_NOW:
		return "NOT_NOW";
	default:
		return "OTHER";
	}
}
