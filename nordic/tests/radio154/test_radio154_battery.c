/*
 * Host test of the battery device's IEEE 802.15.4 binding layer, spec 1.0.0
 * (src/ntl/ntl_154_battery.c): the checks of §9.7 with their counters, the
 * verdicts of a broadcast (REQ-M-7, REQ-A-22), the duplicate pair of
 * REQ-I-16, the nonce-message checks of REQ-M-13, the confirm and timer rows
 * of §9.7 and the acceptance order (TC-48: the ACK frame before the data
 * piece's confirm), the payload of 1.0.0 (no binding maximum, TC-42) and the
 * pieces of a data message (REQ-M-46), with the real cores and the fake air
 * of air154.c.
 *
 *   sh tests/radio154/run.sh
 */
#include <stdio.h>
#include <string.h>

#include "air154.h"
#include "ntl_codec.h"
#include "ntl_frame154.h"
#include "ntl_types.h"

static int failures;

#define CHECK(cond, msg)                                                       \
	do {                                                                   \
		if (!(cond)) {                                                 \
			printf("FAIL: %s (line %d)\n", msg, __LINE__);         \
			failures++;                                            \
		}                                                              \
	} while (0)

static void hexload(const char *h, uint8_t *o, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		char a = h[2 * i];
		char b = h[2 * i + 1];
		int hi = (a <= '9') ? a - '0' : a - 'a' + 10;
		int lo = (b <= '9') ? b - '0' : b - 'a' + 10;

		o[i] = (uint8_t)((hi << 4) | lo);
	}
}

static bool submit12(air154_t *a)
{
	return ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK;
}

/* a unicast frame from the wired device to the battery (24 + len octets) */
static size_t from_wired(air154_t *a, uint8_t ft, uint8_t seq,
			 const uint8_t *msg, size_t len, uint8_t *out)
{
	if (ntl_frame154_encode(ft, a->battery, a->wired, AIR154_PAN, seq, msg,
				len, out, 127) != NTL_OK) {
		return 0;
	}
	return 24u + len;
}

/* a broadcast frame of the wired device with the given 24-octet payload */
static size_t bcast_frame(air154_t *a, uint8_t seq, const uint8_t payload[24],
			  uint8_t *out)
{
	if (ntl_frame154_encode_broadcast(a->wired, AIR154_PAN, seq, payload,
					  out, 127) != NTL_OK) {
		return 0;
	}
	return 42u;
}

/* Drives the exchange from the broadcast to the battery's data piece: the
 * broadcast, the request, its confirm, the acknowledged request to the wired
 * device, the nonce message. Returns true when the battery sent a data piece
 * (0x84) in SENDING. */
static bool to_data_piece(air154_t *a, uint8_t payload[24])
{
	uint8_t frame[127];
	uint8_t msg[1] = { NTL_READ_REQUEST_OCTET };

	if (!submit12(a)) {
		return false;
	}
	if (!air154_make_payload(a, payload)) {
		return false;
	}
	air154_broadcast(a, payload, true);
	if (air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) !=
	    NTL_154_OK) {
		return false;
	}
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	/* the request to the wired device; built again for the harness: the
	 * wired device's answer is the nonce message of the exchange */
	if (ntl_frame154_encode(NTL_FT_154_REQUEST, a->wired, a->battery,
				AIR154_PAN, 0x60, msg, 1, frame,
				sizeof(frame)) != NTL_OK) {
		return false;
	}
	if (air154_wired_frame(a, frame, 25u) != NTL_154_OK) {
		return false;
	}
	if (a->w_n != 1 || a->w_ft[0] != NTL_FT_154_NONCE_MESSAGE) {
		return false;
	}
	air154_wired_confirm(a, 0, true);
	if (air154_wired_to_battery(a, 0, -41) != NTL_154_OK) {
		return false;
	}
	return ntl_battery_state(&a->b) == NTL_BATTERY_SENDING && a->b_n == 1 &&
	       a->b_ft[0] == NTL_FT_154_DATA_PIECE;
}

/* the verdicts of REQ-M-7 and the counter per verdict (REQ-M-8), the handler
 * of REQ-A-22, the duplicate pair of REQ-I-16 */
static void test_verdicts(void)
{
	air154_t *a = air154_init(0x01, 0x10);
	uint8_t payload[24];
	uint8_t bad[24];
	uint8_t frame[127];
	size_t fl;

	CHECK(air154_make_payload(a, payload), "the broadcast payload");

	/* a broadcast with no payload pending: ACCEPT, no exchange, and the
	 * handler receives the time and the position (REQ-A-22, REQ-M-11) */
	air154_broadcast(a, payload, true);
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_OK,
	      "the broadcast frame is delivered");
	CHECK(air154_bev(a, "VERDICT ACCEPT") >= 0, "verdict ACCEPT");
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_LISTENING,
	      "no exchange without a payload (REQ-M-11)");
	CHECK(a->b_bcast_calls == 1 && a->b_bcast_time == AIR154_TIME &&
	      a->b_bcast_lat == AIR154_LAT_E4 &&
	      a->b_bcast_lon == AIR154_LON_E4,
	      "REQ-A-22: the handler gets the time and the position unchanged");

	/* the same frame again: duplicate (REQ-I-15, the pair of the last
	 * broadcast accepted) */
	air154_bev_clear(a);
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_DROP_DUPLICATE,
	      "the same sequence number: duplicate");
	CHECK(air154_bev(a, "DROPPED duplicate") >= 0 &&
	      a->bb.c.duplicate == 1u,
	      "duplicate counted");
	CHECK(a->b_bcast_calls == 1, "the handler is not called for a drop");

	/* a new frame (new sequence number) with the same payload: ACCEPT
	 * again — 1.0.0 stores no time to compare it with (TC-102) */
	air154_broadcast(a, payload, true);
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_OK,
	      "a new frame of the same payload is delivered");
	CHECK(air154_bev(a, "VERDICT ACCEPT") >= 0 &&
	      ntl_battery_verdict_count(&a->b, NTL_VERDICT_ACCEPT) == 2u,
	      "ACCEPT again: nothing was stored");
	CHECK(a->b_bcast_calls == 2, "the handler gets the second broadcast too");

	/* a bit flipped in the MAC8: BAD_MAC, no handler call */
	memcpy(bad, payload, sizeof(bad));
	bad[23] ^= 0x01;
	air154_broadcast(a, bad, true);
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_OK,
	      "a forged broadcast is delivered");
	CHECK(air154_bev(a, "VERDICT BAD_MAC") >= 0, "verdict BAD_MAC");
	CHECK(a->b_bcast_calls == 2, "no handler call for BAD_MAC");

	/* another device ID: UNKNOWN_DEVICE */
	memcpy(bad, payload, sizeof(bad));
	bad[0] = 0x2b;
	bad[1] = 0x01;
	air154_broadcast(a, bad, true);
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_OK,
	      "a broadcast of another device is delivered");
	CHECK(air154_bev(a, "VERDICT UNKNOWN_DEVICE") >= 0,
	      "verdict UNKNOWN_DEVICE");

	/* a 0x81 frame with a 25-octet message (TC-66): BAD_LENGTH (REQ-M-3) */
	{
		uint8_t f[64];
		size_t n = 0;

		f[n++] = 0x41;
		f[n++] = 0xD8;
		f[n++] = 0x33; /* seq */
		f[n++] = (uint8_t)(AIR154_PAN & 0xFF);
		f[n++] = (uint8_t)(AIR154_PAN >> 8);
		f[n++] = 0xFF;
		f[n++] = 0xFF;
		memcpy(f + n, a->wired, 8);
		n += 8;
		f[n++] = 0x81;
		memset(f + n, 0, 25);
		n += 25;
		ntl_frame154_fcs(f, n, f + n);
		n += 2;
		CHECK(air154_battery_frame(a, f, n, -40) == NTL_154_OK,
		      "the 26-octet MSDU is delivered");
		CHECK(air154_bev(a, "VERDICT BAD_LENGTH") >= 0,
		      "verdict BAD_LENGTH for a 25-octet message");
	}
	/* 16 octets of payload: BAD_LENGTH too (TC-66) */
	{
		uint8_t f[64];
		size_t n = 0;

		f[n++] = 0x41;
		f[n++] = 0xD8;
		f[n++] = 0x34;
		f[n++] = (uint8_t)(AIR154_PAN & 0xFF);
		f[n++] = (uint8_t)(AIR154_PAN >> 8);
		f[n++] = 0xFF;
		f[n++] = 0xFF;
		memcpy(f + n, a->wired, 8);
		n += 8;
		f[n++] = 0x81;
		memcpy(f + n, payload, 16);
		n += 16;
		ntl_frame154_fcs(f, n, f + n);
		n += 2;
		CHECK(air154_battery_frame(a, f, n, -40) == NTL_154_OK,
		      "the 17-octet MSDU is delivered");
		CHECK(air154_bev(a, "VERDICT BAD_LENGTH") >= 0,
		      "verdict BAD_LENGTH for a 16-octet message");
	}
	CHECK(ntl_battery_verdict_count(&a->b, NTL_VERDICT_BAD_LENGTH) == 2u &&
	      ntl_battery_verdict_count(&a->b, NTL_VERDICT_BAD_MAC) == 1u &&
	      ntl_battery_verdict_count(&a->b, NTL_VERDICT_UNKNOWN_DEVICE) ==
		      1u,
	      "the verdict counts (REQ-M-8)");
	(void)fl;
	(void)frame;
}

/* the checks of §9.7: wrong_state, other_address, unknown_type, and the
 * messages the core drops in SENDING and WAIT_ACK (REQ-S-12, TC-52, TC-56) */
static void test_checks_of_9_7(void)
{
	air154_t *a = air154_init(0x01, 0x10);
	uint8_t payload[24];
	uint8_t msg[32];
	uint8_t frame[127];
	size_t fl;
	ntl_154_drop_t n;

	CHECK(air154_make_payload(a, payload), "the broadcast payload");

	/* an ACK frame in LISTENING: wrong_state */
	hexload("c05a5319833c90d21cd06769b700d1d9b928", msg, 18);
	fl = from_wired(a, NTL_FT_154_ACK, 0x11, msg, 18, frame);
	n = air154_battery_frame(a, frame, fl, -40);
	CHECK(n == NTL_154_DROP_WRONG_STATE && a->bb.c.wrong_state == 1u,
	      "an ACK frame in LISTENING: wrong_state");

	/* a request frame to the battery (the other direction) */
	{
		uint8_t r[1] = { NTL_READ_REQUEST_OCTET };

		memset(msg, 0, sizeof(msg));
		fl = from_wired(a, NTL_FT_154_REQUEST, 0x12, msg, 0, frame);
		n = air154_battery_frame(a, frame, fl, -40);
		CHECK(n == NTL_154_DROP_BAD_LENGTH,
		      "a request with a 0-octet message: bad_length");
		fl = from_wired(a, NTL_FT_154_REQUEST, 0x13, r, 1, frame);
		n = air154_battery_frame(a, frame, fl, -40);
		CHECK(n == NTL_154_DROP_WRONG_STATE &&
		      a->bb.c.wrong_state == 2u,
		      "a request frame to the battery: wrong_state");
	}

	/* an open exchange: a broadcast is wrong_state, a frame of another
	 * address is other_address, an unknown type is unknown_type */
	CHECK(submit12(a), "submit");
	{
		uint8_t request[64];
		size_t reqlen;

		air154_broadcast(a, payload, true);
		air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
		CHECK(a->bb.open &&
		      ntl_battery_state(&a->b) == NTL_BATTERY_READ_NONCE &&
		      a->b_n == 1 && a->b_ft[0] == NTL_FT_154_REQUEST &&
		      a->b_len[0] == 25u,
		      "the exchange is open in READ_NONCE, the request sent");
		memcpy(request, a->b_frames[0], a->b_len[0]);
		reqlen = a->b_len[0];
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);

		{
			uint8_t payload2[24];
			uint8_t f2[64];
			size_t l2;

			air154_set_time(a, AIR154_TIME + 1);
			air154_make_payload(a, payload2);
			air154_set_time(a, AIR154_TIME);
			air154_broadcast(a, payload2, true);
			l2 = a->w_len[0];
			memcpy(f2, a->w_frames[0], l2);
			n = air154_battery_frame(a, f2, l2, -40);
			CHECK(n == NTL_154_DROP_WRONG_STATE,
			      "a broadcast in an open exchange: wrong_state");
		}

		/* a last ACK frame (0x87, 16 octets) from the peer in the open
		 * exchange: the battery device receives no last ACK
		 * (ieee802154.md §9.7 check 4, the counter column: wrongState
		 * also for 0x87) -> wrong_state */
		{
			uint8_t ack8[16];

			memset(ack8, 0, sizeof(ack8));
			fl = from_wired(a, NTL_FT_154_ACK8, 0x15, ack8,
					sizeof(ack8), frame);
			n = air154_battery_frame(a, frame, fl, -40);
			CHECK(n == NTL_154_DROP_WRONG_STATE &&
			      a->bb.c.wrong_state == 4u &&
			      !a->b.has_outcome,
			      "a last ACK frame (0x87) from the peer in an open exchange: wrong_state");
		}

		/* an ACK frame from an address that is not the peer */
		hexload("c05a5319833c90d21cd06769b700d1d9b928", msg, 18);
		CHECK(ntl_frame154_encode(NTL_FT_154_ACK, a->battery, a->other,
					  AIR154_PAN, 0x14, msg, 18, frame,
					  sizeof(frame)) == NTL_OK,
		      "an ACK frame of another address");
		n = air154_battery_frame(a, frame, 42u, -40);
		CHECK(n == NTL_154_DROP_OTHER_ADDRESS &&
		      a->bb.c.other_address == 1u,
		      "an ACK frame of another address: other_address");

		/* an unknown frame-type octet */
		{
			uint8_t f[64];

			memset(f, 0, sizeof(f));
			f[0] = 0x61;
			f[1] = 0xDC;
			f[2] = 0x15;
			f[3] = (uint8_t)(AIR154_PAN & 0xFF);
			f[4] = (uint8_t)(AIR154_PAN >> 8);
			memcpy(f + 5, a->battery, 8);
			memcpy(f + 13, a->wired, 8);
			f[21] = 0x89;
			f[22] = 0x00;
			ntl_frame154_fcs(f, 23, f + 23);
			n = air154_battery_frame(a, f, 25u, -40);
		}
		CHECK(n == NTL_154_DROP_UNKNOWN_TYPE &&
		      a->bb.c.unknown_type == 1u,
		      "the frame-type octet 0x89: unknown_type");

		/* the request to the wired device: the record opens, the nonce
		 * message comes back (a new sequence number on the wired side) */
		CHECK(air154_wired_frame(a, request, reqlen) == NTL_154_OK &&
		      a->w_n == 1 &&
		      a->w_ft[0] == NTL_FT_154_NONCE_MESSAGE,
		      "the request to the wired device: the nonce message");
	}

	/* the nonce message of the exchange: the battery builds the data
	 * message and sends its first piece (SENDING) */
	air154_wired_confirm(a, 0, true);
	CHECK(air154_wired_to_battery(a, 0, -41) == NTL_154_OK &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_SENDING && a->b_n == 1 &&
	      a->b_ft[0] == NTL_FT_154_DATA_PIECE,
	      "the nonce message: SENDING, the first data piece");

	/* a nonce message frame in SENDING: delivered by the binding (check 4
	 * of §9.7: an open exchange, the peer's address), dropped and counted
	 * by the core (REQ-S-12), no frame sent, no state change */
	{
		uint8_t nonce[21];
		size_t nl;

		hexload("0100000065010203040506070803e26e8cd230b3b0", nonce, 21);
		nl = from_wired(a, NTL_FT_154_NONCE_MESSAGE, 0x21, nonce, 21,
				frame);
		n = air154_battery_frame(a, frame, nl, -41);
		CHECK(n == NTL_154_OK, "a nonce message in SENDING is delivered");
		CHECK(a->b.dropped == 1u &&
		      ntl_battery_state(&a->b) == NTL_BATTERY_SENDING &&
		      a->b_n == 0 && !a->b.has_outcome,
		      "the core drops and counts it (REQ-S-12), nothing sent");
	}

	/* the data piece's confirm, then WAIT_ACK: a nonce message there too */
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_WAIT_ACK,
	      "WAIT_ACK after the last piece's confirm");
	{
		uint8_t nonce[21];
		size_t nl;

		hexload("0100000065010203040506070803e26e8cd230b3b0", nonce, 21);
		nl = from_wired(a, NTL_FT_154_NONCE_MESSAGE, 0x22, nonce, 21,
				frame);
		n = air154_battery_frame(a, frame, nl, -41);
		CHECK(n == NTL_154_OK && a->b.dropped == 2u &&
		      ntl_battery_state(&a->b) == NTL_BATTERY_WAIT_ACK &&
		      !a->b.has_outcome,
		      "a nonce message in WAIT_ACK is dropped and counted");
	}
	/* the ACK of the exchange after the dropped messages: OK (TC-52) */
	CHECK(air154_battery_to_wired(a, 0) == NTL_154_OK &&
	      a->w_n == 1 && a->w_ft[0] == NTL_FT_154_ACK,
	      "the data piece to the wired device: its ACK");
	air154_wired_confirm(a, 0, true);
	air154_wev_clear(a);
	CHECK(air154_wired_to_battery(a, 0, -42) == NTL_154_OK &&
	      air154_bev(a, "OUTCOME OK") >= 0 &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_COOLDOWN,
	      "the ACK after the dropped messages gives OK (TC-52)");

	/* another message than the ACK in WAIT_ACK: PROTOCOL (REQ-S-4) */
	a = air154_init(0x01, 0x10);
	CHECK(to_data_piece(a, payload), "the exchange to the data piece");
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_WAIT_ACK,
	      "WAIT_ACK before the other message");
	{
		uint8_t piece[30];
		size_t nl;

		memset(piece, 0, sizeof(piece));
		nl = from_wired(a, NTL_FT_154_FETCHED_PIECE, 0x23, piece, 30,
				frame);
		n = air154_battery_frame(a, frame, nl, -41);
		CHECK(n == NTL_154_OK && air154_bev(a, "OUTCOME PROTOCOL") >= 0,
		      "a message that is not the ACK in WAIT_ACK: PROTOCOL");
	}
}

/* the timer rows: the read timer in READ_NONCE → TIMEOUT, a retry allowed
 * before the data message (REQ-S-6); the outcome is reported when the retries
 * are used up (retryMax 2); the ACK timer and the write timer: TIMEOUT, no
 * retry */
static void test_timeouts(void)
{
	air154_t *a = air154_init(0x01, 0x10);
	uint8_t payload[24];

	/* (a) the read timer in READ_NONCE: 5000 ms, TIMEOUT */
	for (int i = 0; i < 3; i++) {
		if (!a->b.pending) {
			CHECK(submit12(a), "submit");
		}
		CHECK(air154_make_payload(a, payload), "payload");
		air154_broadcast(a, payload, true);
		CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0],
					   -40) == NTL_154_OK,
		      "the broadcast is accepted");
		CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_READ_NONCE &&
		      a->b_timer_ms[NTL_BTIMER_READ] == 5000u,
		      "READ_NONCE with the read timer 5000 ms");
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_timer(a, NTL_BTIMER_READ);
		CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_COOLDOWN,
		      "COOLDOWN after the close");
		CHECK(a->b.retry_count == (uint32_t)(i < 2 ? i + 1 : 0),
		      "the retry is counted (REQ-S-6)");
		if (i < 2) {
			CHECK(!a->b.has_outcome && a->b.pending &&
			      a->b_cooldown_ms ==
				      (uint32_t)(i == 0 ? 2000u : 4000u),
			      "no outcome yet, the backoff of the retry");
		} else {
			CHECK(a->b.has_outcome && !a->b.pending &&
			      air154_bev(a, "OUTCOME TIMEOUT") >= 0,
			      "TIMEOUT reported once the retries are used up");
		}
		/* the cooldown (the backoff) ends in LISTENING */
		air154_battery_timer(a, NTL_BTIMER_COOLDOWN);
		CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_LISTENING,
		      "LISTENING after the cooldown");
	}

	/* (b) no ACK: the ACK timer → TIMEOUT, no retry (delivery unknown) */
	a = air154_init(0x01, 0x10);
	CHECK(to_data_piece(a, payload), "the exchange to the data piece");
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_WAIT_ACK &&
	      a->b_timer_ms[NTL_BTIMER_ACK] == 5000u,
	      "WAIT_ACK with the ACK timer 5000 ms");
	air154_battery_timer(a, NTL_BTIMER_ACK);
	CHECK(a->b.has_outcome && a->b.outcome == NTL_OUTCOME_TIMEOUT &&
	      a->b.retry_count == 0u &&
	      air154_bev(a, "OUTCOME TIMEOUT") >= 0,
	      "no ACK: TIMEOUT at the ACK timer, no retry (REQ-S-6)");

	/* (c) no confirm of the data piece: the write timer → TIMEOUT, no
	 * retry (delivery unknown) */
	a = air154_init(0x01, 0x10);
	CHECK(to_data_piece(a, payload), "the exchange to the data piece");
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_SENDING &&
	      a->b_timer_ms[NTL_BTIMER_WRITE] == 5000u,
	      "SENDING with the write timer 5000 ms");
	air154_battery_timer(a, NTL_BTIMER_WRITE);
	CHECK(a->b.has_outcome && a->b.outcome == NTL_OUTCOME_TIMEOUT &&
	      a->b.retry_count == 0u,
	      "no confirm: TIMEOUT at the write timer, no retry");
}

/* the confirm rows: DeliveryFailed(issued), the answer before the confirm
 * (REQ-S-11, TC-48), the late confirm */
static void test_confirms(void)
{
	air154_t *a = air154_init(0x01, 0x10);
	uint8_t payload[24];

	/* (a) the data piece's confirm is lost, and the ACK frame arrives
	 * first: processed as WAIT_ACK (TC-48); the confirm afterwards is
	 * ignored and counted */
	CHECK(to_data_piece(a, payload), "the exchange to the data piece");
	air154_bev_clear(a);
	CHECK(air154_battery_to_wired(a, 0) == NTL_154_OK,
	      "the data piece to the wired device");
	CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_ACK,
	      "the wired device's ACK");
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -42);
	CHECK(air154_bev(a, "OUTCOME OK") >= 0 &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_COOLDOWN,
	      "the ACK frame before the confirm gives OK");
	/* the confirm that arrives afterwards: ignored and counted */
	air154_battery_confirm(a, 0, NTL_154_TX_NO_ACK);
	CHECK(a->b.late_confirms == 1u &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_COOLDOWN &&
	      a->b.retry_count == 0u,
	      "the later confirm is a late confirm, no retry");

	/* (b) no ACK frame at all and the data piece's confirm is the last
	 * try: DISCONNECTED, no retry (issued = true: delivery unknown) */
	a = air154_init(0x01, 0x10);
	CHECK(to_data_piece(a, payload), "the exchange to the data piece");
	air154_battery_confirm(a, 0, NTL_154_TX_NO_ACK);
	CHECK(air154_bev(a, "OUTCOME DISCONNECTED") >= 0 &&
	      a->b.retry_count == 0u && a->b.has_outcome,
	      "the data piece's confirm with no ACK: DISCONNECTED, no retry");

	/* (c) the radio refuses the data piece at once: issued = false, a
	 * retry is allowed */
	a = air154_init(0x01, 0x10);
	CHECK(to_data_piece(a, payload), "the exchange to the data piece");
	air154_battery_confirm(a, 0, NTL_154_TX_REFUSED);
	CHECK(a->b.retry_count == 1u && a->b.pending && !a->b.has_outcome &&
	      a->b_cooldown_ms == 2000u,
	      "issued = false: a retry is allowed, no outcome yet");

	/* (d) the request's confirm is lost: DISCONNECTED, a retry is allowed
	 * (nothing of the data message was issued) */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload),
	      "submit and payload");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	CHECK(a->b_ft[0] == NTL_FT_154_REQUEST, "the request frame");
	air154_battery_confirm(a, 0, NTL_154_TX_NO_ACK);
	CHECK(a->b.retry_count == 1u && a->b.pending && !a->b.has_outcome,
	      "the request's confirm lost: DISCONNECTED, a retry");

	/* (e) the request's confirm arrives after the nonce message was
	 * accepted (TC-48 run 3): ignored and counted, the exchange goes on in
	 * SENDING */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload),
	      "submit and payload");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -41);
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_SENDING,
	      "the nonce message was accepted: SENDING");
	air154_battery_confirm_type(a, NTL_FT_154_REQUEST, NTL_154_TX_NO_ACK);
	CHECK(a->b.late_confirms == 1u &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_SENDING &&
	      !a->b.has_outcome,
	      "the late confirm of the request is ignored and counted");
}

/* TC-54 (REQ-S-12, REQ-M-34, REQ-M-39): after a dropped message the other
 * outcomes are those of 1.0.0: an ACK whose tag fails and the refusal byte
 * 0x01 give BAD_TAG; an ACK of 17 octets and the refusal byte 0x00 give
 * PROTOCOL. Each is fed with two dropped nonce messages before it and without
 * them: the outcome and the next state are the same. */
static void test_other_outcomes_after_a_drop(void)
{
	static const struct {
		uint32_t outcome;
	} rows[] = {
		{ NTL_OUTCOME_BAD_TAG }, /* (a) the ACK, one bit of the tag */
		{ NTL_OUTCOME_BAD_TAG }, /* (b) the refusal byte 0x01 */
		{ NTL_OUTCOME_PROTOCOL }, /* (c) an ACK of 17 octets */
		{ NTL_OUTCOME_PROTOCOL }, /* (d) the refusal byte 0x00 */
	};
	uint8_t payload[24];

	for (size_t r = 0; r < sizeof(rows) / sizeof(rows[0]); r++) {
		for (int dropped = 1; dropped >= 0; dropped--) {
			air154_t *a = air154_init(0x01, 0x10);
			uint8_t ack[42];
			uint8_t frame[127];
			size_t fl;
			uint32_t want = rows[r].outcome;

			if (!to_data_piece(a, payload)) {
				CHECK(false, "the exchange to the data piece");
				break;
			}
			air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
			if (dropped != 0) {
				uint8_t nonce[21];
				size_t nl;

				hexload("0100000065010203040506070803e26e8cd230b3b0",
					nonce, 21);
				nl = from_wired(a, NTL_FT_154_NONCE_MESSAGE,
						0x24 + (uint8_t)r, nonce, 21,
						frame);
				CHECK(air154_battery_frame(a, frame, nl, -41) ==
					      NTL_154_OK &&
				      a->b.dropped == 1u &&
				      ntl_battery_state(&a->b) ==
					      NTL_BATTERY_WAIT_ACK,
				      "the dropped message leaves WAIT_ACK as it is");
			}
			/* the ACK of the wired device, then the frame of the row */
			CHECK(air154_battery_to_wired(a, 0) == NTL_154_OK &&
			      a->w_n == 1 &&
			      a->w_ft[0] == NTL_FT_154_ACK,
			      "the ACK of the exchange");
			memcpy(ack, a->w_frames[0], 42);
			switch (r) {
			case 0: /* the tag: the last octet of the 16 */
				ack[22 + 17] ^= 0x01u;
				ntl_frame154_fcs(ack, 40, ack + 40);
				fl = 42;
				break;
			case 1: /* the refusal byte 0x01 */
				fl = from_wired(a, NTL_FT_154_REFUSAL, 0x30,
						(const uint8_t *)"\x01", 1,
						frame);
				memcpy(ack, frame, fl);
				break;
			case 2: /* an ACK of 17 octets */
				fl = from_wired(a, NTL_FT_154_ACK, 0x31,
						ack + 22, 17, frame);
				memcpy(ack, frame, fl);
				break;
			default: /* the refusal byte 0x00 */
				fl = from_wired(a, NTL_FT_154_REFUSAL, 0x32,
						(const uint8_t *)"\x00", 1,
						frame);
				memcpy(ack, frame, fl);
				break;
			}
			CHECK(air154_battery_frame(a, ack, fl, -42) ==
				      NTL_154_OK,
			      "the frame of the row is delivered");
			CHECK(a->b.has_outcome && a->b.outcome == want &&
			      a->b.retry_count == 0u,
			      "the outcome after the dropped message is unchanged (TC-54)");
		}
	}
}

/* TC-42 (1.0.0): the binding has no payload maximum; the largest payload is
 * 65 535 octets, the largest piece 103 (REQ-I-9, REQ-M-26, REQ-M-42) */
static void test_payload_limit(void)
{
	air154_t *a = air154_init(0x01, 0x10);
	static uint8_t p[NTL_MAX_PAYLOAD + 1];
	int rc;

	memset(p, 0xA5, sizeof(p));
	CHECK(ntl_battery_submit(&a->b, p, 71) == NTL_OK,
	      "71 octets accepted");
	(void)ntl_battery_cancel(&a->b);
	CHECK(ntl_battery_submit(&a->b, p, 72) == NTL_OK,
	      "72 octets accepted: no binding maximum in 1.0.0 (REQ-M-26)");
	(void)ntl_battery_cancel(&a->b);
	CHECK(ntl_battery_submit(&a->b, p, NTL_MAX_PAYLOAD) == NTL_OK,
	      "65 535 octets accepted");
	CHECK(ntl_pieces_count(NTL_DATA_OVERHEAD + 65535u, 103) == 637u,
	      "the data message of 65 535 octets: 637 pieces of 103");
	(void)ntl_battery_cancel(&a->b);
	rc = ntl_battery_submit(&a->b, p, NTL_MAX_PAYLOAD + 1);
	CHECK(rc == NTL_ERR_LENGTH && !a->b.pending,
	      "65 536 octets: NTL_ERR_LENGTH at once");
}

/* TC-69 on 802.15.4: the checks of the nonce message (REQ-M-13) */
static void test_nonce_message_checks(void)
{
	air154_t *a;
	uint8_t payload[24];
	uint8_t frame[127];
	uint8_t nonce[21];
	size_t nl;
	ntl_154_drop_t n;

	/* a good nonce message: the reference (the message of V2) */
	hexload("0100000065010203040506070803e26e8cd230b3b0", nonce, 21);

	/* (a) the version 0x05: UNSUPPORTED_VERSION */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload), "submit");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	nonce[0] = 0x05u;
	nl = from_wired(a, NTL_FT_154_NONCE_MESSAGE, 0x30, nonce, 21, frame);
	n = air154_battery_frame(a, frame, nl, -41);
	CHECK(n == NTL_154_OK, "the nonce message is delivered");
	CHECK(air154_bev(a, "OUTCOME UNSUPPORTED_VERSION") >= 0 &&
	      a->b_n == 0 && !a->b.pending,
	      "version 0x05: UNSUPPORTED_VERSION, no data message");
	nonce[0] = 0x01u;

	/* (b) another wired device ID: BAD_NONCE */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload), "submit");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	nonce[4] = 0x66u;
	nl = from_wired(a, NTL_FT_154_NONCE_MESSAGE, 0x31, nonce, 21, frame);
	n = air154_battery_frame(a, frame, nl, -41);
	CHECK(n == NTL_154_OK && air154_bev(a, "OUTCOME BAD_NONCE") >= 0 &&
	      a->b_n == 0,
	      "another wired device ID: BAD_NONCE, no data message");
	nonce[4] = 0x65u;

	/* (c) a bit flipped in the code: BAD_NONCE */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload), "submit");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	nonce[20] ^= 0x01u;
	nl = from_wired(a, NTL_FT_154_NONCE_MESSAGE, 0x32, nonce, 21, frame);
	n = air154_battery_frame(a, frame, nl, -41);
	CHECK(n == NTL_154_OK && air154_bev(a, "OUTCOME BAD_NONCE") >= 0 &&
	      a->b_n == 0,
	      "a changed code: BAD_NONCE, no data message");

	/* (d) a nonce message of 20 octets: PROTOCOL (REQ-M-13 step 1) */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload), "submit");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	nl = from_wired(a, NTL_FT_154_NONCE_MESSAGE, 0x33, nonce, 20, frame);
	n = air154_battery_frame(a, frame, nl, -41);
	CHECK(n == NTL_154_OK && air154_bev(a, "OUTCOME PROTOCOL") >= 0 &&
	      a->b_n == 0,
	      "a 20-octet nonce message: PROTOCOL, no data message");
}

/* TC-49 (and REQ-I-16): the random first sequence number, the pair the
 * battery stores (the last accepted broadcast), kept across exchanges, lost
 * at a restart */
static void test_sequence_numbers(void)
{
	air154_t *a = air154_init(0x07, 0xA9);
	uint8_t payload[24];
	uint8_t frame[127];
	size_t fl;

	CHECK(a->wb.seq == 0x07u && a->bb.seq == 0xA9u,
	      "the first sequence number is the draw of the adapter (REQ-I-16)");
	CHECK(air154_make_payload(a, payload), "the broadcast payload");

	/* (a) no payload pending: the broadcast is accepted and its pair kept */
	air154_broadcast(a, payload, true);
	CHECK(a->w_frames[0][2] == 0x07u, "the broadcast carries the draw");
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_OK,
	      "the broadcast is accepted");
	CHECK(a->bb.pair.has_pair && a->bb.pair.seq == 0x07u &&
	      memcmp(a->bb.pair.src, a->wired, 8) == 0,
	      "the battery stored the pair of the broadcast accepted");
	/* the same frame again: duplicate */
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_DROP_DUPLICATE &&
	      a->bb.c.duplicate == 1u,
	      "a broadcast with the sequence number accepted: duplicate");

	/* (b) the request of the exchange carries the battery's own draw */
	a = air154_init(0x07, 0xA9);
	CHECK(submit12(a) && air154_make_payload(a, payload),
	      "submit and payload");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_REQUEST &&
	      a->b_frames[0][2] == 0xA9u,
	      "the request carries the battery's draw");
	CHECK(a->bb.pair.has_pair && a->bb.pair.seq == 0x07u,
	      "the pair of the broadcast is kept while the exchange runs");

	/* (c) the pair is the broadcast's, not the request's: a broadcast
	 * with the accepted sequence number in LISTENING is a duplicate even
	 * after an exchange (the pair is kept across exchanges) */
	a = air154_init(0x07, 0xA9);
	CHECK(submit12(a) && air154_make_payload(a, payload), "submit");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	CHECK(air154_wired_to_battery(a, 0, -41) == NTL_154_OK &&
	      a->bb.pair.has_pair && a->bb.pair.seq == 0x07u,
	      "the broadcast pair is kept during the exchange");

	/* (d) at a restart the pair is gone (volatile): the same frame is
	 * accepted again */
	a = air154_init(0x07, 0xA9);
	CHECK(!a->bb.pair.has_pair, "the pair is lost at a restart");
	fl = bcast_frame(a, 0x07u, payload, frame);
	CHECK(air154_battery_frame(a, frame, fl, -40) == NTL_154_OK &&
	      air154_bev(a, "VERDICT ACCEPT") >= 0,
	      "after a restart the same sequence number is accepted");
}

/* the two pairs of REQ-I-15 and REQ-I-16. A broadcast
 * frame is compared with the pair of the last broadcast frame accepted, a
 * frame of an open exchange with the pair of the last frame accepted from the
 * peer in this exchange; the exchange's pair is forgotten when the exchange
 * ends and the broadcast's pair is kept. */
static void test_duplicate_pairs(void)
{
	air154_t *a = air154_init(0x10, 0x20);
	uint8_t payload[24];
	uint8_t frame[127];
	size_t fl;

	CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK &&
	      air154_make_payload(a, payload),
	      "submit and payload");
	air154_broadcast(a, payload, true);
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_OK &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_READ_NONCE,
	      "the broadcast opens the exchange: READ_NONCE");
	CHECK(a->bb.pair.has_pair && a->bb.pair.seq == 0x10u &&
	      !a->bb.pair_xchg.has_pair,
	      "after the broadcast: the broadcast's pair only");
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -41);
	CHECK(a->bb.pair_xchg.has_pair && a->bb.pair_xchg.seq == 0x11u &&
	      a->bb.pair.seq == 0x10u,
	      "the nonce message: the exchange's pair, the broadcast's pair kept");
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -42);
	CHECK(a->bb.pair_xchg.seq == 0x12u, "the ACK: the exchange's pair moves on");
	CHECK(air154_bev(a, "OUTCOME OK") >= 0, "the ACK gives OK");
	CHECK(!a->bb.open && !a->bb.pair_xchg.has_pair && a->bb.pair.has_pair &&
	      a->bb.pair.seq == 0x10u,
	      "the exchange ends: its pair is forgotten, the broadcast's pair is kept");
	air154_battery_timer(a, NTL_BTIMER_COOLDOWN);
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_LISTENING,
	      "LISTENING after the cooldown");

	/* a broadcast with the accepted broadcast's number is a duplicate; a
	 * broadcast with the exchange's last number is not (the exchange's pair
	 * is forgotten, and a broadcast is compared with the broadcast's pair) */
	fl = bcast_frame(a, 0x10u, payload, frame);
	CHECK(air154_battery_frame(a, frame, fl, -40) == NTL_154_DROP_DUPLICATE &&
	      a->bb.c.duplicate == 1u,
	      "a broadcast with the accepted broadcast's number is a duplicate");
	fl = bcast_frame(a, 0x12u, payload, frame);
	CHECK(air154_battery_frame(a, frame, fl, -40) == NTL_154_OK &&
	      air154_bev(a, "VERDICT ACCEPT") >= 0,
	      "a broadcast with the exchange's last number is not a duplicate");

	/* a new exchange: the peer's first frame with the sequence number of the
	 * last frame of the previous exchange is not a duplicate */
	CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK,
	      "submit again");
	air154_broadcast(a, payload, true);
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_OK &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_READ_NONCE,
	      "the second exchange is open in READ_NONCE");
	{
		uint8_t nonce[NTL_NONCE_MESSAGE_LEN];
		ntl_registry_entry_t e;
		uint8_t w[NTL_CHALLENGE_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8 };

		CHECK(ntl_registry_lookup(&a->b.reg.view, 101u,
					  NTL_REGISTRY_ROLE_WIRED,
					  &e) == NTL_OK &&
		      ntl_nonce_message_encode(NTL_PROTOCOL_VERSION, 101u, w,
					       e.broadcast_key,
					       nonce) == NTL_OK,
		      "the nonce message of the exchange");
		fl = from_wired(a, NTL_FT_154_NONCE_MESSAGE, 0x12, nonce,
				sizeof(nonce), frame);
		CHECK(air154_battery_frame(a, frame, fl, -41) == NTL_154_OK &&
		      a->bb.c.duplicate == 1u &&
		      ntl_battery_state(&a->b) == NTL_BATTERY_SENDING,
		      "the peer's first frame with the previous exchange's number is not a duplicate");
	}
}

/* the rows of state.md §6.2 and ieee802154.md §9.7 that
 * no other test of this suite drives: the request's confirm (MAC ack: the
 * read timer restarts; refused at once: DISCONNECTED with a retry); a message
 * that is not the nonce message in READ_NONCE and one that is not the fetched
 * data in READ_FETCH (ignored, counted, the state unchanged); RadioUnavailable
 * with and without a submission pending. */
static void test_rows_6_2(void)
{
	air154_t *a;
	uint8_t payload[24];
	uint8_t frame[127];
	static uint8_t offer20[20];
	size_t fl;

	memset(offer20, 0x40, sizeof(offer20));

	/* (a) READ_NONCE: the request's confirm with its MAC acknowledgement
	 * restarts the read timer (ieee802154.md §9.7) */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload),
	      "submit and payload");
	air154_broadcast(a, payload, true);
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_OK &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_READ_NONCE &&
	      a->b_ft[0] == NTL_FT_154_REQUEST,
	      "READ_NONCE with the request frame");
	{
		uint32_t starts = a->b_timer_starts[NTL_BTIMER_READ];

		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		CHECK(a->b_timer_starts[NTL_BTIMER_READ] == starts + 1u &&
		      a->b_timer_ms[NTL_BTIMER_READ] == 5000u &&
		      ntl_battery_state(&a->b) == NTL_BATTERY_READ_NONCE,
		      "the request's confirm restarts the read timer");
	}

	/* (b) READ_NONCE: the radio refused the request at once (issued=false):
	 * DISCONNECTED, a retry allowed */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload),
	      "submit and payload");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_REFUSED);
	CHECK(a->b.retry_count == 1u && a->b.pending && !a->b.has_outcome &&
	      a->b_cooldown_ms == 2000u,
	      "READ_NONCE: the refused request is DISCONNECTED, a retry is allowed");

	/* (c) READ_NONCE: an ACK frame from the peer is delivered by the binding
	 * and ignored and counted by the core (REQ-M-37), the state unchanged */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload),
	      "submit and payload");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	{
		uint8_t ack18[18];

		hexload("c05a5319833c90d21cd06769b700d1d9b928", ack18, 18);
		fl = from_wired(a, NTL_FT_154_ACK, 0x11, ack18, 18, frame);
		CHECK(air154_battery_frame(a, frame, fl, -41) == NTL_154_OK &&
		      a->b.dropped == 1u &&
		      ntl_battery_state(&a->b) == NTL_BATTERY_READ_NONCE &&
		      !a->b.has_outcome,
		      "READ_NONCE: a message that is not the nonce message is ignored and counted");
	}

	/* (d) READ_FETCH: a nonce message frame in READ_FETCH is dropped and
	 * counted (REQ-S-12), the state unchanged */
	a = air154_init(0x01, 0x10);
	CHECK(air154_offer(a, 202u, 7u, offer20, sizeof(offer20)) == NTL_OK,
	      "the offer of 20 octets, number 7");
	CHECK(to_data_piece(a, payload), "the exchange to the data piece");
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_WAIT_ACK, "WAIT_ACK");
	CHECK(air154_battery_to_wired(a, 0) == NTL_154_OK && a->w_n == 1 &&
	      a->w_ft[0] == NTL_FT_154_ACK,
	      "the wired device's ACK");
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -42);
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_READ_FETCH,
	      "READ_FETCH after the ACK of number 7");
	{
		uint8_t nonce[21];

		hexload("0100000065010203040506070803e26e8cd230b3b0", nonce,
			21);
		fl = from_wired(a, NTL_FT_154_NONCE_MESSAGE, 0x11, nonce, 21,
				frame);
		CHECK(air154_battery_frame(a, frame, fl, -41) == NTL_154_OK &&
		      a->b.dropped == 1u &&
		      ntl_battery_state(&a->b) == NTL_BATTERY_READ_FETCH,
		      "READ_FETCH: a message that is not the fetched data is dropped and counted");
	}

	/* (e) RadioUnavailable: no submission pending -> no outcome, no command,
	 * the state unchanged; a submission pending -> outcome RADIO, no retry */
	a = air154_init(0x01, 0x10);
	ntl_154_battery_on_radio_unavailable(&a->bb, NULL);
	CHECK(a->b.out.count == 0 && !a->b.has_outcome &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_LISTENING,
	      "RadioUnavailable with no submission pending: no outcome, no command, the state unchanged");
	CHECK(submit12(a) && air154_make_payload(a, payload),
	      "submit and payload");
	air154_broadcast(a, payload, true);
	CHECK(air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) ==
		      NTL_154_OK &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_READ_NONCE,
	      "an exchange open, the request sent");
	ntl_154_battery_on_radio_unavailable(&a->bb, NULL);
	CHECK(a->b.has_outcome && a->b.outcome == NTL_OUTCOME_RADIO &&
	      a->b.retry_count == 0u,
	      "RadioUnavailable with a submission pending: outcome RADIO, no retry");

	/* (f) SENDING: an ACK of another length arrives before the delivery
	 * report of the last piece: "process the message as the WAIT_ACK rows
	 * do" -> PROTOCOL (state.md §6.2, the SENDING and WAIT_ACK rows) */
	a = air154_init(0x01, 0x10);
	CHECK(to_data_piece(a, payload), "the exchange to the data piece");
	{
		uint8_t ack17[17];

		memset(ack17, 0, sizeof(ack17));
		fl = from_wired(a, NTL_FT_154_ACK, 0x11, ack17, sizeof(ack17),
				frame);
		CHECK(air154_battery_frame(a, frame, fl, -42) == NTL_154_OK &&
		      a->b.has_outcome && a->b.outcome == NTL_OUTCOME_PROTOCOL &&
		      a->b.retry_count == 0u,
		      "SENDING: an ACK of another length is PROTOCOL, no retry (the WAIT_ACK rows)");
	}
}

int main(void)
{
	test_verdicts();
	test_checks_of_9_7();
	test_timeouts();
	test_confirms();
	test_other_outcomes_after_a_drop();
	test_payload_limit();
	test_nonce_message_checks();
	test_sequence_numbers();
	test_duplicate_pairs();
	test_rows_6_2();
	if (failures == 0) {
		printf("all checks passed\n");
		return 0;
	}
	printf("%d check(s) failed\n", failures);
	return 1;
}
