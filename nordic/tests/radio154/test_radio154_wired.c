/*
 * Host test of the wired device's IEEE 802.15.4 binding layer, spec 1.0.0
 * (src/ntl/ntl_154_wired.c): the checks of §9.6 with their counters, the
 * exchange record (REQ-I-11), the frames of the eight types (§9.3, TC-41),
 * the largest payload (TC-42, TC-94: 65 535 octets on 802.15.4), the confirm
 * rows of §9.6, the sequence numbers (REQ-I-16), the refusal byte (§3.8), a
 * full exchange from the broadcast to the ACK frame and the fetch (REQ-M-53,
 * REQ-M-55, REQ-M-56), with the real cores and a fake air (air154.c).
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

static const uint8_t wired_addr[8] = { 0xa1, 0xa2, 0xa3, 0xa4,
				       0xa5, 0xa6, 0x00, 0x65 };

/* the first 16 octets of the broadcast of V2 (conformance.md §2.1): the wired
 * device ID 101, the time 1767225600 and the position of the demo (DEF-M-1).
 * The code that follows is the CMAC under K_bc, which this test does not
 * compute (fake_crypto.c). */
static const char *V2_BCAST_RECORD = "6500000000b955692800faff10a70200";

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

static bool hexeq(const uint8_t *p, size_t n, const char *h)
{
	uint8_t want[64];

	if (n > sizeof(want) || strlen(h) != 2u * n) {
		return false;
	}
	hexload(h, want, n);
	return memcmp(p, want, n) == 0;
}

static bool submit12(air154_t *a)
{
	size_t len = 0;
	const uint8_t *p = air154_push12(&len);

	return ntl_battery_submit(&a->b, p, len) == NTL_OK;
}

/* one request frame built by hand: the 1-octet message 0x01 (REQ-M-45).
 * Returns its length (25) or 0. */
static size_t request_frame(air154_t *a, const uint8_t src[8], uint8_t seq,
			    uint8_t *out)
{
	uint8_t msg[1] = { NTL_READ_REQUEST_OCTET };

	if (ntl_frame154_encode(NTL_FT_154_REQUEST, a->wired, src, AIR154_PAN,
				seq, msg, sizeof(msg), out, 127) != NTL_OK) {
		return 0;
	}
	return 25u;
}

/* a unicast frame of `ft` with a message of `len` octets, built by encoder
 * when it accepts the type, or by hand (the FCS is recomputed) */
static size_t raw_frame(air154_t *a, uint8_t ft, const uint8_t dst[8],
			const uint8_t src[8], uint8_t seq, const uint8_t *msg,
			size_t len, uint8_t *out)
{
	int rc = ntl_frame154_encode(ft, dst, src, AIR154_PAN, seq, msg, len,
				     out, 127);

	(void)a;

	if (rc == NTL_OK) {
		return 24u + len;
	}
	/* by hand: MHR of DEF-I-1, the type octet, the message */
	memset(out, 0, 24u + len);
	out[0] = 0x61;
	out[1] = 0xDC;
	out[2] = seq;
	out[3] = (uint8_t)(AIR154_PAN & 0xFFu);
	out[4] = (uint8_t)(AIR154_PAN >> 8);
	memcpy(out + 5, dst, 8);
	memcpy(out + 13, src, 8);
	out[21] = ft;
	if (len != 0) {
		memcpy(out + 22, msg, len);
	}
	/* MHR 21 || type 1 || message L || FCS 2 = 24 + L octets */
	ntl_frame154_fcs(out, 22u + len, out + 22u + len);
	return 24u + len;
}

/* the sequence numbers and the nonce message of the last full exchange */
static uint8_t g_w_nonce_seq;
static uint8_t g_w_ack_seq;
static uint8_t g_b_req_seq;
static uint8_t g_b_data_seq;
static uint16_t g_ack_number;
static uint8_t g_nonce[21];
static uint8_t g_data[48];
static size_t g_data_len;

/* Drives the exchange from the broadcast to the wired device's ACK frame.
 * Returns true when the wired device sent the ACK to a 12-octet push. */
static bool full_exchange(air154_t *a, uint8_t payload[24], bool ack_ok)
{
	if (!submit12(a)) {
		return false;
	}
	if (!air154_make_payload(a, payload)) {
		return false;
	}
	air154_broadcast(a, payload, true);
	/* the broadcast to the battery */
	if (air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) !=
	    NTL_154_OK) {
		return false;
	}
	if (a->b_n != 1 || a->b_ft[0] != NTL_FT_154_REQUEST ||
	    a->b_len[0] != 25) {
		return false;
	}
	g_b_req_seq = a->b_frames[0][2];
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	/* the request to the wired device: the nonce message, 45 octets */
	if (air154_battery_to_wired(a, 0) != NTL_154_OK) {
		return false;
	}
	if (a->w_n != 1 || a->w_ft[0] != NTL_FT_154_NONCE_MESSAGE ||
	    a->w_len[0] != 45) {
		return false;
	}
	g_w_nonce_seq = a->w_frames[0][2];
	memcpy(g_nonce, a->w_frames[0] + 22, sizeof(g_nonce));
	air154_wired_confirm(a, 0, true);
	/* the nonce message to the battery: the data message, 36 + 12 */
	if (air154_wired_to_battery(a, 0, -41) != NTL_154_OK) {
		return false;
	}
	if (ntl_battery_state(&a->b) != NTL_BATTERY_SENDING) {
		return false;
	}
	if (a->b_n != 1 || a->b_ft[0] != NTL_FT_154_DATA_PIECE ||
	    a->b_len[0] != 24u + NTL_DATA_OVERHEAD + 12u) {
		return false;
	}
	g_b_data_seq = a->b_frames[0][2];
	g_data_len = a->b_len[0] - 24u;
	memcpy(g_data, a->b_frames[0] + 22, g_data_len);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	/* the data piece to the wired device: the ACK, 42 octets */
	if (air154_battery_to_wired(a, 0) != NTL_154_OK) {
		return false;
	}
	if (a->w_n != 1 || a->w_ft[0] != NTL_FT_154_ACK || a->w_len[0] != 42) {
		return false;
	}
	g_w_ack_seq = a->w_frames[0][2];
	g_ack_number = (uint16_t)(a->w_frames[0][22] |
				  ((uint16_t)a->w_frames[0][23] << 8));
	if (!a->w_delivered || a->w_delivered_len != 12 ||
	    a->w_sender != 202u || a->w_regver != 5u) {
		return false;
	}
	air154_wired_confirm(a, 0, ack_ok);
	/* the ACK frame to the battery */
	if (air154_wired_to_battery(a, 0, -42) != NTL_154_OK) {
		return false;
	}
	return true;
}

static void test_full_exchange(void)
{
	air154_t *a = air154_init(0x10, 0x20);
	uint8_t payload[24];

	CHECK(full_exchange(a, payload, true), "full exchange to the ACK");
	CHECK(air154_wev(a, "OPENED") >= 0, "exchange opened event");
	CHECK(air154_wev_sub(a, "NONCE_ISSUED ") >= 0,
	      "NONCE_ISSUED: the challenge of the exchange");
	CHECK(air154_wev_sub(a, " 101") >= 0,
	      "NONCE_ISSUED: the 1.0.0 event carries the wired device ID, no epoch");
	CHECK(air154_wev(a, "DELIVERED 202 12") >= 0, "DELIVERED event");
	CHECK(air154_wev(a, "CLOSED ACK") >= 0, "exchange closed ACK");
	CHECK(air154_bev(a, "OUTCOME OK") >= 0, "battery outcome OK");
	CHECK(a->wb.c.refused == 0u && a->wb.c.duplicate == 0u &&
	      a->wb.c.wrong_direction == 0u && a->wb.c.other_address == 0u &&
	      a->wb.c.no_exchange == 0u && a->wb.c.bad_length == 0u &&
	      a->wb.c.unknown_type == 0u && a->wb.c.restart_delay == 0u,
	      "no drop counted in a clean exchange");
	CHECK(a->wb.rec.open == false && a->wb.rec.pair.has_pair == false,
	      "the record is closed and its pair forgotten");
	CHECK(a->w_restart_ms == 2000u, "broadcast restart after the delay");
	CHECK(a->w_timer_ms[NTL_WTIMER_SETUP] == 30000u &&
	      a->w_timer_ms[NTL_WTIMER_IDLE] == 10000u &&
	      a->w_timer_starts[NTL_WTIMER_SETUP] == 1u &&
	      a->w_timer_cancels[NTL_WTIMER_SETUP] == 1u,
	      "setup 30000 ms (cancelled by the read) and idle 10000 ms");
	/* REQ-I-16: the sequence numbers: 0x10 broadcast, 0x11 nonce message,
	 * 0x12 ACK; the battery 0x20 request, 0x21 data piece */
	CHECK(g_w_nonce_seq == 0x11u, "wired sequence number of the nonce message");
	CHECK(g_w_ack_seq == 0x12u, "wired sequence number of the ACK");
	CHECK(g_b_req_seq == 0x20u, "battery sequence number of the request");
	CHECK(g_b_data_seq == 0x21u, "battery sequence number of the data piece");
	CHECK(a->wb.seq == 0x13u && a->bb.seq == 0x22u,
	      "both sequence counters moved on by one per frame sent");
	/* DEF-M-2: the nonce message: version 0x01, u32be(wiredId) 101, W(8),
	 * code(8) = 21 octets (TC-68 on this binding) */
	CHECK(g_nonce[0] == 0x01u, "nonce message: the protocol version 0x01");
	CHECK(g_nonce[1] == 0x00u && g_nonce[2] == 0x00u &&
	      g_nonce[3] == 0x00u && g_nonce[4] == 0x65u,
	      "nonce message: the wired device ID 101, big-endian");
	{
		uint8_t nz = 0;

		for (int i = 5; i < 13; i++) {
			nz |= g_nonce[i];
		}
		CHECK(nz != 0u, "nonce message: W at offsets 5..12 is not zero");
		/* the code of offsets 13..20 is the CMAC under the broadcast key
		 * (fake_crypto.c here): a nonce message of 21 octets with the
		 * W of the NONCE_ISSUED event */
		CHECK(air154_wev_sub(a, "NONCE_ISSUED ") >= 0,
		      "the nonce message was issued with a W");
	}
	/* DEF-M-4: the data message: batteryId 202, registry version 5 the
	 * battery device's, length 12 at offset 18 */
	CHECK(g_data[0] == 0xcau && g_data[1] == 0x00u && g_data[2] == 0x00u &&
	      g_data[3] == 0x00u && g_data[4] == 0x05u && g_data[5] == 0x00u,
	      "data message: batteryId 202 and registry version 5");
	CHECK(g_data[18] == 12u && g_data[19] == 0x00u,
	      "data message: the length 12 at offset 18");
	CHECK(a->w_delivered && a->w_sender == 202u, "the push was delivered");
	/* DEF-M-5: the ACK: message number 0 (nothing offered) */
	CHECK(g_ack_number == 0u,
	      "the ACK's message number is 0: nothing was offered");
}

/* §9.6: one drop per check, with its counter; nothing is sent, the state
 * does not change */
static void test_checks_of_9_6(void)
{
	air154_t *a;
	uint8_t payload[24];
	uint8_t frame[127];
	uint8_t msg[64];
	size_t len;
	ntl_154_drop_t n;

	a = air154_init(0x01, 0x40);
	CHECK(air154_make_payload(a, payload), "the broadcast payload");

	/* 3: an MSDU of 1 octet (the frame-type octet alone): MHR 21 || 0x83
	 * || FCS */
	len = ntl_frame154_encode(NTL_FT_154_REQUEST, a->wired, a->other,
				  AIR154_PAN, 0x30, NULL, 0, frame,
				  sizeof(frame)) == NTL_OK
		      ? 24u
		      : 0u;
	CHECK(len == 24u, "a frame of 1 MSDU octet is built");
	n = air154_wired_frame(a, frame, len);
	CHECK(n == NTL_154_DROP_BAD_LENGTH && a->wb.c.bad_length == 1u,
	      "check 3: bad_length");

	/* 4: the frame types the wired device does not receive: 0x82, 0x85,
	 * 0x86, 0x88 are wrong_direction (the amendment of §9.6 check 4: the
	 * wired device receives 0x83, 0x84 and 0x87); any other value is
	 * unknown_type */
	{
		static const uint8_t wrong[] = { NTL_FT_154_NONCE_MESSAGE,
						 NTL_FT_154_ACK,
						 NTL_FT_154_FETCHED_PIECE,
						 NTL_FT_154_REFUSAL };
		uint8_t m2[2] = { 0x01, 0x02 };
		uint32_t c0 = a->wb.c.wrong_direction;

		for (size_t i = 0; i < sizeof(wrong); i++) {
			uint8_t f[64];
			size_t fl = raw_frame(a, wrong[i], a->wired, a->other,
					      0x40, m2, sizeof(m2), f);

			n = air154_wired_frame(a, f, fl);
			CHECK(n == NTL_154_DROP_WRONG_DIRECTION,
			      "check 4: wrong_direction");
		}
		CHECK(a->wb.c.wrong_direction == c0 + 4u,
		      "check 4: four frames of the other role counted");
	}
	{
		uint8_t m2[2] = { 0x01, 0x02 };
		size_t fl = raw_frame(a, 0x89u, a->wired, a->other, 0x41, m2,
				      sizeof(m2), frame);

		n = air154_wired_frame(a, frame, fl);
		CHECK(n == NTL_154_DROP_UNKNOWN_TYPE &&
		      a->wb.c.unknown_type == 1u,
		      "check 4: 0x89 is unknown_type");
	}

	/* 6: a last ACK (0x87) with no record: no_exchange, no record, no
	 * frame (ieee802154.md §9.6 check 6, §9.5; the three kinds the wired
	 * device receives are 0x83, 0x84 and 0x87) */
	{
		uint8_t lastack[16];

		memset(lastack, 0, sizeof(lastack));
		len = raw_frame(a, NTL_FT_154_ACK8, a->wired, a->battery, 0x43,
				lastack, sizeof(lastack), frame);
		n = air154_wired_frame(a, frame, len);
		CHECK(n == NTL_154_DROP_NO_EXCHANGE &&
		      a->wb.c.no_exchange == 1u,
		      "check 6: a last ACK with no record is no_exchange");
		CHECK(a->w_n == 0 && a->wb.rec.open == false &&
		      ntl_wired_state(&a->w) == NTL_WIRED_BROADCASTING,
		      "the last ACK opens no record");
	}

	/* 6: a data piece (0x84) with no record: no_exchange, no frame, no
	 * record (TC-43, TC-50) */
	memset(msg, 0x11, sizeof(msg));
	len = raw_frame(a, NTL_FT_154_DATA_PIECE, a->wired, a->battery, 0x42,
			msg, 32, frame);
	n = air154_wired_frame(a, frame, len);
	CHECK(n == NTL_154_DROP_NO_EXCHANGE && a->wb.c.no_exchange == 2u,
	      "check 6: a data piece with no record is no_exchange");
	CHECK(a->w_n == 0 && a->wb.rec.open == false &&
	      ntl_wired_state(&a->w) == NTL_WIRED_BROADCASTING,
	      "no frame sent, no record opened");

	/* the record opens with an acceptable request from the other address
	 * (REQ-I-11): the record, ExchangeOpened, no broadcast, the setup
	 * timer, the nonce message only */
	len = request_frame(a, a->other, 0x60, frame);
	n = air154_wired_frame(a, frame, len);
	CHECK(n == NTL_154_OK && a->wb.rec.open &&
	      memcmp(a->wb.rec.peer, a->other, 8) == 0,
	      "the acceptable request opens the record");
	CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_NONCE_MESSAGE &&
	      a->w_len[0] == 45,
	      "the answer is the nonce message only (REQ-I-13)");
	CHECK(ntl_wired_state(&a->w) == NTL_WIRED_NONCE_ISSUED,
	      "EXCHANGE_OPEN -> NONCE_ISSUED");
	CHECK(!ntl_154_wired_broadcasting(&a->wb),
	      "broadcasting stopped when the record opened");

	/* 5: a duplicate of the same frame: duplicate (the pair of the last
	 * frame accepted from the peer) */
	n = air154_wired_frame(a, frame, len);
	CHECK(n == NTL_154_DROP_DUPLICATE && a->wb.c.duplicate == 1u,
	      "check 5: duplicate");

	/* a second request from the peer in NONCE_ISSUED: Refuse(NOT_NOW), no
	 * frame, the W unchanged (REQ-N-13, TC-44, TC-101) */
	{
		uint8_t f2[64];
		size_t l2 = request_frame(a, a->other, 0x61, f2);

		n = air154_wired_frame(a, f2, l2);
		CHECK(n == NTL_154_OK && a->w_n == 0,
		      "a second request in NONCE_ISSUED sends no frame");
		CHECK(a->wb.c.refused == 1u &&
		      air154_wev(a, "REFUSED NOT_NOW 1") >= 0,
		      "the second request is refused NOT_NOW, counted");
		CHECK(a->wb.rec.pair.seq == 0x61u &&
		      ntl_wired_state(&a->w) == NTL_WIRED_NONCE_ISSUED,
		      "the W is unchanged, the state NONCE_ISSUED");
	}

	/* 6: a request from another address while a record is open */
	{
		uint8_t f3[64];
		size_t l3 = request_frame(a, a->battery, 0x62, f3);

		n = air154_wired_frame(a, f3, l3);
		CHECK(n == NTL_154_DROP_OTHER_ADDRESS &&
		      a->wb.c.other_address == 1u,
		      "check 6: other_address");
		CHECK(memcmp(a->wb.rec.peer, a->other, 8) == 0 &&
		      a->wb.rec.open && a->w_n == 0,
		      "the record is unchanged, nothing sent");
	}

	/* the idle timer closes the record and forgets the pair; the broadcast
	 * restarts after the delay (REQ-I-11) */
	a->w_n = 0;
	air154_wired_timer(a, NTL_WTIMER_IDLE);
	CHECK(a->wb.rec.open == false && a->wb.rec.pair.has_pair == false,
	      "the idle timer closes the record and forgets the pair");
	CHECK(air154_wev(a, "CLOSED IDLE") >= 0, "closed IDLE event");
	CHECK(a->w_restart_ms == 2000u && a->wb.rec.restart_delay,
	      "broadcast restarts after 2000 ms");
	CHECK(ntl_wired_state(&a->w) == NTL_WIRED_BROADCASTING &&
	      !ntl_154_wired_broadcasting(&a->wb),
	      "BROADCASTING, no broadcast during the restart delay");

	/* 6: a request during the restart delay: restart_delay (TC-43, TC-50) */
	{
		uint8_t f4[64];
		size_t l4 = request_frame(a, a->battery, 0x63, f4);

		n = air154_wired_frame(a, f4, l4);
		CHECK(n == NTL_154_DROP_RESTART_DELAY &&
		      a->wb.c.restart_delay == 1u && !a->wb.rec.open,
		      "check 6: restart_delay, no record opened");
	}

	/* the delay elapsed: a request with the sequence number of the closed
	 * record opens a new record (TC-49 (b): the pair was forgotten) */
	air154_broadcast_start(a);
	air154_wev_clear(a);
	{
		uint8_t f5[64];
		size_t l5 = request_frame(a, a->other, 0x60, f5);

		n = air154_wired_frame(a, f5, l5);
		CHECK(n == NTL_154_OK && a->wb.rec.open &&
		      a->wb.c.duplicate == 1u && a->w_n == 1,
		      "the forgotten pair is not a duplicate after the delay");
		CHECK(air154_wev(a, "CLOSED SETUP") < 0 &&
		      a->w_timer_cancels[NTL_WTIMER_SETUP] == 2u,
		      "the setup timer was cancelled by the read (REQ-S-3)");
	}
}

/* REQ-M-45: "a request of any other length or value is not a read: the wired
 * device drops it and counts it (ieee802154.md §9.6)". §9.6 check 4: "a 0x83 frame carries exactly the one octet
 * 0x01 (REQ-M-45) ... badLength for a 0x83 frame with any other content". A
 * first frame that is not a read must not open the record (TC-50). */
static void test_request_not_a_read(void)
{
	air154_t *a = air154_init(0x01, 0x50);
	uint8_t frame[64];
	uint8_t msg2[2] = { 0x01, 0x00 };
	size_t len;

	/* a request frame whose message is 2 octets: §9.6 check 4 says a 0x83
	 * frame carries exactly the one octet 0x01; any other content is
	 * `badLength`, counted, dropped at the binding before a record opens
	 * (REQ-M-45) */
	len = raw_frame(a, NTL_FT_154_REQUEST, a->wired, a->battery, 0x10,
			msg2, sizeof(msg2), frame);
	CHECK(air154_wired_frame(a, frame, len) == NTL_154_DROP_BAD_LENGTH,
	      "a request of 2 octets: badLength at the binding (REQ-M-45)");
	CHECK(a->wb.c.bad_length == 1u &&
	      a->wb.c.refused == 0u && a->wb.c.wrong_direction == 0u,
	      "a request of 2 octets is dropped and counted badLength");
	CHECK(a->wb.rec.open == false,
	      "a request of 2 octets is not a read: no record opens (REQ-M-45)");
	CHECK(a->w_n == 0, "a request of 2 octets draws no W, sends no frame");

	/* the same with the one-octet message 0x02 (not 0x01) */
	a = air154_init(0x01, 0x51);
	{
		uint8_t msg1[1] = { 0x02 };

		len = raw_frame(a, NTL_FT_154_REQUEST, a->wired, a->battery,
				0x11, msg1, sizeof(msg1), frame);
		CHECK(air154_wired_frame(a, frame, len) ==
			      NTL_154_DROP_BAD_LENGTH,
		      "a request with the value 0x02: badLength at the binding");
		CHECK(a->wb.c.bad_length == 1u && a->wb.rec.open == false &&
		      a->wb.rec.pair.has_pair == false,
		      "a request with the value 0x02 is not a read (REQ-M-45)");
		CHECK(a->w_n == 0 && a->wb.c.refused == 0u,
		      "no nonce message, nothing stored, nothing refused");
	}

	/* and a proper request afterwards opens the record */
	{
		uint8_t f2[64];
		size_t l2 = request_frame(a, a->battery, 0x12, f2);

		CHECK(air154_wired_frame(a, f2, l2) == NTL_154_OK &&
		      a->wb.rec.open && a->w_n == 1 &&
		      a->w_ft[0] == NTL_FT_154_NONCE_MESSAGE,
		      "the 1-octet 0x01 request opens the record and is answered");
	}
}

/* the confirm rows of §9.6: ackLost, frameLost, lateConfirm */
static void test_confirms(void)
{
	air154_t *a;
	uint8_t payload[24];
	uint8_t frame[127];

	/* (a) the ACK frame's confirm has no MAC acknowledgement: ackLost, the
	 * record is kept; a new data message is refused with byte 3 (the W is
	 * used up); the idle timer ends the record */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload),
	      "submit and payload");
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wev_clear(a);
	air154_wired_confirm(a, 0, false);
	CHECK(air154_wev(a, "ACK_LOST 1") >= 0 && a->wb.ack_lost == 1u,
	      "ACK_SENT: ackLost counted");
	CHECK(a->wb.rec.open && a->wb.rec.pair.has_pair,
	      "the record is kept after ackLost");
	CHECK(ntl_wired_state(&a->w) == NTL_WIRED_ACK_SENT,
	      "still ACK_SENT after ackLost");
	/* a new data message (new sequence number) of the peer: the W is
	 * used up, so the refusal byte 3 is sent (ACCEPTED row of ACK_SENT) */
	{
		uint8_t f[127];
		ntl_154_drop_t n;

		CHECK(ntl_frame154_encode(NTL_FT_154_DATA_PIECE, a->wired,
					  a->battery, AIR154_PAN, 0x70, g_data,
					  g_data_len, f, sizeof(f)) == NTL_OK,
		      "the new data frame");
		n = air154_wired_frame(a, f, 24u + g_data_len);

		CHECK(n == NTL_154_OK, "a new data message in ACK_SENT is delivered");
		CHECK(ntl_wired_state(&a->w) == NTL_WIRED_REJECTED,
		      "a data message after the ACK: the W is used up, REJECTED");
		CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_REFUSAL &&
		      a->w_len[0] == 25 && a->w_frames[0][22] == 0x03u,
		      "the refusal byte 3 is sent (0x88, 25 octets)");
	}
	/* the refusal byte's confirm: ExchangeClosed, restart after the delay */
	air154_wev_clear(a);
	air154_wired_confirm(a, 0, true);
	CHECK(air154_wev(a, "CLOSED REFUSAL") >= 0 && !a->wb.rec.open &&
	      a->wb.rec.pair.has_pair == false && a->w_restart_ms == 2000u,
	      "the refusal's confirm closes the record (REQ-I-11 (b))");

	a = air154_init(0x01, 0x10);
	CHECK(full_exchange(a, payload, false), "exchange with a lost ACK again");
	CHECK(a->wb.ack_lost == 1u && a->wb.rec.open,
	      "ackLost: the record is kept");
	air154_wev_clear(a);
	air154_wired_timer(a, NTL_WTIMER_IDLE);
	CHECK(!a->wb.rec.open && air154_wev(a, "CLOSED IDLE") >= 0,
	      "the idle timer ends the record after ackLost");

	/* (b) the nonce message's confirm is lost: frameLost, the exchange
	 * continues in NONCE_ISSUED */
	a = air154_init(0x01, 0x10);
	CHECK(submit12(a) && air154_make_payload(a, payload),
	      "submit and payload");
	air154_wev_clear(a);
	air154_broadcast(a, payload, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	CHECK(a->w_ft[0] == NTL_FT_154_NONCE_MESSAGE, "the nonce message");
	air154_wired_confirm(a, 0, false);
	CHECK(a->wb.frame_lost == 1u && air154_wev(a, "FRAME_LOST 1") >= 0,
	      "nonce message lost: frameLost");
	CHECK(ntl_wired_state(&a->w) == NTL_WIRED_NONCE_ISSUED,
	      "the exchange continues in NONCE_ISSUED");
	/* (c) a refusal byte's confirm lost: FRAME_LOST, the record kept */
	{
		uint8_t f[127];

		air154_wired_to_battery(a, 0, -40);
		g_data_len = a->b_len[0] - 24u;
		memcpy(g_data, a->b_frames[0] + 22, g_data_len);
		/* a data message of the exchange with a bad tag: the refusal
		 * byte 1 (REQ-M-21 step 4, §3.8) */
		ntl_frame154_encode(NTL_FT_154_DATA_PIECE, a->wired,
				    a->battery, AIR154_PAN, 0x71, g_data,
				    g_data_len, f, sizeof(f));
		f[22 + 20 + 11] ^= 0x01u;
		{
			uint8_t fcs[2];

			ntl_frame154_fcs(f, 24u + g_data_len - 2u, fcs);
			f[24u + g_data_len - 2u] = fcs[0];
			f[24u + g_data_len - 1u] = fcs[1];
		}
		CHECK(air154_wired_frame(a, f, 24u + g_data_len) ==
			      NTL_154_OK &&
		      ntl_wired_state(&a->w) == NTL_WIRED_REJECTED &&
		      a->w_n == 1 && a->w_ft[0] == NTL_FT_154_REFUSAL &&
		      a->w_frames[0][22] == 0x01u,
		      "a data message with a bad tag: the refusal byte 1");
		air154_wired_confirm(a, 0, false);
		CHECK(a->wb.frame_lost == 2u && a->wb.rec.open &&
		      ntl_wired_state(&a->w) == NTL_WIRED_REJECTED,
		      "the refusal's lost confirm is counted, the record kept");
		air154_wired_timer(a, NTL_WTIMER_IDLE);
		CHECK(!a->wb.rec.open, "the idle timer ends the record");
	}

	/* (d) a confirm that arrives after the state moved on: lateConfirm */
	a = air154_init(0x01, 0x10);
	CHECK(full_exchange(a, payload, true), "a full exchange");
	air154_wev_clear(a);
	air154_wired_confirm(a, 0, false);
	CHECK(a->wb.late_confirm == 1u && air154_wev(a, "LATE_CONFIRM") >= 0,
	      "a late confirm is counted (REQ-S-11)");

	/* the frames are the 1.0.0 frames */
	(void)frame;
}

/* the broadcast: one frame per period, sequence number + 1, a failure is
 * counted and no retry happens before the next period */
static void test_broadcast(void)
{
	air154_t *a = air154_init(0xFE, 0x10);
	uint8_t payload[24];

	CHECK(air154_make_payload(a, payload), "the broadcast payload");
	CHECK(hexeq(payload, 16, V2_BCAST_RECORD),
	      "the 16-octet record of V2: ID 101, the time, the E0 position");
	air154_broadcast(a, payload, true);
	CHECK(a->w_len[0] == 42u && a->w_ft[0] == NTL_FT_154_BROADCAST,
	      "the broadcast frame is 42 octets, type 0x81");
	CHECK(a->w_frames[0][0] == 0x41u && a->w_frames[0][1] == 0xD8u &&
	      a->w_frames[0][15] == 0x81u,
	      "DEF-I-1: 41 D8, the type octet at 15");
	CHECK(a->w_frames[0][5] == 0xFFu && a->w_frames[0][6] == 0xFFu &&
	      memcmp(a->w_frames[0] + 7, wired_addr, 8) == 0,
	      "destination FF FF, source the wired device's address");
	CHECK(memcmp(a->w_frames[0] + 16, payload, 24) == 0,
	      "the 24-octet message follows the type octet");
	CHECK(a->w_frames[0][2] == 0xFEu, "the first sequence number is the draw");
	air154_broadcast(a, payload, true);
	CHECK(a->w_frames[0][2] == 0xFFu, "sequence number + 1");
	air154_broadcast(a, payload, true);
	CHECK(a->w_frames[0][2] == 0x00u, "the sequence number wraps 255 -> 0");
	air154_broadcast_start(a);
	CHECK(ntl_154_wired_broadcasting(&a->wb), "broadcasting again");
	air154_broadcast(a, payload, false);
	CHECK(a->wb.bcast_failed == 1u, "a broadcast failure is counted");
	CHECK(a->wb.rec.restart_delay == false && a->w_restart_starts == 0u,
	      "no restart delay for a failed broadcast");
}

/* the wired device stops broadcasting when the record opens and resumes
 * after the delay (REQ-I-11); the first read cancels the setup timer and
 * starts the idle timer (REQ-S-3) */
static void test_broadcast_state(void)
{
	air154_t *a = air154_init(0x01, 0x10);
	uint8_t frame[127];
	size_t len;

	CHECK(ntl_154_wired_broadcasting(&a->wb), "broadcasting at start");
	len = request_frame(a, a->battery, 0x30, frame);
	CHECK(air154_wired_frame(a, frame, len) == NTL_154_OK, "the request");
	CHECK(!ntl_154_wired_broadcasting(&a->wb),
	      "broadcasting stopped when the record opened");
	CHECK(a->w_timer_starts[NTL_WTIMER_SETUP] == 1u &&
	      a->w_timer_ms[NTL_WTIMER_SETUP] == 30000u &&
	      a->w_timer_cancels[NTL_WTIMER_SETUP] == 1u,
	      "the setup timer 30000 ms was started and cancelled by the read");
	CHECK(a->w_timer_ms[NTL_WTIMER_IDLE] == 10000u,
	      "the idle timer 10000 ms runs from the first operation");
	air154_wired_timer(a, NTL_WTIMER_IDLE);
	CHECK(air154_wev(a, "CLOSED IDLE") >= 0,
	      "the idle timer closes the record");
	CHECK(a->wb.rec.restart_delay, "the restart delay runs");
	CHECK(!ntl_154_wired_broadcasting(&a->wb),
	      "no broadcast during the restart delay");
	air154_broadcast_start(a);
	CHECK(ntl_154_wired_broadcasting(&a->wb) &&
	      a->wb.rec.restart_delay == false,
	      "broadcasting after the delay");
}

/* TC-41: the frame of each of the eight frame types: layout, offsets, length
 * (ieee802154.md §9.2, §9.3) */
static void test_frames(void)
{
	static const struct {
		uint8_t ft;
		size_t msg_len;
		size_t frame_len;
	} rows[] = {
		{ NTL_FT_154_NONCE_MESSAGE, 21, 45 },
		{ NTL_FT_154_REQUEST, 1, 25 },
		{ NTL_FT_154_DATA_PIECE, 103, 127 },
		{ NTL_FT_154_ACK, 18, 42 },
		{ NTL_FT_154_FETCHED_PIECE, 103, 127 },
		{ NTL_FT_154_ACK8, 16, 40 },
		{ NTL_FT_154_REFUSAL, 1, 25 },
	};
	uint8_t msg[110];
	uint8_t frame[160];
	ntl_frame154_frame_t f;
	struct ntl_binding b = ntl_frame154_binding();

	CHECK(ntl_frame154_crc16((const uint8_t *)"123456789", 9) == 0x2189u,
	      "REQ-I-7: the CRC-16/KERMIT check value");
	CHECK(b.max_piece == 103u && b.pulled == false,
	      "REQ-I-9, REQ-I-13: the largest piece 103, a pushed binding");
	CHECK(ntl_frame154_encode(NTL_FT_154_DATA_PIECE, wired_addr, wired_addr,
				  AIR154_PAN, 1, msg, 104, frame,
				  sizeof(frame)) == NTL_ERR_LENGTH,
	      "a piece of 104 octets is refused");
	CHECK(ntl_frame154_encode(NTL_FT_154_BROADCAST, wired_addr, wired_addr,
				  AIR154_PAN, 1, msg, 1, frame,
				  sizeof(frame)) == NTL_ERR_FORMAT,
	      "0x81 is not a unicast frame type");
	CHECK(ntl_frame154_encode(0x89u, wired_addr, wired_addr, AIR154_PAN, 1,
				  msg, 1, frame, sizeof(frame)) == NTL_ERR_FORMAT,
	      "0x89 is no frame-type octet of DEF-I-2");
	CHECK(ntl_frame154_decode(frame, 2, &f) != NTL_OK,
	      "a frame of two octets does not decode");

	for (size_t i = 0; i < sizeof(msg); i++) {
		msg[i] = (uint8_t)i;
	}
	for (size_t r = 0; r < sizeof(rows) / sizeof(rows[0]); r++) {
		ntl_frame154_frame_t d;
		size_t fl = 24u + rows[r].msg_len;

		memset(frame, 0, sizeof(frame));
		CHECK(ntl_frame154_encode(rows[r].ft, wired_addr, wired_addr,
					  AIR154_PAN, 0x77, msg,
					  rows[r].msg_len, frame,
					  sizeof(frame)) == NTL_OK,
		      "encode of the frame type");
		CHECK(rows[r].frame_len == fl && fl <= NTL_154_MAX_PSDU,
		      "the frame length of §9.3");
		CHECK(frame[0] == 0x61u && frame[1] == 0xDCu &&
		      frame[2] == 0x77u && frame[3] == 0x54u &&
		      frame[4] == 0x4Eu &&
		      memcmp(frame + 5, wired_addr, 8) == 0 &&
		      memcmp(frame + 13, wired_addr, 8) == 0 &&
		      frame[21] == rows[r].ft,
		      "DEF-I-1: 61 DC, seq, PAN, dst, src, type octet at 21");
		CHECK(ntl_frame154_crc16(frame, fl) == 0u,
		      "REQ-I-7: the CRC of a frame with its FCS is zero");
		CHECK(ntl_frame154_decode(frame, fl, &d) == NTL_OK && d.fcs_ok &&
		      !d.broadcast && d.dst_len == 8u && d.seq == 0x77u &&
		      d.pan_id == AIR154_PAN &&
		      d.frame_type == rows[r].ft &&
		      d.msg_len == rows[r].msg_len &&
		      memcmp(d.msg, msg, rows[r].msg_len) == 0,
		      "decode of the frame");
	}
	/* the broadcast frame: 15-octet MHR, the type octet at 15 */
	CHECK(ntl_frame154_encode_broadcast(wired_addr, AIR154_PAN, 0x42, msg,
					    frame, sizeof(frame)) == NTL_OK,
	      "encode of the broadcast frame");
	CHECK(ntl_frame154_decode(frame, 42, &f) == NTL_OK && f.fcs_ok &&
	      f.broadcast && f.dst_len == 2u && f.dst[0] == 0xFFu &&
	      f.dst[1] == 0xFFu && f.seq == 0x42u &&
	      f.frame_type == NTL_FT_154_BROADCAST && f.msg_len == 24u &&
	      memcmp(f.src, wired_addr, 8) == 0 &&
	      memcmp(f.msg, msg, 24) == 0,
	      "DEF-I-1: the broadcast frame");
	/* a changed octet: the FCS check fails (the radio drops it, REQ-I-7) */
	frame[20] ^= 0x01u;
	CHECK(ntl_frame154_decode(frame, 42, &f) == NTL_OK && !f.fcs_ok,
	      "a changed octet: fcs_ok false");
}

/* a data message, truncated: the pieces of a message are cut at 103 octets */
static void test_pieces(void)
{
	uint8_t msg[NTL_DATA_OVERHEAD + 300];
	size_t n = sizeof(msg);

	CHECK(ntl_pieces_count(n, 103) == 4u, "a message of 336 octets: 4 pieces");
	CHECK(ntl_pieces_count(103, 103) == 1u && ntl_pieces_count(104, 103) == 2u,
	      "the piece count at the boundary 103/104");
	{
		size_t off = 0, len = 0;

		CHECK(ntl_piece_at(n, 103, 3, &off, &len) == NTL_OK &&
		      off == 309u && len == 27u,
		      "the last piece: offset 309, 27 octets");
	}
	(void)msg;
}

/* TC-42 and the 802.15.4 half of TC-94 (REQ-M-42, REQ-M-46, REQ-M-55):
 * 65 535 octets in both directions, in pieces of 103. The data message is
 * 36 + 65 535 = 65 571 octets = 637 pieces of 103 (the last 63); the fetched
 * data 30 + 65 535 = 65 565 octets = 637 pieces (the last 57). */
static uint8_t g_big[NTL_MAX_PAYLOAD];
static uint8_t g_offered[NTL_MAX_PAYLOAD];
static uint8_t g_bigoversize[NTL_MAX_PAYLOAD + 1];

static void fill_pattern(uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		p[i] = (uint8_t)((i * 7u + 3u) & 0xFFu);
	}
}

/* one step of the push from the broadcast to the wired device's ACK. The
 * battery sends its data message in pieces; every piece is delivered to the
 * wired device and confirmed on the battery. Returns the number of pieces
 * (0 on a failed flow). */
static int push_in_pieces(air154_t *a, size_t payload_len, uint8_t *payload)
{
	uint8_t bcast[24];
	int pieces = 0;

	if (ntl_battery_submit(&a->b, payload, payload_len) != NTL_OK) {
		return 0;
	}
	if (!air154_make_payload(a, bcast)) {
		return 0;
	}
	air154_broadcast(a, bcast, true);
	if (air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40) !=
	    NTL_154_OK) {
		return 0;
	}
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	if (air154_battery_to_wired(a, 0) != NTL_154_OK) {
		return 0;
	}
	air154_wired_confirm(a, 0, true);
	if (air154_wired_to_battery(a, 0, -41) != NTL_154_OK) {
		return 0;
	}
	if (a->b_n != 1 || a->b_ft[0] != NTL_FT_154_DATA_PIECE) {
		return 0;
	}
	/* the first piece: its length field is the payload length */
	if (a->b_len[0] > 24u + NTL_DATA_OVERHEAD) {
		if (a->b_frames[0][22 + 18] != (uint8_t)(payload_len & 0xFFu) ||
		    a->b_frames[0][22 + 19] !=
			    (uint8_t)((payload_len >> 8) & 0xFFu)) {
			return 0;
		}
	}
	for (;;) {
		pieces++;
		if (air154_battery_to_wired(a, 0) != NTL_154_OK) {
			return 0;
		}
		if (a->w_n != 0) {
			break; /* the ACK: the last piece was complete */
		}
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		if (a->b_n != 1 ||
		    a->b_ft[0] != NTL_FT_154_DATA_PIECE) {
			return 0;
		}
	}
	if (a->w_ft[0] != NTL_FT_154_ACK) {
		return 0;
	}
	return pieces;
}

static void test_largest_payload(void)
{
	air154_t *a;
	int pieces;

	fill_pattern(g_big, sizeof(g_big));
	memset(g_offered, 0x5A, sizeof(g_offered));

	a = air154_init(0x10, 0x20);
	CHECK(ntl_battery_submit(&a->b, g_bigoversize,
				 NTL_MAX_PAYLOAD + 1) == NTL_ERR_LENGTH &&
	      !a->b.pending,
	      "a submit of 65 536 octets is refused: NTL_ERR_LENGTH");
	CHECK(ntl_pieces_count(NTL_DATA_OVERHEAD + NTL_MAX_PAYLOAD, 103) == 637u,
	      "the data message of 65 571 octets: 637 pieces of 103");
	CHECK(ntl_pieces_count(NTL_FETCH_OVERHEAD + NTL_MAX_PAYLOAD, 103) ==
		      637u,
	      "the fetched message of 65 565 octets: 637 pieces");
	{
		size_t off = 0, len = 0;

		CHECK(ntl_piece_at(NTL_DATA_OVERHEAD + NTL_MAX_PAYLOAD, 103,
				   636, &off, &len) == NTL_OK &&
		      off == 65508u && len == 63u,
		      "the last piece of the data message: offset 65 508, 63 octets");
		CHECK(ntl_piece_at(NTL_FETCH_OVERHEAD + NTL_MAX_PAYLOAD, 103,
				   636, &off, &len) == NTL_OK &&
		      off == 65508u && len == 57u,
		      "the last piece of the fetched message: 57 octets");
	}

	pieces = push_in_pieces(a, sizeof(g_big), g_big);
	CHECK(pieces == 637, "the push of 65 535 octets: 637 pieces");
	CHECK(a->w_delivered && a->w_delivered_len == 65535u &&
	      a->w_sender == 202u && a->w_regver == 5u,
	      "the wired device delivered 65 535 octets from 202");
	CHECK(a->wb.c.bad_length == 0u && a->wb.c.duplicate == 0u &&
	      a->wb.c.refused == 0u,
	      "no drop in the push of 65 535 octets");
	air154_wired_confirm(a, 0, true);
	CHECK(air154_wev(a, "CLOSED ACK") >= 0, "the ACK closes the record");
	CHECK(air154_wired_to_battery(a, 0, -42) == NTL_154_OK &&
	      air154_bev(a, "OUTCOME OK") >= 0,
	      "the battery's outcome is OK after 637 pieces");

	/* the fetch of 65 535 octets: the offer, the ACK carries 7, one request,
	 * 637 pieces of type 0x86, then the last ACK (16 octets) */
	a = air154_init(0x10, 0x20);
	CHECK(air154_offer(a, 202u, 7u, g_offered, sizeof(g_offered)) == NTL_OK,
	      "the offer of 65 535 octets");
	{
		uint8_t bcast[24];
		int fp = 0;
		int requests = 0;
		int stopped = 0;
		uint8_t firstlen[2];
		size_t last_frame = 0;

		CHECK(ntl_battery_submit(&a->b,
					 air154_push12(NULL), 12) == NTL_OK &&
		      air154_make_payload(a, bcast),
		      "submit and payload");
		air154_broadcast(a, bcast, true);
		air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_ACK &&
		      a->w_len[0] == 42,
		      "the ACK of the push");
		{
			uint16_t num = (uint16_t)(a->w_frames[0][22] |
						  ((uint16_t)a->w_frames[0][23]
						   << 8));

			CHECK(num == 7u, "the ACK carries the message number 7");
		}
		air154_wired_confirm(a, 0, true);
		CHECK(a->wb.rec.open && a->wb.rec.pair.has_pair,
		      "the ACK's confirm does not close: a fetch is pending");
		air154_wired_to_battery(a, 0, -42);
		CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_REQUEST &&
		      ntl_battery_state(&a->b) == NTL_BATTERY_READ_FETCH,
		      "the battery is in READ_FETCH and sends its request");
		requests++;
		CHECK(air154_battery_to_wired(a, 0) == NTL_154_OK,
		      "the request to the wired device");
		CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_FETCHED_PIECE &&
		      a->w_len[0] == 127u,
		      "the first fetched-data piece: 127 octets (103 of message)");
		firstlen[0] = a->w_frames[0][22 + 12];
		firstlen[1] = a->w_frames[0][22 + 13];
		CHECK(firstlen[0] == 0xFFu && firstlen[1] == 0xFFu,
		      "the length field of the fetched message is ffff");
		for (;;) {
			int r;

			fp++;
			last_frame = a->w_len[0];
			r = air154_wired_to_battery(a, 0, -41);
			if (r != NTL_154_OK) {
				stopped = r;
				break;
			}
			if (a->b_n != 0) {
				break; /* the battery's last ACK */
			}
			air154_wired_confirm(a, 0, true);
			if (a->w_n != 1 ||
			    a->w_ft[0] != NTL_FT_154_FETCHED_PIECE) {
				stopped = 0xffff;
				break;
			}
		}
		CHECK(fp == 637,
		      "the fetch of 65 535 octets: 637 pieces");
		CHECK(stopped == 0,
		      "no fetched piece is dropped (the wired's sequence number wraps to the broadcast's at piece 254: duplicate)");
		if (fp == 637 && stopped == 0) {
			CHECK(last_frame == 24u + 57u,
			      "the last fetched piece: 57 octets");
			CHECK(requests == 1,
			      "one request for all the pieces (REQ-I-13)");
			CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_ACK8 &&
			      a->b_len[0] == 40u,
			      "the battery's last ACK: 0x87, 40 octets");
			CHECK(a->b_fetch_calls == 1 &&
			      a->b_fetch_outcome == NTL_OUTCOME_OK &&
			      a->b_fetch_number == 7u &&
			      a->b_fetch_len == 65535u,
			      "the fetched payload: (OK, 7, 65 535 octets)");
			CHECK(ntl_battery_state(&a->b) ==
				      NTL_BATTERY_COOLDOWN,
			      "the battery's exchange is done after the fetched data");
			air154_battery_to_wired(a, 0);
			CHECK(air154_wev(a, "DELIVERY 202 7 1") >= 0 &&
			      air154_wev(a, "CLOSED LAST_ACK") >= 0 &&
			      !a->wb.rec.open,
			      "the last ACK closes the record: (202, 7) delivered");
			CHECK(air154_bev(a, "OUTCOME OK") >= 0,
			      "the push outcome is OK after the fetch");
		}
	}
}

/* 1.0.0 on 802.15.4 (REQ-I-13, REQ-M-55, REQ-M-56): all the pieces after one
 * request; a request after "not ready"; a lost or a repeated piece */
static void test_fetch(void)
{
	air154_t *a = air154_init(0x10, 0x20);
	static uint8_t payload300[300];
	uint8_t bcast[24];

	fill_pattern(payload300, sizeof(payload300));

	/* (a) a fetched message of 300 octets: 330 octets = 4 pieces (103, 103,
	 * 103, 21), all after ONE request of the battery */
	CHECK(air154_offer(a, 202u, 7u, payload300, sizeof(payload300)) ==
		      NTL_OK,
	      "the offer of 300 octets");
	CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK &&
	      air154_make_payload(a, bcast),
	      "submit and payload");
	air154_broadcast(a, bcast, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -41);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -42);
	CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_REQUEST,
	      "the request for the fetched data");
	air154_battery_to_wired(a, 0);
	CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_FETCHED_PIECE &&
	      a->w_len[0] == 127u,
	      "the first piece");
	{
		uint8_t first[127];
		int pieces = 0;
		int requests = 0;

		memcpy(first, a->w_frames[0], 127);
		for (;;) {
			pieces++;
			if (air154_wired_to_battery(a, 0, -41) != NTL_154_OK) {
				break;
			}
			if (a->b_n != 0) {
				break; /* the last ACK */
			}
			/* the battery must not send a request per piece */
			if (a->b_n != 0) {
				requests++;
			}
			air154_wired_confirm(a, 0, true);
			if (a->w_n != 1 ||
			    a->w_ft[0] != NTL_FT_154_FETCHED_PIECE) {
				break;
			}
		}
		CHECK(pieces == 4, "330 octets: 4 pieces (103, 103, 103, 21)");
		CHECK(requests == 0, "no request per piece (REQ-I-13)");
		CHECK(first[2] == 0x13u, "the first fetched piece's sequence number");
		CHECK(a->b_fetch_calls == 1 && a->b_fetch_outcome == NTL_OUTCOME_OK &&
		      a->b_fetch_number == 7u && a->b_fetch_len == 300u,
		      "the fetched payload: (OK, 7, 300 octets)");
		CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_ACK8,
		      "the last ACK follows");
		air154_battery_to_wired(a, 0);
		CHECK(air154_wev(a, "DELIVERY 202 7 1") >= 0,
		      "the last ACK of the 300-octet fetch: delivered");
	}

	/* (b) "not ready" and then the payload: the offer of 0 octets announces
	 * the number (REQ-A-23), the ACK carries it, the first read gets a
	 * fetched-data message of length 0 (30 octets, REQ-M-54), the battery
	 * waits notReadyWaitMs and reads again (REQ-M-56); the wired device
	 * answers with a new N and the payload */
	{
		uint8_t n1[12];
		uint8_t n2[12];

		a = air154_init(0x10, 0x20);
		CHECK(air154_offer(a, 202u, 7u, NULL, 0) == NTL_OK,
		      "the announced offer: 0 octets, number 7");
		CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) ==
			      NTL_OK &&
		      air154_make_payload(a, bcast),
		      "submit and payload");
		air154_broadcast(a, bcast, true);
		air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -42);
		air154_battery_to_wired(a, 0);
		CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_FETCHED_PIECE &&
		      a->w_len[0] == 54u,
		      "the 'not ready': 30 octets of message, one piece");
		CHECK(a->w_frames[0][22 + 12] == 0x00u &&
		      a->w_frames[0][22 + 13] == 0x00u,
		      "the length field is 0");
		memcpy(n1, a->w_frames[0] + 22, 12);
		CHECK(air154_wired_to_battery(a, 0, -41) == NTL_154_OK,
		      "the 'not ready' frame to the battery");
		CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_READ_FETCH &&
		      a->b_n == 0 && !a->b.has_outcome,
		      "READ_FETCH, no outcome, no frame: the battery waits");
		CHECK(a->b_timer_ms[NTL_BTIMER_READ] == 2000u,
		      "the read timer 2000 ms: notReadyWaitMs");
		/* the offer now carries the payload; the wait timer fires: the
		 * battery reads again and gets the payload (a new N) */
		CHECK(air154_offer(a, 202u, 7u, payload300, 20) == NTL_OK,
		      "the payload of 20 octets for the number 7");
		air154_battery_timer(a, NTL_BTIMER_READ);
		CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_REQUEST &&
		      a->b_len[0] == 25u,
		      "the request after 'not ready'");
		air154_battery_to_wired(a, 0);
		CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_FETCHED_PIECE &&
		      a->w_len[0] == 24u + 30u + 20u,
		      "the fetched-data message with the payload: 50 octets");
		memcpy(n2, a->w_frames[0] + 22, 12);
		CHECK(memcmp(n1, n2, 12) != 0, "a new N for the second message");
		air154_wired_to_battery(a, 0, -41);
		CHECK(a->b_fetch_calls == 1 &&
		      a->b_fetch_outcome == NTL_OUTCOME_OK &&
		      a->b_fetch_len == 20u,
		      "the payload of 20 octets delivered on the second read");
		CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_ACK8,
		      "the last ACK");
		air154_battery_to_wired(a, 0);
		CHECK(air154_wev(a, "DELIVERY 202 7 1") >= 0,
		      "the last ACK verifies: delivered");
		/* after a message of length n >= 1 a further request is refused
		 * (REQ-M-57): not reachable from the battery (it is done); the
		 * wired device's REFUSED path is tested in test_checks_of_9_6 */
	}

	/* (c) "not ready" three times: notReadyMax = 2, the fetch handler gets
	 * NOT_READY and the push outcome stays OK (REQ-M-56, TC-85, TC-103) */
	{
		a = air154_init(0x10, 0x20);
		CHECK(air154_offer(a, 202u, 7u, NULL, 0) == NTL_OK,
		      "the announced offer again");
		CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) ==
			      NTL_OK &&
		      air154_make_payload(a, bcast),
		      "submit and payload");
		air154_broadcast(a, bcast, true);
		air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -42);
		{
			int reads = 0;

			air154_battery_to_wired(a, 0); /* the first request */
			reads++;
			air154_wired_to_battery(a, 0, -41); /* not ready 1 */
			air154_battery_timer(a, NTL_BTIMER_READ);
			air154_battery_to_wired(a, 0); /* the second request */
			reads++;
			air154_wired_to_battery(a, 0, -41); /* not ready 2 */
			air154_battery_timer(a, NTL_BTIMER_READ);
			air154_battery_to_wired(a, 0); /* the third request */
			reads++;
			air154_wired_to_battery(a, 0, -41); /* not ready 3 */
			CHECK(reads == 3, "three reads for notReadyMax 2");
			CHECK(a->b_fetch_calls == 1 &&
			      a->b_fetch_outcome == NTL_OUTCOME_NOT_READY &&
			      a->b_fetch_number == 7u && a->b_fetch_len == 0u,
			      "the fetch handler gets NOT_READY for 7");
			CHECK(air154_bev(a, "OUTCOME OK") >= 0,
			      "the push outcome stays OK");
			CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_COOLDOWN,
			      "the exchange is over");
		}
	}

	/* (d) a lost fetched piece: FETCH_LOST, and the battery's read timer
	 * gives on_fetch(TIMEOUT); the push outcome stays OK */
	{
		a = air154_init(0x10, 0x20);
		CHECK(air154_offer(a, 202u, 7u, payload300, 300) == NTL_OK,
		      "the offer of 300 octets again");
		CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) ==
			      NTL_OK &&
		      air154_make_payload(a, bcast),
		      "submit and payload");
		air154_broadcast(a, bcast, true);
		air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -42);
		air154_battery_to_wired(a, 0);
		CHECK(a->w_ft[0] == NTL_FT_154_FETCHED_PIECE, "the first piece");
		air154_wev_clear(a);
		air154_wired_confirm(a, 0, false);
		CHECK(a->wb.fetch_lost == 1u &&
		      air154_wev(a, "FETCH_LOST 1") >= 0 &&
		      a->w_n == 0,
		      "a lost fetched piece is counted, nothing is sent again");
		CHECK(ntl_wired_state(&a->w) == NTL_WIRED_FETCHING,
		      "the record stays in FETCHING (the idle timer ends it)");
		/* the battery got nothing after the request: its read timer */
		air154_battery_timer(a, NTL_BTIMER_READ);
		CHECK(a->b_fetch_calls == 1 &&
		      a->b_fetch_outcome == NTL_OUTCOME_TIMEOUT,
		      "the battery's read timer: on_fetch(TIMEOUT)");
		CHECK(air154_bev(a, "OUTCOME OK") >= 0,
		      "the push outcome stays OK after the lost piece");
	}

	/* (e) a fetched piece heard twice: the battery keeps the pair of the
	 * last frame accepted from the peer in the exchange (REQ-I-15,
	 * ieee802154.md §9.7 check 5), so the second copy is a duplicate:
	 * dropped, counted and taken once; the fetch goes on and completes */
	{
		uint8_t piece[127];
		size_t plen;

		a = air154_init(0x10, 0x20);
		CHECK(air154_offer(a, 202u, 7u, payload300, 300) == NTL_OK,
		      "the offer of 300 octets once more");
		CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) ==
			      NTL_OK &&
		      air154_make_payload(a, bcast),
		      "submit and payload");
		air154_broadcast(a, bcast, true);
		air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -42);
		air154_battery_to_wired(a, 0);
		memcpy(piece, a->w_frames[0], a->w_len[0]);
		plen = a->w_len[0];
		air154_wired_to_battery(a, 0, -41); /* the first copy */
		CHECK(a->b.fetch_recv == 103u && a->b.fetch_total == 330u,
		      "the first piece: 103 octets of 330");
		CHECK(air154_battery_frame(a, piece, plen, -41) ==
			      NTL_154_DROP_DUPLICATE &&
		      a->bb.c.duplicate == 1u && a->b.fetch_recv == 103u,
		      "a fetched piece heard twice: duplicate, taken once (REQ-I-15)");
		/* the pieces 2 (103..205), 3 (206..308) and 4 (309..329) */
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		CHECK(a->b.fetch_recv == 206u && a->b_fetch_calls == 0,
		      "piece 2: 206 octets of the 330");
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		CHECK(a->b.fetch_recv == 309u && a->b_fetch_calls == 0,
		      "piece 3: 309 octets of the 330");
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		CHECK(a->b_fetch_calls == 1 &&
		      a->b_fetch_outcome == NTL_OUTCOME_OK &&
		      a->b_fetch_number == 7u && a->b_fetch_len == 300u,
		      "the fetch completes after the duplicate: (OK, 7, 300 octets)");
		CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_ACK8,
		      "the last ACK follows");
		CHECK(air154_bev(a, "OUTCOME OK") >= 0,
		      "the push outcome stays OK");
	}

	/* (e2) a fetched-data frame of the open exchange with a new sequence
	 * number (not the pair of the last frame accepted): it is appended,
	 * and the octets then pass 30 + n, which is refused (REQ-M-48,
	 * REQ-M-55): PROTOCOL on the fetch handler, the push outcome OK */
	{
		uint8_t piece[127];
		uint8_t copy[127];
		size_t plen;

		a = air154_init(0x10, 0x20);
		CHECK(air154_offer(a, 202u, 7u, payload300, 300) == NTL_OK,
		      "the offer of 300 octets once more");
		CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) ==
			      NTL_OK &&
		      air154_make_payload(a, bcast),
		      "submit and payload");
		air154_broadcast(a, bcast, true);
		air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -42);
		air154_battery_to_wired(a, 0);
		memcpy(piece, a->w_frames[0], a->w_len[0]);
		plen = a->w_len[0];
		air154_wired_to_battery(a, 0, -41); /* the first piece */
		CHECK(a->b.fetch_recv == 103u, "the first piece: 103 octets");
		memcpy(copy, piece, plen);
		copy[2] = 0x70u; /* a sequence number of its own */
		ntl_frame154_fcs(copy, 22u + (plen - 24u),
				 copy + 22u + (plen - 24u));
		CHECK(air154_battery_frame(a, copy, plen, -41) == NTL_154_OK &&
		      a->b.fetch_recv == 206u,
		      "a fetched-data frame with a new sequence number: 206 octets");
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		CHECK(a->b.fetch_recv == 309u && a->b_fetch_calls == 0,
		      "piece 2: 309 octets of the 330");
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		CHECK(a->b_fetch_calls == 1 &&
		      a->b_fetch_outcome == NTL_OUTCOME_PROTOCOL,
		      "the octets past 30 + n: PROTOCOL (REQ-M-48, REQ-M-55)");
		CHECK(air154_bev(a, "OUTCOME OK") >= 0,
		      "the push outcome stays OK");
	}

	/* (f) a repeated data piece is a duplicate at the wired device (it
	 * keeps the pair of the last frame accepted from the peer, REQ-I-15):
	 * dropped and counted, nothing changes, the push goes on */
	{
		uint8_t piece[127];
		size_t plen;

		a = air154_init(0x10, 0x20);
		CHECK(ntl_battery_submit(&a->b, payload300, 200) == NTL_OK &&
		      air154_make_payload(a, bcast),
		      "a push of 200 octets");
		air154_broadcast(a, bcast, true);
		air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		air154_battery_to_wired(a, 0);
		air154_wired_confirm(a, 0, true);
		air154_wired_to_battery(a, 0, -41);
		CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_DATA_PIECE,
		      "piece 1 of the data message (103 octets)");
		memcpy(piece, a->b_frames[0], a->b_len[0]);
		plen = a->b_len[0];
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_DATA_PIECE,
		      "piece 2 after the confirm of piece 1");
		CHECK(air154_wired_frame(a, piece, plen) == NTL_154_OK &&
		      a->w.buf_len == 103u,
		      "piece 1 delivered: 103 octets");
		CHECK(air154_wired_frame(a, piece, plen) ==
			      NTL_154_DROP_DUPLICATE &&
		      a->wb.c.duplicate == 1u && a->w.buf_len == 103u,
		      "a repeated data piece: duplicate, nothing changes");
		CHECK(air154_battery_to_wired(a, 0) == NTL_154_OK &&
		      a->w.buf_len == 206u,
		      "piece 2: 206 octets");
		air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
		CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_DATA_PIECE &&
		      a->b_len[0] == 54u,
		      "piece 3: 30 octets (54 with the header and FCS)");
		CHECK(air154_battery_to_wired(a, 0) == NTL_154_OK &&
		      a->w_n == 1 && a->w_ft[0] == NTL_FT_154_ACK &&
		      a->w_delivered && a->w_delivered_len == 200u,
		      "the push completes after the repeated piece: ACK, 200 octets");
	}
}

/* REQ-M-62, REQ-M-63, DEF-16, REQ-A-23: the message number of the ACK is the
 * offered one (or 0), 1..65 534 for an application payload, 65 535 for the
 * registry update; the offer refuses 0, 65 535 and a payload above 65 535 */
static void test_offer_number(void)
{
	air154_t *a;
	uint8_t payload[24];
	static uint8_t p20[20];

	/* nothing offered: the ACK carries 0, no fetch */
	a = air154_init(0x10, 0x20);
	CHECK(full_exchange(a, payload, true), "the exchange with nothing offered");
	CHECK(g_ack_number == 0u && a->b_fetch_calls == 0 &&
	      air154_bev(a, "OUTCOME OK") >= 0,
	      "no offer: the ACK carries 0, the battery is done");
	CHECK(a->b_n == 0, "no request for the fetched data");

	/* 7: the ACK carries 7 and the battery reads (the request) */
	a = air154_init(0x10, 0x20);
	CHECK(air154_offer(a, 202u, 7u, p20, sizeof(p20)) == NTL_OK,
	      "the offer of number 7");
	CHECK(full_exchange(a, payload, true), "the exchange with the offer of 7");
	CHECK(g_ack_number == 7u, "the ACK carries 7");
	CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_REQUEST &&
	      ntl_battery_state(&a->b) == NTL_BATTERY_READ_FETCH,
	      "the battery sends the request for the fetched data");

	/* 65 534: the largest application message number */
	a = air154_init(0x10, 0x20);
	CHECK(air154_offer(a, 202u, 65534u, p20, sizeof(p20)) == NTL_OK,
	      "the offer of number 65 534");
	CHECK(full_exchange(a, payload, true), "the exchange with 65 534");
	CHECK(g_ack_number == 65534u, "the ACK carries 65 534");

	/* the offer refuses 0 and 65 535 as a number (DEF-16, REQ-A-23), and
	 * 65 536 octets; 4 battery devices at a time, the 5th refused */
	a = air154_init(0x10, 0x20);
	CHECK(air154_offer(a, 202u, 0u, p20, 1) == NTL_ERR_PARAM,
	      "the number 0 is refused by offer");
	CHECK(air154_offer(a, 202u, 65535u, p20, 1) == NTL_ERR_PARAM,
	      "the number 65 535 is refused by offer");
	CHECK(air154_offer(a, 202u, 1u, g_bigoversize,
			   NTL_MAX_PAYLOAD + 1) == NTL_ERR_PARAM,
	      "a payload of 65 536 octets is refused by offer");
	CHECK(air154_offer(a, 202u, 1u, p20, 1) == NTL_OK &&
	      air154_offer(a, 202u, 2u, p20, 1) == NTL_OK,
	      "a second offer for the same battery device replaces the first");
	CHECK(air154_offer(a, 203u, 1u, p20, 1) == NTL_OK &&
	      air154_offer(a, 204u, 1u, p20, 1) == NTL_OK &&
	      air154_offer(a, 205u, 1u, p20, 1) == NTL_OK &&
	      air154_offer(a, 206u, 1u, p20, 1) == NTL_ERR_NO_SPACE,
	      "four offers at a time (NTL_WIRED_OFFERS), the fifth refused");
}

/* §3.8 on 802.15.4: the refusal byte of the first failing step (REQ-M-21),
 * its frame (0x88, 1 octet), the W used up, the buffer discarded, REJECTED */
static void test_refusal_byte(void)
{
	air154_t *a;
	uint8_t payload[24];
	uint8_t bcast[24];
	uint8_t k_bw[16];
	uint8_t b12[12];
	uint8_t msg[64];
	uint8_t f[127];
	size_t mlen = 0;

	/* (a) a data message of an unknown battery device 303: refusal 2 */
	a = air154_init(0x10, 0x20);
	CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK &&
	      air154_make_payload(a, bcast),
	      "submit and payload");
	air154_broadcast(a, bcast, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	CHECK(a->w_ft[0] == NTL_FT_154_NONCE_MESSAGE, "the nonce message");
	/* the W of the exchange, from the nonce message (offsets 5..12) */
	{
		uint8_t w[8];

		memcpy(w, a->w_frames[0] + 22 + 5, 8);
		memcpy(g_nonce, a->w_frames[0] + 22, 21);
		memset(k_bw, 0x11, sizeof(k_bw));
		memset(b12, 0x21, sizeof(b12));
		CHECK(ntl_data_seal(k_bw, 303u, 5u, b12, 101u, w, payload, 12,
				    msg, sizeof(msg)) == NTL_OK,
		      "a data message sealed for battery 303");
		mlen = NTL_DATA_OVERHEAD + 12;
		CHECK(ntl_frame154_encode(NTL_FT_154_DATA_PIECE, a->wired,
					  a->battery, AIR154_PAN, 0x70, msg,
					  mlen, f, sizeof(f)) == NTL_OK,
		      "its frame");
		CHECK(air154_wired_frame(a, f, 24u + mlen) == NTL_154_OK,
		      "the frame is delivered");
		CHECK(ntl_wired_state(&a->w) == NTL_WIRED_REJECTED &&
		      a->w_n == 1 && a->w_ft[0] == NTL_FT_154_REFUSAL &&
		      a->w_len[0] == 25u && a->w_frames[0][22] == 0x02u,
		      "an unknown battery device: the refusal byte 2");
		CHECK(!a->w.has_w && a->w.buf_len == 0u && !a->w_delivered,
		      "the W is used up, the buffer discarded, nothing delivered");
		air154_wired_confirm(a, 0, true);
		CHECK(air154_wev(a, "CLOSED REFUSAL") >= 0 && !a->wb.rec.open,
		      "the refusal's confirm closes the record");
	}

	/* (b) a data message of battery 202 with a bit flipped in the
	 * ciphertext: refusal 1 (BAD_TAG, REQ-M-21 step 4) */
	a = air154_init(0x10, 0x20);
	CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK &&
	      air154_make_payload(a, bcast),
	      "submit and payload");
	air154_broadcast(a, bcast, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -41);
	CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_DATA_PIECE,
	      "the battery's data piece");
	{
		uint8_t f2[127];
		size_t fl = a->b_len[0];

		memcpy(f2, a->b_frames[0], fl);
		f2[22 + 20 + 5] ^= 0x01u; /* one bit of the ciphertext */
		ntl_frame154_fcs(f2, 22u + NTL_DATA_OVERHEAD + 12u,
				 f2 + 22u + NTL_DATA_OVERHEAD + 12u);
		CHECK(air154_wired_frame(a, f2, fl) == NTL_154_OK,
		      "the changed data message is delivered");
		CHECK(ntl_wired_state(&a->w) == NTL_WIRED_REJECTED &&
		      a->w_n == 1 && a->w_ft[0] == NTL_FT_154_REFUSAL &&
		      a->w_len[0] == 25u && a->w_frames[0][22] == 0x01u,
		      "a changed data message: the refusal byte 1");
		CHECK(!a->w.has_w && a->w.buf_len == 0u && !a->w_delivered,
		      "the W is used up, the buffer discarded, nothing delivered");
		CHECK(a->wb.c.refused == 0u,
		      "a refusal byte is not the REFUSED count (no REQ-BC-7 refusal)");
	}
}

/* ---- the rows of the state tables that no other test of this suite drives
 * : the generator failing at W and at N; a data piece
 * with no W outstanding; the idle timer in RECEIVING and in FETCHING; a read
 * and a data piece in REJECTED; a request in FETCHING after the fetched
 * message of length n >= 1; the last ACK that does not verify;
 * RadioUnavailable with a record open. ------------------------------- */

static void seal_data_for(uint8_t battery_id, const uint8_t w[8],
			  uint8_t out[NTL_DATA_OVERHEAD + 12])
{
	uint8_t k_bw[16];
	uint8_t b12[12];
	uint8_t pl[12];

	memset(k_bw, 0x11, sizeof(k_bw));
	memset(b12, 0x21, sizeof(b12));
	memset(pl, 0x5a, sizeof(pl));
	if (ntl_data_seal(k_bw, battery_id, 5u, b12, 101u, w, pl, sizeof(pl),
			  out, NTL_DATA_OVERHEAD + 12) != NTL_OK) {
		printf("seal of the data message failed\n");
	}
}

static size_t data_frame(air154_t *a, uint8_t seq, const uint8_t *msg,
			 size_t mlen, uint8_t *out)
{
	if (ntl_frame154_encode(NTL_FT_154_DATA_PIECE, a->wired, a->battery,
				AIR154_PAN, seq, msg, mlen, out,
				127) != NTL_OK) {
		return 0;
	}
	return 24u + mlen;
}

/* the exchange up to FETCHING with an offer of 20 octets (a fetched message
 * of 50 octets = one piece of the type 0x86) */
static void to_fetching(air154_t *a, uint8_t bcast[24], uint8_t *offer)
{
	CHECK(air154_offer(a, 202u, 7u, offer, 20) == NTL_OK,
	      "the offer of 20 octets, number 7");
	CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK &&
	      air154_make_payload(a, bcast),
	      "submit and payload");
	air154_broadcast(a, bcast, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -41);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -42);
	air154_battery_to_wired(a, 0);
}

static void test_state_rows(void)
{
	air154_t *a;
	uint8_t bcast[24];
	uint8_t frame[127];
	uint8_t msg[NTL_DATA_OVERHEAD + 12];
	static uint8_t offer20[20];
	size_t len;

	memset(offer20, 0x40, sizeof(offer20));

	/* (a) EXCHANGE_OPEN: the request, the generator fails at the draw of W
	 * -> Refuse(NOT_NOW): no frame, refused counted, the state stays
	 * EXCHANGE_OPEN (state.md 6.1, ieee802154.md 9.6); with no W
	 * outstanding a data piece of the whole message is then refused with
	 * the refusal byte 3 (REQ-M-21 step 3) */
	a = air154_init(0x10, 0x20);
	ntl_fake_random_fail_at(1, false);
	len = request_frame(a, a->battery, 0x30, frame);
	CHECK(air154_wired_frame(a, frame, len) == NTL_154_OK,
	      "the request of the exchange is delivered");
	CHECK(a->wb.rec.open && a->w_n == 0 && a->wb.c.refused == 1u &&
	      air154_wev(a, "REFUSED NOT_NOW 1") >= 0 &&
	      ntl_wired_state(&a->w) == NTL_WIRED_EXCHANGE_OPEN,
	      "EXCHANGE_OPEN: a failed draw of W is Refuse(NOT_NOW), no frame, counted");
	ntl_fake_random_reset();
	seal_data_for(202u, (const uint8_t *)"\0\0\0\0\0\0\0\0", msg);
	len = data_frame(a, 0x31, msg, sizeof(msg), frame);
	CHECK(len != 0 && air154_wired_frame(a, frame, len) == NTL_154_OK,
	      "the data message is delivered");
	CHECK(ntl_wired_state(&a->w) == NTL_WIRED_REJECTED && a->w_n == 1 &&
	      a->w_ft[0] == NTL_FT_154_REFUSAL && a->w_frames[0][22] == 0x03u,
	      "EXCHANGE_OPEN, no W outstanding: the refusal byte 3 (REQ-M-21 step 3)");
	CHECK(!a->w_delivered, "nothing delivered");

	/* (b) REJECTED: a read -> Refuse(NOT_NOW), no frame, counted; a piece of
	 * a data message -> completed and refused 3, the state stays REJECTED */
	len = request_frame(a, a->battery, 0x32, frame);
	CHECK(air154_wired_frame(a, frame, len) == NTL_154_OK && a->w_n == 0 &&
	      a->wb.c.refused == 2u &&
	      ntl_wired_state(&a->w) == NTL_WIRED_REJECTED,
	      "REJECTED: a read is Refuse(NOT_NOW), no frame, refused counted");
	len = data_frame(a, 0x33, msg, sizeof(msg), frame);
	CHECK(len != 0 && air154_wired_frame(a, frame, len) == NTL_154_OK &&
	      a->w_n == 1 && a->w_ft[0] == NTL_FT_154_REFUSAL &&
	      a->w_frames[0][22] == 0x03u &&
	      ntl_wired_state(&a->w) == NTL_WIRED_REJECTED,
	      "REJECTED: a piece of a data message is refused 3, the state stays REJECTED");

	/* (c) NONCE_ISSUED -> RECEIVING (a piece of the data message, 20
	 * octets); RadioUnavailable with a record open: no command, nothing
	 * sent, the record kept, the state unchanged; the idle timer closes
	 * the record and discards the buffer */
	a = air154_init(0x10, 0x20);
	len = request_frame(a, a->battery, 0x40, frame);
	CHECK(air154_wired_frame(a, frame, len) == NTL_154_OK &&
	      a->w_ft[0] == NTL_FT_154_NONCE_MESSAGE,
	      "the request opens the record: the nonce message");
	seal_data_for(202u, a->w_frames[0] + 22 + 5, msg);
	len = data_frame(a, 0x41, msg, 20, frame);
	CHECK(len != 0 && air154_wired_frame(a, frame, len) == NTL_154_OK &&
	      ntl_wired_state(&a->w) == NTL_WIRED_RECEIVING &&
	      a->w.buf_len == 20u,
	      "NONCE_ISSUED: a piece of the data message starts the buffer: RECEIVING");
	{
		ntl_wevent_t we;
		const ntl_wcommands_t *cmds;

		memset(&we, 0, sizeof(we));
		we.type = NTL_WEV_RADIO_UNAVAILABLE;
		cmds = ntl_wired_handle(&a->w, &we);
		CHECK(cmds != NULL && cmds->count == 0 &&
		      ntl_wired_state(&a->w) == NTL_WIRED_RECEIVING &&
		      a->wb.rec.open,
		      "RadioUnavailable in an open state: no command, the record kept, the state unchanged");
	}
	air154_wired_timer(a, NTL_WTIMER_IDLE);
	CHECK(!a->wb.rec.open && a->wb.rec.restart_delay &&
	      ntl_wired_state(&a->w) == NTL_WIRED_BROADCASTING &&
	      a->w.buf_len == 0u && air154_wev(a, "CLOSED IDLE") >= 0,
	      "RECEIVING: the idle timer closes the record and discards the buffer");

	/* (d) FETCHING: a request after the fetched message of length n >= 1 is
	 * refused NOT_NOW, counted, no frame; a piece of a data message is
	 * refused 3 -> REJECTED */
	a = air154_init(0x10, 0x20);
	to_fetching(a, bcast, offer20);
	CHECK(ntl_wired_state(&a->w) == NTL_WIRED_FETCHING && a->w_n == 1 &&
	      a->w_ft[0] == NTL_FT_154_FETCHED_PIECE,
	      "the fetched-data message of 50 octets: one piece, FETCHING");
	len = request_frame(a, a->battery, 0x60, frame);
	CHECK(air154_wired_frame(a, frame, len) == NTL_154_OK && a->w_n == 0 &&
	      a->wb.c.refused == 1u &&
	      air154_wev(a, "REFUSED NOT_NOW 1") >= 0 &&
	      ntl_wired_state(&a->w) == NTL_WIRED_FETCHING,
	      "FETCHING: a request after the message of n >= 1 is Refuse(NOT_NOW), no frame (REQ-M-57)");
	seal_data_for(202u, (const uint8_t *)"\0\0\0\0\0\0\0\0", msg);
	len = data_frame(a, 0x61, msg, sizeof(msg), frame);
	CHECK(len != 0 && air154_wired_frame(a, frame, len) == NTL_154_OK &&
	      a->w_n == 1 && a->w_ft[0] == NTL_FT_154_REFUSAL &&
	      a->w_frames[0][22] == 0x03u &&
	      ntl_wired_state(&a->w) == NTL_WIRED_REJECTED,
	      "FETCHING: a piece of a data message is refused 3 -> REJECTED");

	/* (e) FETCHING: the last ACK that does not verify is reported as not
	 * delivered, the record stays in FETCHING, the idle timer ends it */
	a = air154_init(0x10, 0x20);
	to_fetching(a, bcast, offer20);
	CHECK(ntl_wired_state(&a->w) == NTL_WIRED_FETCHING,
	      "FETCHING before the last ACK");
	{
		uint8_t ack8[16];

		memset(ack8, 0, sizeof(ack8));
		len = raw_frame(a, NTL_FT_154_ACK8, a->wired, a->battery, 0x70,
				ack8, sizeof(ack8), frame);
		CHECK(air154_wired_frame(a, frame, len) == NTL_154_OK,
		      "the last ACK frame is delivered to the wired device");
		CHECK(a->w_dlv_called && a->w_dlv_ok == false &&
		      a->w_dlv_battery == 202u && a->w_dlv_number == 7u &&
		      a->wb.rec.open && a->wb.rec.pair.has_pair &&
		      ntl_wired_state(&a->w) == NTL_WIRED_FETCHING,
		      "FETCHING: a last ACK that does not verify is reported as not delivered, the record stays");
	}
	air154_wired_timer(a, NTL_WTIMER_IDLE);
	CHECK(!a->wb.rec.open && air154_wev(a, "CLOSED IDLE") >= 0,
	      "FETCHING: the idle timer closes the record");

	/* (f) ACK_SENT: the request, the generator fails at the draw of N ->
	 * Refuse(NOT_NOW), no frame, counted, the state stays ACK_SENT */
	a = air154_init(0x10, 0x20);
	CHECK(air154_offer(a, 202u, 7u, offer20, sizeof(offer20)) == NTL_OK,
	      "the offer of 20 octets again");
	CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK &&
	      air154_make_payload(a, bcast),
	      "submit and payload");
	air154_broadcast(a, bcast, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -41);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -42);
	CHECK(ntl_wired_state(&a->w) == NTL_WIRED_ACK_SENT &&
	      a->w.fetch_pending,
	      "ACK_SENT with the number 7 of the offer");
	ntl_fake_random_fail_at(1, false);
	len = request_frame(a, a->battery, 0x80, frame);
	CHECK(air154_wired_frame(a, frame, len) == NTL_154_OK && a->w_n == 0 &&
	      a->wb.c.refused == 1u &&
	      ntl_wired_state(&a->w) == NTL_WIRED_ACK_SENT,
	      "ACK_SENT: a failed draw of N is Refuse(NOT_NOW), no frame, counted (REQ-N-16)");
	ntl_fake_random_reset();
}

/* TC-111 on 802.15.4 (REQ-M-65, REQ-M-66, REQ-A-27, REQ-I-11): exchange 1: the
 * battery fetches number 7 and its last ACK is lost; exchange 2: the ACK
 * carries 7 again, the battery has received it (REQ-A-25) and says so: no
 * request frame, one frame 0x87 of 28 octets, (202, 7, delivered) once, the
 * payload not offered again, the record closed at once and the broadcast
 * restarted after the usual delay; the message in another state is dropped by
 * the core and changes nothing. */
static void test_held_154(void)
{
	air154_t *a = air154_init(0x10, 0x20);
	uint8_t bcast[24], payload[20], k_bw[16], h[NTL_NONCE_LEN];
	uint8_t held[NTL_HELD_LEN], longer[NTL_HELD_LEN + 1u], frame[64];
	size_t flen;

	printf("case: the ACK without a download on 802.15.4 (TC-111)\n");
	fill_pattern(payload, sizeof(payload));
	memset(k_bw, 0x11, sizeof(k_bw));
	memset(h, 0xd0, sizeof(h));

	/* exchange 1: 7 is fetched and its last ACK is lost */
	CHECK(air154_offer(a, 202u, 7u, payload, sizeof(payload)) == NTL_OK,
	      "the offer of 7");
	CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK &&
	      air154_make_payload(a, bcast), "submit and the broadcast payload");
	air154_broadcast(a, bcast, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -41);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -42);
	CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_REQUEST,
	      "exchange 1: the battery asks for the fetched data");
	air154_battery_to_wired(a, 0);
	CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_FETCHED_PIECE,
	      "exchange 1: the fetched data of number 7");
	air154_wired_to_battery(a, 0, -41);
	CHECK(a->b_fetch_calls == 1 && a->b_fetch_outcome == NTL_OUTCOME_OK &&
	      a->b_fetch_number == 7u, "exchange 1: the payload (OK, 7)");
	CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_ACK8 && a->b_len[0] == 40u,
	      "exchange 1: the last ACK, 0x87 with 16 octets (40 on the air)");
	/* the last ACK is lost: the wired device never receives it; the idle
	 * timer ends its record (REQ-M-57, REQ-I-11) */
	air154_wired_timer(a, NTL_WTIMER_IDLE);
	CHECK(air154_wev(a, "DELIVERY") < 0 &&
	      ntl_wired_state(&a->w) == NTL_WIRED_BROADCASTING &&
	      !a->wb.rec.open, "exchange 1: nothing delivered, the offer stays");
	air154_battery_timer(a, NTL_BTIMER_COOLDOWN);
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_LISTENING,
	      "exchange 1: the battery is in LISTENING again");
	air154_broadcast_start(a);
	air154_wev_clear(a);
	air154_bev_clear(a);

	/* exchange 2: 7 again; the battery says that it has the payload */
	CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK &&
	      air154_make_payload(a, bcast), "exchange 2: submit and payload");
	air154_broadcast(a, bcast, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -41);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_ACK, "exchange 2: the ACK");
	CHECK((uint16_t)(a->w_frames[0][22] |
			 ((uint16_t)a->w_frames[0][23] << 8)) == 7u,
	      "exchange 2: the ACK carries 7 again");
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -42);
	CHECK(a->b_wants_calls == 2 && a->b_wants_number == 7u,
	      "exchange 2: the application is asked with 7 and says no");
	CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_ACK8 &&
	      a->b_len[0] == 24u + NTL_HELD_LEN,
	      "exchange 2: one frame 0x87 with 28 octets (52 octets on the air)");
	CHECK(ntl_held_open(k_bw, 202u, a->b.b, 7u, a->b_frames[0] + 22,
			    NTL_HELD_LEN) == NTL_OK,
	      "exchange 2: the 28 octets verify under K_BW");
	CHECK(memcmp(a->b_frames[0] + 22, a->b.b, NTL_NONCE_LEN) != 0,
	      "exchange 2: H is never the B of the exchange (REQ-N-17)");
	CHECK(air154_battery_to_wired(a, 0) == NTL_154_OK,
	      "exchange 2: the frame reaches the wired device");
	CHECK(air154_wev(a, "DELIVERY 202 7 1") >= 0,
	      "exchange 2: (202, 7, delivered) once (REQ-M-66, REQ-A-27)");
	CHECK(air154_wev(a, "CLOSED LAST_ACK") >= 0 && !a->wb.rec.open,
	      "exchange 2: the record is closed at once (ieee802154.md §9.6)");
	CHECK(a->w_delivery_calls == 1 && a->w_dlv_ok &&
	      a->w_dlv_number == 7u && a->w_dlv_battery == 202u,
	      "exchange 2: one delivery report (202, 7)");
	CHECK(a->w_restart_ms == 2000u && a->wb.rec.restart_delay &&
	      !ntl_154_wired_broadcasting(&a->wb),
	      "exchange 2: the broadcast restarts after the usual delay (REQ-I-11)");
	for (size_t i = 0; i < NTL_WIRED_OFFERS; i++) {
		CHECK(!a->w.offers[i].used,
		      "exchange 2: the delivered payload is not offered again");
	}
	CHECK(ntl_battery_state(&a->b) == NTL_BATTERY_COOLDOWN,
	      "exchange 2: the battery's push ends (DONE / COOLDOWN)");
	CHECK(air154_bev(a, "OUTCOME OK") >= 0,
	      "exchange 2: the push outcome is OK (REQ-M-65)");

	/* the message in another state: after an ACK with 0 (nothing offered) */
	a = air154_init(0x10, 0x20);
	CHECK(ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK &&
	      air154_make_payload(a, bcast), "after 0: submit and payload");
	air154_broadcast(a, bcast, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -41);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	CHECK(a->w_n == 1 && a->w_ft[0] == NTL_FT_154_ACK &&
	      ntl_wired_state(&a->w) == NTL_WIRED_ACK_SENT &&
	      a->w.ack_number == 0u,
	      "after 0: ACK_SENT with number 0 (the record stays open)");
	air154_wired_to_battery(a, 0, -42);
	air154_wev_clear(a);
	if (ntl_held_seal(k_bw, h, 202u, a->w.b, 0u, held) != NTL_OK) {
		printf("FAIL: seal of the message after 0\n");
		failures++;
	}
	flen = raw_frame(a, NTL_FT_154_ACK8, a->wired, a->battery, 0x70,
			 held, NTL_HELD_LEN, frame);
	CHECK(air154_wired_frame(a, frame, flen) == NTL_154_OK,
	      "after 0: the 28-octet frame is delivered to the core");
	CHECK(air154_wev(a, "DELIVERY") < 0 && a->wb.rec.open &&
	      ntl_wired_state(&a->w) == NTL_WIRED_ACK_SENT,
	      "after 0: the message is dropped, nothing changes");
	/* lengths 27 and 29: dropped by the core too */
	flen = raw_frame(a, NTL_FT_154_ACK8, a->wired, a->battery, 0x71,
			 held, NTL_HELD_LEN - 1u, frame);
	CHECK(air154_wired_frame(a, frame, flen) == NTL_154_OK &&
	      air154_wev(a, "DELIVERY") < 0 && a->wb.rec.open,
	      "27 octets: dropped, nothing changes");
	memcpy(longer, held, NTL_HELD_LEN);
	longer[NTL_HELD_LEN] = 0;
	flen = raw_frame(a, NTL_FT_154_ACK8, a->wired, a->battery, 0x72,
			 longer, sizeof(longer), frame);
	CHECK(air154_wired_frame(a, frame, flen) == NTL_154_OK &&
	      air154_wev(a, "DELIVERY") < 0 && a->wb.rec.open,
	      "29 octets: dropped, nothing changes");

	/* the message after the fetched data were sent (FETCHING) */
	a = air154_init(0x10, 0x20);
	CHECK(air154_offer(a, 202u, 7u, payload, sizeof(payload)) == NTL_OK &&
	      ntl_battery_submit(&a->b, air154_push12(NULL), 12) == NTL_OK &&
	      air154_make_payload(a, bcast), "FETCHING: offer, submit, payload");
	air154_broadcast(a, bcast, true);
	air154_battery_frame(a, a->w_frames[0], a->w_len[0], -40);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -41);
	air154_battery_confirm(a, 0, NTL_154_TX_ACKED);
	air154_battery_to_wired(a, 0);
	air154_wired_confirm(a, 0, true);
	air154_wired_to_battery(a, 0, -42);
	CHECK(a->b_n == 1 && a->b_ft[0] == NTL_FT_154_REQUEST,
	      "FETCHING: the request for the fetched data");
	air154_battery_to_wired(a, 0);
	CHECK(ntl_wired_state(&a->w) == NTL_WIRED_FETCHING && a->w.fetch_built,
	      "FETCHING: the fetched data are out");
	air154_wev_clear(a);
	if (ntl_held_seal(k_bw, h, 202u, a->w.b, 7u, held) != NTL_OK) {
		printf("FAIL: seal of the message in FETCHING\n");
		failures++;
	}
	flen = raw_frame(a, NTL_FT_154_ACK8, a->wired, a->battery, 0x73,
			 held, NTL_HELD_LEN, frame);
	CHECK(air154_wired_frame(a, frame, flen) == NTL_154_OK,
	      "FETCHING: the 28-octet frame is delivered to the core");
	CHECK(air154_wev(a, "DELIVERY") < 0 &&
	      ntl_wired_state(&a->w) == NTL_WIRED_FETCHING && a->wb.rec.open,
	      "FETCHING: the message is dropped, nothing changes");
}

int main(void)
{
	test_full_exchange();
	test_checks_of_9_6();
	test_request_not_a_read();
	test_confirms();
	test_broadcast();
	test_broadcast_state();
	test_frames();
	test_pieces();
	test_largest_payload();
	test_fetch();
	test_held_154();
	test_offer_number();
	test_refusal_byte();
	test_state_rows();
	if (failures == 0) {
		printf("all checks passed\n");
		return 0;
	}
	printf("%d check(s) failed\n", failures);
	return 1;
}
