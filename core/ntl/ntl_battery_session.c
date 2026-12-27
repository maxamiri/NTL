/*
 * NTL protocol core — the battery device's state machine (spec 1.0.0;
 * DEF-S-2, REQ-S-4 … REQ-S-10, REQ-S-12; REQ-M-7, REQ-M-13, REQ-M-34,
 * REQ-M-39, REQ-M-46, REQ-M-55, REQ-M-56, REQ-M-59, REQ-R-17, REQ-A-22,
 * REQ-A-26, REQ-BC-2 … REQ-BC-10).
 *
 * Binding-neutral: no radio word, no radio API. One buffer per session
 * (doc/implementing.md §2.3): the pending payload at offset 20, sealed in place into
 * the data message (36 + n); later the fetched-data message (30 + n) is
 * received in the same buffer and opened in place.
 */

#include "ntl_session.h"

#include <string.h>

#include "ntl_bytes.h"
#include "ntl_codec.h"
#include "ntl_crypto.h"

static const uint8_t READ_OCTET[1] = { NTL_READ_REQUEST_OCTET };

static ntl_bcommand_t *emit(ntl_battery_t *b, ntl_bcmd_type_t type)
{
	ntl_bcommand_t *c;

	if (b->out.count >= NTL_BCMD_MAX) {
		return NULL;
	}
	c = &b->out.cmd[b->out.count++];
	memset(c, 0, sizeof(*c));
	c->type = type;
	return c;
}

static void start_timer(ntl_battery_t *b, uint8_t timer, uint32_t ms)
{
	ntl_bcommand_t *c = emit(b, NTL_BCMD_START_TIMER);

	if (c != NULL) {
		c->code = timer;
		c->arg = ms;
	}
}

static void cancel_timer(ntl_battery_t *b, uint8_t timer)
{
	ntl_bcommand_t *c = emit(b, NTL_BCMD_CANCEL_TIMER);

	if (c != NULL) {
		c->code = timer;
	}
}

/* REQ-S-10: exactly one outcome for each submit call. */
static void report_outcome(ntl_battery_t *b, uint32_t outcome)
{
	ntl_bcommand_t *c;

	if (b->has_outcome) {
		return;
	}
	b->has_outcome = true;
	b->outcome = outcome;
	b->pending = false;
	c = emit(b, NTL_BCMD_REPORT_OUTCOME);
	if (c != NULL) {
		c->arg = outcome;
	}
}

static void emit_open(ntl_battery_t *b, const uint8_t *addr, size_t addr_len,
		      uint32_t device_id)
{
	ntl_bcommand_t *c = emit(b, NTL_BCMD_OPEN_EXCHANGE);

	if (c != NULL) {
		c->device_id = device_id;
		c->peer_len = addr_len > NTL_PEER_LEN ? NTL_PEER_LEN : addr_len;
		if (addr != NULL && c->peer_len > 0) {
			memcpy(c->peer, addr, c->peer_len);
		}
	}
}

static void emit_close(ntl_battery_t *b)
{
	ntl_bcommand_t *c = emit(b, NTL_BCMD_CLOSE_EXCHANGE);

	if (c != NULL) {
		c->peer_len = b->peer_len;
		memcpy(c->peer, b->peer, b->peer_len);
	}
}

/* The read: a Requested(kind) on a pulled binding, the 1-octet request message
 * on 802.15.4 (REQ-M-44, REQ-M-45, REQ-BC-10). */
static void send_read(ntl_battery_t *b, uint8_t kind)
{
	ntl_bcommand_t *c;

	if (b->cfg.binding.pulled) {
		c = emit(b, NTL_BCMD_REQUEST);
		if (c != NULL) {
			c->kind = kind;
		}
		return;
	}
	c = emit(b, NTL_BCMD_SEND_MESSAGE);
	if (c != NULL) {
		c->kind = (uint8_t)NTL_KIND_READ;
		c->data = READ_OCTET;
		c->len = 1;
	}
}

/* Ends the exchange; the exchange is closed and the device enters END_EXCHANGE
 * (REQ-S-4). When `report` is true the outcome of the submit is reported
 * (once, REQ-S-10), with the retry rule of REQ-S-6. */
static void finish(ntl_battery_t *b, uint32_t outcome, bool transport,
		   bool report)
{
	if (report && !b->has_outcome) {
		if (transport &&
		    (outcome == (uint32_t)NTL_OUTCOME_TIMEOUT ||
		     outcome == (uint32_t)NTL_OUTCOME_DISCONNECTED) &&
		    !b->data_issued &&
		    b->retry_count < b->cfg.params.retry_max) {
			uint32_t idx = b->retry_count;

			b->retry_count++;
			b->cooldown_delay_ms =
				b->cfg.params.backoff_ms != NULL
					? b->cfg.params.backoff_ms[idx]
					: 0u;
			goto close_exchange;
		}
		report_outcome(b, outcome);
	}
	b->retry_count = 0;
	b->cooldown_delay_ms = b->cfg.params.cooldown_ms;
close_exchange:
	cancel_timer(b, (uint8_t)NTL_BTIMER_READ);
	cancel_timer(b, (uint8_t)NTL_BTIMER_WRITE);
	cancel_timer(b, (uint8_t)NTL_BTIMER_ACK);
	b->waiting_not_ready = false;
	b->state = NTL_BATTERY_END_EXCHANGE;
	emit_close(b);
}

/* DONE: the outcome is reported to the caller, the exchange is closed
 * (REQ-S-4 DONE row, REQ-S-10). */
static void enter_done(ntl_battery_t *b)
{
	report_outcome(b, NTL_OUTCOME_OK);
	b->retry_count = 0;
	b->cooldown_delay_ms = b->cfg.params.cooldown_ms;
	cancel_timer(b, (uint8_t)NTL_BTIMER_READ);
	cancel_timer(b, (uint8_t)NTL_BTIMER_WRITE);
	cancel_timer(b, (uint8_t)NTL_BTIMER_ACK);
	b->state = NTL_BATTERY_END_EXCHANGE;
	emit_close(b);
}

/* REQ-C-12: a draw from the platform's generator; an error or an all-zero
 * value is a failure and no message is built with it. */
static bool draw(uint8_t *out, size_t len)
{
	uint8_t acc = 0;

	if (ntl_random(out, len) != 0) {
		memset(out, 0, len);
		return false;
	}
	for (size_t i = 0; i < len; i++) {
		acc |= out[i];
	}
	if (acc == 0) {
		memset(out, 0, len);
		return false;
	}
	return true;
}

static bool commit_cb(void *ctx, const uint8_t *file, size_t len,
		      uint16_t version, const uint8_t *change,
		      size_t change_len)
{
	ntl_battery_t *b = ctx;

	(void)change; /* the battery device keeps no change (REQ-R-19) */
	(void)change_len;
	return ntl_store_registry_commit(b->cfg.store, file, len, version);
}

/* REQ-R-18: the file the store still holds, read back after a commit it
 * refused — the registry of version n, octet for octet. */
static bool reload_cb(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	ntl_battery_t *b = ctx;

	return ntl_store_registry_get(b->cfg.store, buf, cap, len);
}

void ntl_battery_init(ntl_battery_t *b, const ntl_battery_config_t *cfg)
{
	if (b == NULL || cfg == NULL) {
		return;
	}
	memset(b, 0, sizeof(*b));
	b->cfg = *cfg;
	b->state = NTL_BATTERY_LISTENING;

	if (cfg->store != NULL && cfg->registry_buf != NULL &&
	    cfg->registry_cap != 0) {
		size_t len = 0;
		ntl_registry_t view;

		if (ntl_store_registry_get(cfg->store, cfg->registry_buf,
					   cfg->registry_cap, &len) &&
		    len != 0 && len <= cfg->registry_cap &&
		    ntl_registry_decode(cfg->registry_buf, len, &view) ==
			    NTL_OK) {
			b->reg.buf = cfg->registry_buf;
			b->reg.cap = cfg->registry_cap;
			b->reg.len = len;
			b->reg.view = view;
		}
	}
	if (cfg->platform_key != NULL) {
		memcpy(b->platform_key, cfg->platform_key,
		       NTL_REGISTRY_KEY_LEN);
		b->has_platform_key = true;
	} else if (cfg->store != NULL &&
		   ntl_store_platform_key_get(cfg->store, b->platform_key)) {
		b->has_platform_key = true;
	}
}

int ntl_battery_submit(ntl_battery_t *b, const uint8_t *payload, size_t len)
{
	if (b == NULL || (payload == NULL && len != 0)) {
		return NTL_ERR_PARAM;
	}
	if (len > NTL_MAX_PAYLOAD) {
		return NTL_ERR_LENGTH; /* REQ-A-5: the length field is 2 octets */
	}
	if (b->pending) {
		return NTL_OUTCOME_BAD_STATE; /* REQ-A-6 */
	}
	/* the payload is copied at once (REQ-A-3); it is sealed in place into
	 * the data message later */
	if (len > 0) {
		memcpy(b->buf + NTL_DATA_OVERHEAD, payload, len);
	}
	b->payload_len = len;
	if (ntl_sha256(b->buf + NTL_DATA_OVERHEAD, len, b->payload_hash) !=
	    NTL_OK) {
		return NTL_ERR_CRYPTO;
	}
	b->pending = true;
	b->has_outcome = false;
	b->outcome = NTL_OUTCOME_OK;
	b->retry_count = 0;
	b->not_ready_count = 0;
	b->waiting_not_ready = false;
	b->data_issued = false;
	b->data_len = 0;
	b->data_sent = 0;
	return NTL_OK;
}

ntl_battery_state_t ntl_battery_state(const ntl_battery_t *b)
{
	return b != NULL ? b->state : NTL_BATTERY_LISTENING;
}

uint32_t ntl_battery_verdict_count(const ntl_battery_t *b, ntl_verdict_t v)
{
	if (b == NULL || (int)v < 0 || (int)v >= 4) {
		return 0;
	}
	return b->verdicts[(int)v];
}

bool ntl_battery_take_outcome(ntl_battery_t *b, uint32_t *outcome)
{
	if (b == NULL || !b->has_outcome) {
		return false;
	}
	if (outcome != NULL) {
		*outcome = b->outcome;
	}
	b->has_outcome = false;
	return true;
}

ntl_verdict_t ntl_battery_on_broadcast(ntl_battery_t *b, const uint8_t *payload,
				       size_t len, const uint8_t *addr,
				       size_t addr_len, int8_t rssi)
{
	ntl_record_t rec;
	ntl_verdict_t verdict;
	(void)rssi;

	if (b == NULL) {
		return NTL_VERDICT_BAD_LENGTH;
	}
	b->out.count = 0;
	verdict = ntl_accept_broadcast(b->reg.view.file != NULL ? &b->reg.view
								: NULL,
				       payload, len, &rec);
	if ((int)verdict >= 0 && (int)verdict < 4) {
		b->verdicts[(int)verdict]++;
	}
	b->last_verdict = verdict;
	if (verdict != NTL_VERDICT_ACCEPT) {
		return verdict; /* dropped and counted (REQ-M-8) */
	}
	/* REQ-A-22: the time, latitude and longitude of every accepted broadcast
	 * are passed to the application, unchanged, before any exchange. */
	if (b->cfg.on_broadcast != NULL) {
		b->cfg.on_broadcast(b->cfg.broadcast_ctx, rec.time,
				    rec.latitude_e4, rec.longitude_e4);
	}
	if (b->state != NTL_BATTERY_LISTENING || !b->pending) {
		return verdict; /* no exchange (REQ-M-11) */
	}
	/* REQ-S-4: the candidate and OpenExchange(peer) */
	b->wired_id = rec.device_id;
	b->cand_time = rec.time;
	b->cand_latitude_e4 = rec.latitude_e4;
	b->cand_longitude_e4 = rec.longitude_e4;
	b->peer_len = addr_len > NTL_PEER_LEN ? NTL_PEER_LEN : (uint8_t)addr_len;
	if (addr != NULL && b->peer_len > 0) {
		memcpy(b->peer, addr, b->peer_len);
	} else {
		b->peer_len = 0;
	}
	b->has_peer = true;
	b->data_issued = false;
	b->state = NTL_BATTERY_CANDIDATE;
	emit_open(b, b->peer, b->peer_len, b->wired_id);
	return verdict;
}

/* REQ-M-13: the nonce message, in the order of its checks. */
static uint32_t check_nonce_message(ntl_battery_t *b, const uint8_t *data,
				    size_t len, const uint8_t **w_out)
{
	uint8_t version = 0;
	uint32_t wired_id = 0;
	uint8_t w[NTL_CHALLENGE_LEN];
	uint8_t code[NTL_MAC8_LEN];
	ntl_registry_entry_t entry;
	int rc;

	if (data == NULL || len != NTL_NONCE_MESSAGE_LEN) {
		return NTL_OUTCOME_PROTOCOL; /* step 1 */
	}
	rc = ntl_nonce_message_decode(data, len, &version, &wired_id, w, code);
	if (rc != NTL_OK) {
		return NTL_OUTCOME_PROTOCOL;
	}
	if (version != NTL_PROTOCOL_VERSION) {
		return NTL_OUTCOME_UNSUPPORTED_VERSION; /* step 2 */
	}
	if (wired_id != b->wired_id) {
		return NTL_OUTCOME_BAD_NONCE; /* step 3 */
	}
	if (b->reg.view.file == NULL ||
	    ntl_registry_lookup(&b->reg.view, b->wired_id,
				NTL_REGISTRY_ROLE_WIRED,
				&entry) != NTL_OK) {
		return NTL_OUTCOME_BAD_NONCE;
	}
	if (ntl_nonce_message_code_ok(entry.broadcast_key, data) != NTL_OK) {
		return NTL_OUTCOME_BAD_NONCE; /* step 4 */
	}
	memcpy(b->w, w, NTL_CHALLENGE_LEN);
	*w_out = b->w;
	return NTL_OUTCOME_OK;
}

/* Builds the data message in b->buf (36 + n), B drawn new (REQ-N-15), and
 * sends its first piece. */
static void build_and_send_data(ntl_battery_t *b)
{
	uint8_t k_bw[16];
	uint8_t k_wb[16];
	ntl_bcommand_t *c;
	size_t take;
	int rc;

	if (b->cfg.keys == NULL ||
	    b->cfg.keys(b->cfg.key_ctx, b->wired_id,
			NTL_REGISTRY_ROLE_WIRED, k_bw, k_wb) != NTL_OK) {
		ntl_memzero(k_bw, sizeof(k_bw));
		ntl_memzero(k_wb, sizeof(k_wb));
		finish(b, NTL_OUTCOME_PROTOCOL, false, true);
		return;
	}
	ntl_memzero(k_wb, sizeof(k_wb));
	rc = ntl_data_seal(k_bw, b->cfg.own_id, b->reg.view.version, b->b,
			   b->wired_id, b->w, b->buf + NTL_DATA_OVERHEAD,
			   b->payload_len, b->buf, sizeof(b->buf));
	ntl_memzero(k_bw, sizeof(k_bw));
	if (rc != NTL_OK) {
		finish(b, NTL_OUTCOME_PROTOCOL, false, true);
		return;
	}
	b->data_len = (size_t)NTL_DATA_OVERHEAD + b->payload_len;
	b->data_sent = 0;
	b->data_issued = false;
	b->state = NTL_BATTERY_SENDING;
	take = b->cfg.binding.max_piece;
	if (take == 0 || take > b->data_len) {
		take = b->data_len;
	}
	c = emit(b, NTL_BCMD_SEND_MESSAGE);
	if (c != NULL) {
		c->kind = (uint8_t)NTL_KIND_DATA;
		c->data = b->buf;
		c->len = take;
	}
	b->data_sent = take;
	start_timer(b, (uint8_t)NTL_BTIMER_WRITE, b->cfg.params.write_timeout_ms);
}

/* REQ-M-55: the fetched-data message is complete at 30 + n; opened in place,
 * once. Then the application's payload or the registry changes and the last
 * ACK (REQ-M-59). */
static void complete_fetched(ntl_battery_t *b)
{
	uint8_t k_bw[16];
	uint8_t k_wb[16];
	uint8_t hash[NTL_SHA256_LEN];
	ntl_fetched_header_t hdr;
	size_t n = 0;
	int rc;

	if (b->cfg.keys == NULL ||
	    b->cfg.keys(b->cfg.key_ctx, b->wired_id, NTL_REGISTRY_ROLE_WIRED,
			k_bw, k_wb) != NTL_OK) {
		ntl_memzero(k_bw, sizeof(k_bw));
		ntl_memzero(k_wb, sizeof(k_wb));
		goto bad_tag;
	}
	ntl_memzero(k_bw, sizeof(k_bw));
	rc = ntl_fetched_header_decode(b->buf, b->fetch_recv, &hdr);
	if (rc != NTL_OK) {
		ntl_memzero(k_wb, sizeof(k_wb));
		goto bad_tag;
	}
	rc = ntl_fetched_open(k_wb, b->wired_id, b->cfg.own_id, b->b,
			      b->ack_number, b->buf, b->fetch_recv, &hdr, &n);
	for (size_t i = 0; i < 16; i++) {
		k_wb[i] = 0;
	}
	if (rc != NTL_OK) {
		goto bad_tag;
	}
	b->fetch_n = (uint16_t)n;
	memcpy(b->fetch_nonce, hdr.nn, NTL_NONCE_LEN);

	if (n == 0) {
		/* REQ-M-54, REQ-M-56: "not ready" */
		b->not_ready_count++;
		if (b->not_ready_count <= b->cfg.params.not_ready_max) {
			b->waiting_not_ready = true;
			b->fetch_recv = 0;
			b->fetch_has_len = false;
			b->fetch_total = 0;
			start_timer(b, (uint8_t)NTL_BTIMER_READ,
				    b->cfg.params.not_ready_wait_ms);
			return;
		}
		if (b->cfg.on_fetch != NULL) {
			b->cfg.on_fetch(b->cfg.fetch_ctx, NTL_OUTCOME_NOT_READY,
					b->ack_number, NULL, 0);
		}
		enter_done(b); /* the push outcome is OK */
		return;
	}
	if (b->ack_number == (uint16_t)NTL_REGISTRY_UPDATE_MESSAGE_NUMBER) {
		/* REQ-R-17, REQ-M-64: a registry update, not delivered to the
		 * application. */
		if (b->has_platform_key && b->reg.buf != NULL) {
			size_t applied = 0;
			size_t used = 0;

			(void)ntl_registry_apply_list(
				&b->reg, b->platform_key, b->buf + 14, n,
				commit_cb, reload_cb, b, &applied, &used);
		}
	} else if (b->cfg.on_fetch != NULL) {
		b->cfg.on_fetch(b->cfg.fetch_ctx, NTL_OUTCOME_OK, b->ack_number,
				b->buf + 14, n);
	}
	if (ntl_sha256(b->buf + 14, n, hash) != NTL_OK) {
		enter_done(b);
		return;
	}
	if (b->cfg.keys == NULL ||
	    b->cfg.keys(b->cfg.key_ctx, b->wired_id, NTL_REGISTRY_ROLE_WIRED,
			k_bw, k_wb) != NTL_OK) {
		enter_done(b);
		return;
	}
	ntl_memzero(k_wb, sizeof(k_wb));
	rc = ntl_ack8_seal(k_bw, b->fetch_nonce, b->cfg.own_id, b->b, hash,
			   b->ack8);
	ntl_memzero(k_bw, sizeof(k_bw));
	ntl_memzero(hash, sizeof(hash));
	if (rc == NTL_OK) {
		ntl_bcommand_t *c = emit(b, NTL_BCMD_SEND_MESSAGE);

		if (c != NULL) {
			c->kind = (uint8_t)NTL_KIND_ACK8;
			c->data = b->ack8;
			c->len = NTL_ACK8_LEN;
		}
	}
	enter_done(b);
	return;

bad_tag:
	if (b->cfg.on_fetch != NULL) {
		b->cfg.on_fetch(b->cfg.fetch_ctx, NTL_OUTCOME_BAD_TAG,
				b->ack_number, NULL, 0);
	}
	report_outcome(b, NTL_OUTCOME_OK); /* the push was delivered */
	finish(b, NTL_OUTCOME_OK, false, false);
}

static void handle_fetched_piece(ntl_battery_t *b, const uint8_t *data,
				 size_t len)
{
	size_t total;

	if (data == NULL || len == 0) {
		return;
	}
	if (b->fetch_recv == 0) {
		b->fetch_has_len = false;
		b->fetch_total = 0;
	}
	total = b->fetch_recv + len;
	if (total > sizeof(b->buf)) {
		goto protocol;
	}
	if (b->fetch_has_len && total > b->fetch_total) {
		goto protocol; /* REQ-M-48 */
	}
	memcpy(b->buf + b->fetch_recv, data, len);
	b->fetch_recv = total;
	/* REQ-M-58: the length is at offset 12, in the first 14 octets */
	if (!b->fetch_has_len && b->fetch_recv >= 14) {
		ntl_fetched_header_t h;
		uint16_t n;

		if (ntl_fetched_header_decode(b->buf, b->fetch_recv, &h) !=
		    NTL_OK) {
			goto protocol;
		}
		n = h.length;
		b->fetch_n = n;
		b->fetch_total = (size_t)NTL_FETCH_OVERHEAD + n;
		b->fetch_has_len = true;
		if (b->fetch_recv > b->fetch_total) {
			goto protocol;
		}
	}
	/* REQ-S-9: the read timer restarts on every message received */
	start_timer(b, (uint8_t)NTL_BTIMER_READ, b->cfg.params.read_timeout_ms);
	if (b->fetch_has_len && b->fetch_recv == b->fetch_total) {
		complete_fetched(b);
		return;
	}
	/* REQ-M-55: a pulled binding reads again for each piece */
	if (b->cfg.binding.pulled) {
		send_read(b, (uint8_t)NTL_KIND_FETCHED_DATA);
	}
	return;
protocol:
	if (b->cfg.on_fetch != NULL) {
		b->cfg.on_fetch(b->cfg.fetch_ctx, NTL_OUTCOME_PROTOCOL,
				b->ack_number, NULL, 0);
	}
	report_outcome(b, NTL_OUTCOME_OK);
	finish(b, NTL_OUTCOME_OK, false, false);
}

/* REQ-M-65, REQ-N-17: the battery device says that it has the payload. One
 * message of DEF-M-10 (28 octets, H(12) || tag(16)) under K_BW with a new H
 * drawn for this message, the B of the exchange and the message number of the
 * ACK; never the B as the nonce. The outcome of the push stays OK whatever
 * becomes of it, and the exchange ends (REQ-M-65). A failed draw of H, a key
 * provider that fails or a seal that fails: nothing is sent, the exchange
 * ends (REQ-C-12). */
static void send_held(ntl_battery_t *b)
{
	uint8_t k_bw[16];
	uint8_t k_wb[16];
	uint8_t h[NTL_NONCE_LEN];
	ntl_bcommand_t *c;
	int rc;

	if (!draw(h, sizeof(h))) {
		enter_done(b); /* REQ-M-65: nothing is sent */
		return;
	}
	if (b->cfg.keys == NULL ||
	    b->cfg.keys(b->cfg.key_ctx, b->wired_id, NTL_REGISTRY_ROLE_WIRED,
			k_bw, k_wb) != NTL_OK) {
		ntl_memzero(h, sizeof(h));
		ntl_memzero(k_bw, sizeof(k_bw));
		ntl_memzero(k_wb, sizeof(k_wb));
		enter_done(b);
		return;
	}
	ntl_memzero(k_wb, sizeof(k_wb));
	rc = ntl_held_seal(k_bw, h, b->cfg.own_id, b->b, b->ack_number,
			   b->held);
	ntl_memzero(k_bw, sizeof(k_bw));
	ntl_memzero(h, sizeof(h));
	if (rc == NTL_OK) {
		c = emit(b, NTL_BCMD_SEND_MESSAGE);
		if (c != NULL) {
			c->kind = (uint8_t)NTL_KIND_ACK8;
			c->data = b->held;
			c->len = NTL_HELD_LEN;
		}
	}
	enter_done(b);
}

/* WAIT_ACK (and the SENDING row that processes an early ACK the same way). */
static void handle_ack(ntl_battery_t *b, const uint8_t *data, size_t len)
{
	uint8_t k_bw[16];
	uint8_t k_wb[16];
	uint16_t number = 0;
	int rc;

	/* state.md §6.2, the WAIT_ACK row: "an ACK or a refusal byte of
	 * another length ... -> outcome PROTOCOL" (REQ-S-4). The SENDING row
	 * that processes an early ACK as the WAIT_ACK rows do gets the same
	 * outcome. The length is judged here, before the keys are asked for:
	 * ntl_ack_open() answers NTL_ERR_LENGTH for any other length and its
	 * tag failure is the only BAD_TAG (REQ-M-34). */
	if (data == NULL || len != NTL_ACK_LEN) {
		finish(b, NTL_OUTCOME_PROTOCOL, false, true);
		return;
	}
	if (b->cfg.keys == NULL ||
	    b->cfg.keys(b->cfg.key_ctx, b->wired_id, NTL_REGISTRY_ROLE_WIRED,
			k_bw, k_wb) != NTL_OK) {
		finish(b, NTL_OUTCOME_BAD_TAG, false, true);
		return;
	}
	ntl_memzero(k_bw, sizeof(k_bw));
	rc = ntl_ack_open(k_wb, b->b, b->wired_id, b->w, b->payload_hash, data,
			  len, &number);
	ntl_memzero(k_wb, sizeof(k_wb));
	if (rc != NTL_OK) {
		finish(b, NTL_OUTCOME_BAD_TAG, false, true);
		return;
	}
	b->ack_number = number;
	if (number == 0) {
		enter_done(b); /* OK; nothing to fetch */
		return;
	}
	/* REQ-A-25: with a number of 1 to 65 534 the application is asked, before
	 * the read is sent, whether it wants the payload. "No": no read is
	 * sent, nothing is fetched, the outcome of the push stays OK and the
	 * battery device tells the wired device that it has the payload
	 * (REQ-M-65, send_held()). The number 65 535 (a registry update) is
	 * always fetched and the application is not asked. */
	if (number != (uint16_t)NTL_REGISTRY_UPDATE_MESSAGE_NUMBER &&
	    b->cfg.on_fetch_decision != NULL &&
	    !b->cfg.on_fetch_decision(b->cfg.decision_ctx, number)) {
		send_held(b);
		return;
	}
	/* REQ-M-52: send the read (message 6) for the fetched data. */
	cancel_timer(b, (uint8_t)NTL_BTIMER_ACK);
	b->fetch_recv = 0;
	b->fetch_has_len = false;
	b->fetch_total = 0;
	b->not_ready_count = 0;
	b->waiting_not_ready = false;
	b->state = NTL_BATTERY_READ_FETCH;
	send_read(b, (uint8_t)NTL_KIND_FETCHED_DATA);
	start_timer(b, (uint8_t)NTL_BTIMER_READ, b->cfg.params.read_timeout_ms);
}

const ntl_bcommands_t *ntl_battery_cancel(ntl_battery_t *b)
{
	if (b == NULL) {
		return NULL;
	}
	b->out.count = 0;
	if (b->pending) {
		finish(b, NTL_OUTCOME_CANCELLED, false, true);
	}
	return &b->out;
}

const ntl_bcommands_t *ntl_battery_handle(ntl_battery_t *b,
					  const ntl_bevent_t *ev)
{
	if (b == NULL) {
		return NULL;
	}
	if (ev != NULL && ev->type != NTL_BEV_BROADCAST) {
		b->out.count = 0;
	}
	if (ev == NULL) {
		return &b->out;
	}
	switch (ev->type) {
	case NTL_BEV_BROADCAST:
		(void)ntl_battery_on_broadcast(b, ev->data, ev->len, ev->addr,
					       ev->addr_len, ev->rssi);
		break;
	case NTL_BEV_EXCHANGE_OPENED:
		if (b->state == NTL_BATTERY_CANDIDATE) {
			b->state = NTL_BATTERY_READ_NONCE;
			send_read(b, (uint8_t)NTL_KIND_NONCE_MESSAGE);
			start_timer(b, (uint8_t)NTL_BTIMER_READ,
				    b->cfg.params.read_timeout_ms);
		}
		break;
	case NTL_BEV_EXCHANGE_CLOSED:
		if (b->state == NTL_BATTERY_END_EXCHANGE) {
			b->state = NTL_BATTERY_COOLDOWN;
			start_timer(b, (uint8_t)NTL_BTIMER_COOLDOWN,
				    b->cooldown_delay_ms);
		} else if (b->state == NTL_BATTERY_READ_NONCE ||
			   b->state == NTL_BATTERY_SENDING ||
			   b->state == NTL_BATTERY_WAIT_ACK ||
			   b->state == NTL_BATTERY_READ_FETCH ||
			   b->state == NTL_BATTERY_CANDIDATE) {
			bool transport = true;

			if (b->state == NTL_BATTERY_READ_FETCH) {
				if (b->cfg.on_fetch != NULL) {
					b->cfg.on_fetch(b->cfg.fetch_ctx,
							NTL_OUTCOME_TIMEOUT,
							b->ack_number, NULL, 0);
				}
				report_outcome(b, NTL_OUTCOME_OK);
				finish(b, NTL_OUTCOME_OK, false, false);
			} else if (b->data_issued || b->state == NTL_BATTERY_WAIT_ACK) {
				transport = false;
			}
			if (b->state != NTL_BATTERY_END_EXCHANGE) {
				finish(b,
				       (uint32_t)NTL_OUTCOME_DISCONNECTED,
				       transport, true);
			}
			/* the exchange is already closed: enter COOLDOWN */
			b->state = NTL_BATTERY_COOLDOWN;
			cancel_timer(b, (uint8_t)NTL_BTIMER_READ);
			cancel_timer(b, (uint8_t)NTL_BTIMER_WRITE);
			cancel_timer(b, (uint8_t)NTL_BTIMER_ACK);
			start_timer(b, (uint8_t)NTL_BTIMER_COOLDOWN,
				    b->cooldown_delay_ms);
		}
		break;
	case NTL_BEV_MESSAGE_RECEIVED:
		switch (b->state) {
		case NTL_BATTERY_READ_NONCE:
			if (ev->kind != (uint8_t)NTL_KIND_NONCE_MESSAGE) {
				/* ignored and counted (state.md §6.2 READ_NONCE
				 * row, REQ-M-37: an ACK out of the blue, a
				 * message the state does not expect) */
				b->dropped++;
				break;
			}
			start_timer(b, (uint8_t)NTL_BTIMER_READ,
				    b->cfg.params.read_timeout_ms);
			{
				const uint8_t *w = NULL;
				uint32_t rc = check_nonce_message(
					b, ev->data, ev->len, &w);

				if (rc != NTL_OUTCOME_OK) {
					finish(b, rc, false, true);
					break;
				}
			}
			if (!draw(b->b, NTL_NONCE_LEN)) {
				finish(b, NTL_OUTCOME_PROTOCOL, false, true);
				break;
			}
			build_and_send_data(b);
			break;
		case NTL_BATTERY_SENDING:
			/* REQ-S-12: only an ACK or a refusal byte is used; the
			 * others are dropped and counted. */
			if (ev->kind == (uint8_t)NTL_KIND_ACK) {
				handle_ack(b, ev->data, ev->len);
			} else if (ev->kind == (uint8_t)NTL_KIND_REFUSAL) {
				if (ev->len == 1 && ev->data != NULL) {
					finish(b, (uint32_t)ntl_refusal_outcome(
							      ev->data[0]),
					       false, true);
				} else {
					finish(b, NTL_OUTCOME_PROTOCOL, false,
					       true);
				}
			} else {
				b->dropped++;
			}
			break;
		case NTL_BATTERY_WAIT_ACK:
			if (ev->kind == (uint8_t)NTL_KIND_NONCE_MESSAGE) {
				b->dropped++; /* REQ-S-12 */
			} else if (ev->kind == (uint8_t)NTL_KIND_ACK) {
				handle_ack(b, ev->data, ev->len);
			} else if (ev->kind == (uint8_t)NTL_KIND_REFUSAL) {
				if (ev->len == 1 && ev->data != NULL) {
					finish(b,
					       (uint32_t)ntl_refusal_outcome(
						       ev->data[0]),
					       false, true);
				} else {
					finish(b, NTL_OUTCOME_PROTOCOL, false,
					       true);
				}
			} else {
				finish(b, NTL_OUTCOME_PROTOCOL, false, true);
			}
			break;
		case NTL_BATTERY_READ_FETCH:
			if (ev->kind == (uint8_t)NTL_KIND_FETCHED_DATA) {
				handle_fetched_piece(b, ev->data, ev->len);
			} else {
				b->dropped++; /* REQ-S-12 */
			}
			break;
		default:
			break;
		}
		break;
	case NTL_BEV_MESSAGE_DELIVERED:
		if (b->state == NTL_BATTERY_SENDING &&
		    ev->kind == (uint8_t)NTL_KIND_DATA) {
			b->data_issued = true;
			if (b->data_sent < b->data_len) {
				size_t take = b->cfg.binding.max_piece;
				ntl_bcommand_t *c;

				if (take == 0 ||
				    b->data_len - b->data_sent < take) {
					take = b->data_len - b->data_sent;
				}
				c = emit(b, NTL_BCMD_SEND_MESSAGE);
				if (c != NULL) {
					c->kind = (uint8_t)NTL_KIND_DATA;
					c->data = b->buf + b->data_sent;
					c->len = take;
				}
				b->data_sent += take;
				start_timer(b, (uint8_t)NTL_BTIMER_WRITE,
					    b->cfg.params.write_timeout_ms);
			} else {
				cancel_timer(b, (uint8_t)NTL_BTIMER_WRITE);
				b->state = NTL_BATTERY_WAIT_ACK;
				start_timer(b, (uint8_t)NTL_BTIMER_ACK,
					    b->cfg.params.ack_timeout_ms);
			}
		} else if ((b->state == NTL_BATTERY_READ_NONCE ||
			    b->state == NTL_BATTERY_READ_FETCH) &&
			   ev->kind == (uint8_t)NTL_KIND_READ) {
			start_timer(b, (uint8_t)NTL_BTIMER_READ,
				    b->cfg.params.read_timeout_ms);
		} else {
			b->late_confirms++;
		}
		break;
	case NTL_BEV_DELIVERY_FAILED:
		if (b->state == NTL_BATTERY_CANDIDATE) {
			finish(b, NTL_OUTCOME_DISCONNECTED, true, true);
		} else if (b->state == NTL_BATTERY_READ_NONCE) {
			/* state.md §6.2, the READ_NONCE row: DeliveryFailed ->
			 * DISCONNECTED (retry, REQ-S-6). The row names no kind:
			 * the 802.15.4 binding reports the read (READ,
			 * ieee802154.md §9.7), the BLE binding the message
			 * awaited (NONCE_MESSAGE, gatt.md §5.7.3, REQ-G-20). */
			finish(b, NTL_OUTCOME_DISCONNECTED, true, true);
		} else if (b->state == NTL_BATTERY_SENDING &&
			   ev->kind == (uint8_t)NTL_KIND_DATA) {
			finish(b, NTL_OUTCOME_DISCONNECTED,
			       !b->data_issued && !ev->issued, true);
		} else {
			b->late_confirms++; /* REQ-S-11 */
		}
		break;
	case NTL_BEV_REFUSED:
		if (b->state == NTL_BATTERY_READ_NONCE) {
			finish(b, NTL_OUTCOME_PROTOCOL, false, true);
		} else if (b->state == NTL_BATTERY_READ_FETCH) {
			if (b->cfg.on_fetch != NULL) {
				b->cfg.on_fetch(b->cfg.fetch_ctx,
						NTL_OUTCOME_PROTOCOL,
						b->ack_number, NULL, 0);
			}
			report_outcome(b, NTL_OUTCOME_OK);
			finish(b, NTL_OUTCOME_OK, false, false);
		}
		break;
	case NTL_BEV_EXCHANGE_FAILED:
		if (b->state == NTL_BATTERY_CANDIDATE) {
			uint32_t o = ev->outcome;

			finish(b, o,
			       o == (uint32_t)NTL_OUTCOME_TIMEOUT ||
				       o == (uint32_t)NTL_OUTCOME_DISCONNECTED,
			       true);
		}
		break;
	case NTL_BEV_TIMER_FIRED:
		switch (ev->timer) {
		case NTL_BTIMER_READ:
			if (b->state == NTL_BATTERY_READ_NONCE) {
				finish(b, NTL_OUTCOME_TIMEOUT, true, true);
			} else if (b->state == NTL_BATTERY_READ_FETCH) {
				if (b->waiting_not_ready) {
					b->waiting_not_ready = false;
					send_read(b,
						  (uint8_t)NTL_KIND_FETCHED_DATA);
					start_timer(
						b, (uint8_t)NTL_BTIMER_READ,
						b->cfg.params.read_timeout_ms);
				} else {
					if (b->cfg.on_fetch != NULL) {
						b->cfg.on_fetch(
							b->cfg.fetch_ctx,
							NTL_OUTCOME_TIMEOUT,
							b->ack_number, NULL, 0);
					}
					report_outcome(b, NTL_OUTCOME_OK);
					finish(b, NTL_OUTCOME_OK, false, false);
				}
			}
			break;
		case NTL_BTIMER_WRITE:
			if (b->state == NTL_BATTERY_SENDING) {
				finish(b, NTL_OUTCOME_TIMEOUT, false, true);
			}
			break;
		case NTL_BTIMER_ACK:
			if (b->state == NTL_BATTERY_WAIT_ACK) {
				finish(b, NTL_OUTCOME_TIMEOUT, false, true);
			}
			break;
		case NTL_BTIMER_COOLDOWN:
			if (b->state == NTL_BATTERY_COOLDOWN) {
				b->state = NTL_BATTERY_LISTENING;
			}
			break;
		default:
			break;
		}
		break;
	case NTL_BEV_CANCEL:
		if (b->pending) {
			finish(b, NTL_OUTCOME_CANCELLED, false, true);
		}
		break;
	case NTL_BEV_RADIO_UNAVAILABLE:
		if (b->pending) {
			finish(b, NTL_OUTCOME_RADIO, false, true);
		}
		break;
	default:
		break;
	}
	return &b->out;
}
