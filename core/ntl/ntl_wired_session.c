/*
 * NTL protocol core — the wired device's state machine (spec 1.0.0;
 * DEF-S-1, REQ-S-1 … REQ-S-3, REQ-S-11; REQ-M-21, REQ-M-32, REQ-M-33,
 * REQ-M-36, REQ-M-38, REQ-M-53, REQ-M-60, REQ-M-62, REQ-M-63; REQ-R-17 …
 * REQ-R-21; REQ-A-20, REQ-A-23, REQ-A-24, REQ-A-27).
 *
 * Binding-neutral: no radio word, no radio API. The binding supplies the
 * events of REQ-BC-2, the largest piece and whether the read is pulled
 * (REQ-BC-6, REQ-BC-10).
 */

#include "ntl_session.h"

#include <string.h>

#include "ntl_bytes.h"
#include "ntl_codec.h"
#include "ntl_crypto.h"

uint32_t ntl_broadcast_retry_ms(uint32_t attempt)
{
	/* doc/implementing.md §2.1b (implementation note): 1000, 2000, 4000 ms,
	 * then every 8000 ms. */
	if (attempt <= 1u) {
		return 1000u;
	}
	if (attempt == 2u) {
		return 2000u;
	}
	if (attempt == 3u) {
		return 4000u;
	}
	return 8000u;
}

static ntl_wcommand_t *emit(ntl_wired_t *w, ntl_wcmd_type_t type)
{
	ntl_wcommand_t *c;

	if (w->out.count >= NTL_WCMD_MAX) {
		return NULL;
	}
	c = &w->out.cmd[w->out.count++];
	memset(c, 0, sizeof(*c));
	c->type = type;
	return c;
}

static uint32_t idle_ms(const ntl_wired_t *w)
{
	return w->cfg.params.idle_timeout_ms != 0
		       ? w->cfg.params.idle_timeout_ms
		       : NTL_IDLE_TIMEOUT_DEFAULT_MS;
}

static uint32_t setup_ms(const ntl_wired_t *w)
{
	return w->cfg.params.setup_timeout_ms != 0
		       ? w->cfg.params.setup_timeout_ms
		       : NTL_SETUP_TIMEOUT_DEFAULT_MS;
}

static void reset_exchange(ntl_wired_t *w)
{
	w->active = false;
	w->peer_len = 0;
	memset(w->peer, 0, sizeof(w->peer));
	w->state = NTL_WIRED_BROADCASTING;
	w->setup_running = false;
	w->has_w = false;
	memset(w->w, 0, sizeof(w->w));
	w->nonce_issued = false;
	w->has_battery = false;
	w->battery_id = 0;
	w->registry_version = 0;
	memset(w->b, 0, sizeof(w->b));
	memset(w->payload_hash, 0, sizeof(w->payload_hash));
	w->ack_number = 0;
	w->fetch_pending = false;
	w->fetch_built = false;
	w->fetch_number = 0;
	w->fetch_n = 0;
	memset(w->fetch_hash, 0, sizeof(w->fetch_hash));
	memset(w->fetch_nonce, 0, sizeof(w->fetch_nonce));
	w->fetch_len = 0;
	w->fetch_sent = 0;
	w->buf_len = 0;
}

/* Closes the exchange: cancels the timers, tells the binding (when the core
 * closes it) and restarts the broadcast after the delay (REQ-K-2, REQ-B-8). */
static void close_exchange(ntl_wired_t *w, bool tell_binding)
{
	ntl_wcommand_t *c;

	if (w->setup_running) {
		c = emit(w, NTL_WCMD_CANCEL_TIMER);
		if (c != NULL) {
			c->code = NTL_WTIMER_SETUP;
		}
	}
	c = emit(w, NTL_WCMD_CANCEL_TIMER);
	if (c != NULL) {
		c->code = NTL_WTIMER_IDLE;
	}
	if (tell_binding) {
		c = emit(w, NTL_WCMD_CLOSE_EXCHANGE);
		if (c != NULL) {
			memcpy(c->peer, w->peer, NTL_PEER_LEN);
			c->peer_len = w->peer_len;
		}
	}
	c = emit(w, NTL_WCMD_RESTART_BROADCAST_IN);
	if (c != NULL) {
		c->arg = w->cfg.params.broadcast_restart_after_exchange_ms;
	}
	reset_exchange(w);
}

static bool peer_is(const ntl_wired_t *w, const uint8_t *peer, uint8_t peer_len)
{
	return w->peer_len == peer_len &&
	       (peer_len == 0 || ntl_ct_equal(w->peer, peer, peer_len));
}

/* REQ-S-3: an NTL operation cancels the setup timer it is the first one of and
 * starts (or restarts) the idle timer. The answer of the operation follows in
 * the same command list. */
static void note_operation(ntl_wired_t *w)
{
	ntl_wcommand_t *c;

	if (w->setup_running) {
		w->setup_running = false;
		c = emit(w, NTL_WCMD_CANCEL_TIMER);
		if (c != NULL) {
			c->code = NTL_WTIMER_SETUP;
		}
	}
	c = emit(w, NTL_WCMD_START_TIMER);
	if (c != NULL) {
		c->code = NTL_WTIMER_IDLE;
		c->arg = idle_ms(w);
	}
}

/* REQ-BC-7: Refuse(NOT_NOW); the binding expresses it. */
static void refuse(ntl_wired_t *w, ntl_refuse_t kind)
{
	ntl_wcommand_t *c = emit(w, NTL_WCMD_REFUSE);

	if (c != NULL) {
		c->code = (uint32_t)kind;
	}
}

/* §3.8: the 1-octet refusal byte, the W used up, the buffer discarded, the
 * state REJECTED. */
static void refuse_byte(ntl_wired_t *w, uint8_t value)
{
	ntl_wcommand_t *c;

	w->has_w = false;
	w->buf_len = 0;
	w->send_buf[0] = value;
	c = emit(w, NTL_WCMD_SEND_MESSAGE);
	if (c != NULL) {
		c->kind = (uint8_t)NTL_KIND_REFUSAL;
		c->data = w->send_buf;
		c->len = NTL_REFUSAL_LEN;
	}
	w->state = NTL_WIRED_REJECTED;
}

void ntl_wired_init(ntl_wired_t *w, const ntl_wired_config_t *cfg)
{
	if (w == NULL || cfg == NULL) {
		return;
	}
	memset(w, 0, sizeof(*w));
	w->cfg = *cfg;
	w->state = NTL_WIRED_BROADCASTING;

	/* REQ-A-1, REQ-R-18: the registry file is read through the store into
	 * the caller's buffer. */
	if (cfg->store != NULL && cfg->registry_buf != NULL &&
	    cfg->registry_cap != 0) {
		size_t len = 0;
		ntl_registry_t view;

		if (ntl_store_registry_get(cfg->store, cfg->registry_buf,
					   cfg->registry_cap, &len) &&
		    len != 0 && len <= cfg->registry_cap &&
		    ntl_registry_decode(cfg->registry_buf, len, &view) ==
			    NTL_OK) {
			w->reg.buf = cfg->registry_buf;
			w->reg.cap = cfg->registry_cap;
			w->reg.len = len;
			w->reg.view = view;
		}
	}
	/* REQ-R-14: the platform's public key. */
	if (cfg->store != NULL &&
	    ntl_store_platform_key_get(cfg->store, w->platform_key)) {
		w->has_platform_key = true;
	}
}

ntl_wired_state_t ntl_wired_state(const ntl_wired_t *w)
{
	if (w == NULL || !w->active) {
		return NTL_WIRED_BROADCASTING;
	}
	return w->state;
}

bool ntl_wired_set_position(ntl_wired_t *w, int32_t latitude_e4,
			    int32_t longitude_e4)
{
	if (w == NULL) {
		return false;
	}
	if (latitude_e4 < NTL_LATITUDE_E4_MIN ||
	    latitude_e4 > NTL_LATITUDE_E4_MAX ||
	    longitude_e4 < NTL_LONGITUDE_E4_MIN ||
	    longitude_e4 > NTL_LONGITUDE_E4_MAX) {
		return false;
	}
	w->latitude_e4 = latitude_e4;
	w->longitude_e4 = longitude_e4;
	w->has_position = true;
	return true;
}

bool ntl_wired_get_position(const ntl_wired_t *w, int32_t *latitude_e4,
			    int32_t *longitude_e4)
{
	if (w == NULL || !w->has_position) {
		return false;
	}
	if (latitude_e4 != NULL) {
		*latitude_e4 = w->latitude_e4;
	}
	if (longitude_e4 != NULL) {
		*longitude_e4 = w->longitude_e4;
	}
	return true;
}

int ntl_wired_broadcast_payload(ntl_wired_t *w,
				uint8_t out[NTL_BROADCAST_PAYLOAD_LEN])
{
	ntl_registry_entry_t own;
	ntl_record_t rec;

	if (w == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	if (!w->has_position || w->active || w->cfg.time_now == NULL) {
		return NTL_ERR_STATE; /* REQ-M-6, REQ-K-2 */
	}
	if (w->reg.view.file == NULL ||
	    ntl_registry_lookup(&w->reg.view, w->cfg.own_id,
				NTL_REGISTRY_ROLE_WIRED, &own) != NTL_OK) {
		return NTL_ERR_STATE; /* no wired entry: no broadcastKey */
	}
	rec.device_id = w->cfg.own_id;
	rec.time = w->cfg.time_now(w->cfg.time_ctx);
	rec.latitude_e4 = w->latitude_e4;
	rec.longitude_e4 = w->longitude_e4;
	return ntl_broadcast_payload_encode(&rec, own.broadcast_key, out);
}

/* ---- offers (REQ-A-23) --------------------------------------------------- */

int ntl_wired_offer(ntl_wired_t *w, uint32_t battery_id,
		    uint16_t message_number, const uint8_t *payload, size_t len)
{
	size_t free_slot = NTL_WIRED_OFFERS;

	if (w == NULL || (payload == NULL && len != 0)) {
		return NTL_ERR_PARAM;
	}
	if (message_number == 0 ||
	    message_number > NTL_MAX_APP_MESSAGE_NUMBER) {
		return NTL_ERR_PARAM; /* REQ-A-23: 1 .. 65 534 */
	}
	if (len > NTL_MAX_PAYLOAD) {
		return NTL_ERR_PARAM; /* REQ-A-23: 0 .. 65 535 octets */
	}
	/* REQ-A-23 (1.0.0, corrected): a payload of 0 octets announces the
	 * message number while its payload is not ready yet; the reads are
	 * answered "not ready" (REQ-M-54) and a later offer with the same
	 * number supplies the payload, also while an exchange is open. */
	for (size_t i = 0; i < NTL_WIRED_OFFERS; i++) {
		if (w->offers[i].used &&
		    w->offers[i].battery_id == battery_id) {
			w->offers[i].message_number = message_number;
			w->offers[i].payload = payload;
			w->offers[i].len = len;
			return NTL_OK; /* replaces the first offer */
		}
		if (!w->offers[i].used && free_slot == NTL_WIRED_OFFERS) {
			free_slot = i;
		}
	}
	if (free_slot == NTL_WIRED_OFFERS) {
		return NTL_ERR_NO_SPACE;
	}
	w->offers[free_slot].used = true;
	w->offers[free_slot].battery_id = battery_id;
	w->offers[free_slot].message_number = message_number;
	w->offers[free_slot].payload = payload;
	w->offers[free_slot].len = len;
	return NTL_OK;
}

void ntl_wired_withdraw_offer(ntl_wired_t *w, uint32_t battery_id)
{
	if (w == NULL) {
		return;
	}
	for (size_t i = 0; i < NTL_WIRED_OFFERS; i++) {
		if (w->offers[i].used && w->offers[i].battery_id == battery_id) {
			memset(&w->offers[i], 0, sizeof(w->offers[i]));
		}
	}
}

/* Removes the offer for a battery device when it has this message number. */
static void drop_offer(ntl_wired_t *w, uint32_t battery_id,
		       uint16_t message_number)
{
	for (size_t i = 0; i < NTL_WIRED_OFFERS; i++) {
		if (w->offers[i].used && w->offers[i].battery_id == battery_id &&
		    w->offers[i].message_number == message_number) {
			memset(&w->offers[i], 0, sizeof(w->offers[i]));
		}
	}
}

static const ntl_offer_t *find_offer(const ntl_wired_t *w, uint32_t battery_id,
				     uint16_t message_number)
{
	for (size_t i = 0; i < NTL_WIRED_OFFERS; i++) {
		if (w->offers[i].used &&
		    w->offers[i].battery_id == battery_id &&
		    (message_number == 0 ||
		     w->offers[i].message_number == message_number)) {
			return &w->offers[i];
		}
	}
	return NULL;
}

/* The registry update a battery device that is behind is owed (REQ-R-21): the
 * selected list from the store's kept changes, or NULL. */
static const uint8_t *update_for(const ntl_wired_t *w, uint16_t battery_version,
				 size_t *out_len)
{
	const uint8_t *changes;
	size_t changes_len = 0;
	const uint8_t *sel = NULL;
	size_t sel_len = 0;

	*out_len = 0;
	if (w->reg.view.file == NULL ||
	    !ntl_registry_is_newer(w->reg.view.version, battery_version)) {
		return NULL;
	}
	changes = ntl_store_changes_get(w->cfg.store, &changes_len);
	if (changes == NULL || changes_len == 0) {
		return NULL;
	}
	(void)ntl_changes_select(changes, changes_len, battery_version,
				 w->reg.view.version, NTL_MAX_PAYLOAD, &sel,
				 &sel_len);
	if (sel_len == 0) {
		return NULL;
	}
	*out_len = sel_len;
	return sel;
}

/* True when the kept signed changes already hold this change (octet for
 * octet): a change given again is not kept twice. */
static bool kept_contains(const uint8_t *list, size_t list_len,
			  const uint8_t *change, size_t change_len)
{
	size_t off = 0;

	if (list == NULL || change == NULL) {
		return false;
	}
	while (off < list_len) {
		ntl_change_t ch;
		int rc = ntl_change_parse(list + off, list_len - off, &ch);

		if (rc != NTL_OK || ch.raw_len == 0) {
			break;
		}
		if (ch.raw_len == change_len &&
		    memcmp(ch.raw, change, change_len) == 0) {
			return true;
		}
		off += ch.raw_len;
	}
	return false;
}

/* REQ-R-18, REQ-R-19: the change is kept before the registry file is
 * committed, and in one write each. A power loss between the two writes leaves
 * the change kept but the registry at its old version; the kept change is not
 * offered while it is above the registry's own version (ntl_changes_select is
 * given the registry's version) and a change given again is not kept twice. */
static bool commit_cb(void *ctx, const uint8_t *file, size_t len,
		      uint16_t version, const uint8_t *change,
		      size_t change_len)
{
	ntl_wired_t *w = ctx;

	if (w->cfg.store != NULL && change != NULL && change_len != 0) {
		size_t kept_len = 0;
		const uint8_t *kept =
			ntl_store_changes_get(w->cfg.store, &kept_len);

		if (!kept_contains(kept, kept_len, change, change_len)) {
			if (!ntl_store_changes_append(w->cfg.store, change,
						      change_len)) {
				return false; /* the change is a failed change */
			}
		}
	}
	return ntl_store_registry_commit(w->cfg.store, file, len, version);
}

/* REQ-R-18: the file the store still holds, read back after a commit it
 * refused — the registry of version n, octet for octet. */
static bool reload_cb(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	ntl_wired_t *w = ctx;

	return ntl_store_registry_get(w->cfg.store, buf, cap, len);
}

int ntl_wired_give_registry_changes(ntl_wired_t *w,
				    const uint8_t *signed_changes, size_t len)
{
	size_t applied = 0;
	size_t used = 0;
	int rc;

	if (w == NULL || (signed_changes == NULL && len != 0)) {
		return NTL_ERR_PARAM;
	}
	if (!w->has_platform_key) {
		return NTL_OUTCOME_BAD_TAG; /* no key to verify a change */
	}
	if (w->reg.buf == NULL) {
		return NTL_OUTCOME_BAD_STATE;
	}
	/* each change is kept by commit_cb before its commit (REQ-R-18,
	 * REQ-R-19) */
	rc = ntl_registry_apply_list(&w->reg, w->platform_key, signed_changes,
				     len, commit_cb, reload_cb, w, &applied,
				     &used);
	if (rc == NTL_OK) {
		return NTL_OUTCOME_OK;
	}
	return rc;
}

uint16_t ntl_wired_registry_version(const ntl_wired_t *w)
{
	return (w != NULL && w->reg.view.file != NULL) ? w->reg.view.version
						       : 0;
}

/* ---- the exchange (REQ-S-1) ---------------------------------------------- */

static bool draw(uint8_t *out, size_t len);

/* Sends the next piece of the fetched-data message (REQ-M-46, REQ-M-55). */
static void send_fetched_piece(ntl_wired_t *w)
{
	size_t take = w->cfg.binding.max_piece;
	ntl_wcommand_t *c;

	if (w->fetch_sent >= w->fetch_len) {
		return;
	}
	if (take == 0 || w->fetch_len - w->fetch_sent < take) {
		take = w->fetch_len - w->fetch_sent;
	}
	c = emit(w, NTL_WCMD_SEND_MESSAGE);
	if (c != NULL) {
		c->kind = (uint8_t)NTL_KIND_FETCHED_DATA;
		c->data = w->buf + w->fetch_sent;
		c->len = take;
	}
	w->fetch_sent += take;
}

/* Builds the fetched-data message of the exchange's message number and sends
 * its first piece (REQ-M-53, REQ-M-56, REQ-A-23). The payload is
 *   - the registry update list (number 65 535), or
 *   - the offered payload of that number;
 * and 0 octets ("not ready", REQ-M-54) when there is none: the offer is an
 * announcement of 0 octets, has been withdrawn or replaced, or the wired
 * device holds no signed changes for the list. On a failed draw of N or a
 * seal that fails: Refuse(NOT_NOW), the state is unchanged. */
static void build_fetched(ntl_wired_t *w)
{
	uint8_t k_bw[16];
	uint8_t k_wb[16];
	uint8_t nn[NTL_NONCE_LEN];
	const uint8_t *payload = NULL;
	size_t n = 0;
	int rc;

	if (w->cfg.keys == NULL ||
	    w->cfg.keys(w->cfg.key_ctx, w->battery_id,
			NTL_REGISTRY_ROLE_BATTERY, k_bw, k_wb) != NTL_OK) {
		refuse(w, NTL_REFUSE_NOT_NOW);
		return;
	}
	if (w->ack_number == (uint16_t)NTL_REGISTRY_UPDATE_MESSAGE_NUMBER) {
		size_t ulen = 0;

		payload = update_for(w, w->registry_version, &ulen);
		if (payload != NULL) {
			n = ulen;
		}
		/* no list to send: length 0, "not ready" (REQ-R-21) */
	} else {
		const ntl_offer_t *o =
			find_offer(w, w->battery_id, w->ack_number);

		if (o != NULL && o->len > 0 && o->payload != NULL) {
			payload = o->payload;
			n = o->len;
		}
		/* an offer of 0 octets, or none: length 0, "not ready" */
	}
	if (!draw(nn, sizeof(nn))) {
		ntl_memzero(k_bw, sizeof(k_bw));
		ntl_memzero(k_wb, sizeof(k_wb));
		refuse(w, NTL_REFUSE_NOT_NOW); /* REQ-N-16 */
		return;
	}
	rc = ntl_fetched_seal(k_wb, nn, w->cfg.own_id, w->battery_id, w->b,
			      w->ack_number, payload, n, w->buf, sizeof(w->buf));
	ntl_memzero(k_bw, sizeof(k_bw));
	ntl_memzero(k_wb, sizeof(k_wb));
	if (rc != NTL_OK) {
		ntl_memzero(nn, sizeof(nn));
		refuse(w, NTL_REFUSE_NOT_NOW);
		return;
	}
	memcpy(w->fetch_nonce, nn, NTL_NONCE_LEN);
	ntl_memzero(nn, sizeof(nn));
	if (ntl_sha256(payload, n, w->fetch_hash) != NTL_OK) {
		refuse(w, NTL_REFUSE_NOT_NOW);
		return;
	}
	w->fetch_built = true;
	w->fetch_number = w->ack_number;
	w->fetch_n = (uint16_t)n;
	w->fetch_len = (size_t)NTL_FETCH_OVERHEAD + n;
	w->fetch_sent = 0;
	w->state = NTL_WIRED_FETCHING;
	send_fetched_piece(w);
}

/* Draws W (or N) from the platform's generator (REQ-N-14, REQ-N-16): an error
 * or an all-zero value is a failure. */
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

/* REQ-S-1: a read (Requested on a pulled binding, the request message on
 * 802.15.4). */
static void handle_read(ntl_wired_t *w)
{
	ntl_registry_entry_t own;
	ntl_wcommand_t *c;

	if (!w->active) {
		return;
	}
	note_operation(w);
	switch (w->state) {
	case NTL_WIRED_EXCHANGE_OPEN: {
		uint8_t challenge[NTL_CHALLENGE_LEN];
		int rc;

		if (w->nonce_issued || w->has_w) {
			refuse(w, NTL_REFUSE_NOT_NOW);
			return;
		}
		if (w->reg.view.file == NULL ||
		    ntl_registry_lookup(&w->reg.view, w->cfg.own_id,
					NTL_REGISTRY_ROLE_WIRED,
					&own) != NTL_OK) {
			refuse(w, NTL_REFUSE_NOT_NOW);
			return;
		}
		if (!draw(challenge, sizeof(challenge))) {
			refuse(w, NTL_REFUSE_NOT_NOW); /* REQ-N-14 */
			return;
		}
		rc = ntl_nonce_message_encode(NTL_PROTOCOL_VERSION,
					      w->cfg.own_id, challenge,
					      own.broadcast_key, w->send_buf);
		if (rc != NTL_OK) {
			ntl_memzero(challenge, sizeof(challenge));
			refuse(w, NTL_REFUSE_NOT_NOW);
			return;
		}
		memcpy(w->w, challenge, NTL_CHALLENGE_LEN);
		ntl_memzero(challenge, sizeof(challenge));
		w->has_w = true;
		w->nonce_issued = true;
		w->state = NTL_WIRED_NONCE_ISSUED;
		c = emit(w, NTL_WCMD_SEND_MESSAGE);
		if (c != NULL) {
			c->kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
			c->data = w->send_buf;
			c->len = NTL_NONCE_MESSAGE_LEN;
		}
		return;
	}
	case NTL_WIRED_ACK_SENT:
		/* REQ-M-53: the first read for the fetched data (REQ-M-56) */
		if (!w->fetch_pending || !w->has_battery) {
			refuse(w, NTL_REFUSE_NOT_NOW);
			return;
		}
		build_fetched(w);
		return;
	case NTL_WIRED_FETCHING:
		if (w->cfg.binding.pulled && w->fetch_sent < w->fetch_len) {
			send_fetched_piece(w);
			return;
		}
		/* state.md §6.1, REQ-M-56: all pieces of a "not ready" (n = 0)
		 * are sent: a further read gets another fetched-data message of
		 * the same message number with a new N — another "not ready", or
		 * the payload if the offer gives one now. */
		if (w->fetch_n == 0 && w->fetch_built) {
			build_fetched(w);
			return;
		}
		/* REQ-M-57: after a message of length n >= 1 no further read */
		refuse(w, NTL_REFUSE_NOT_NOW);
		return;
	case NTL_WIRED_NONCE_ISSUED:
	case NTL_WIRED_RECEIVING:
	case NTL_WIRED_REJECTED:
	case NTL_WIRED_BROADCASTING:
	default:
		refuse(w, NTL_REFUSE_NOT_NOW);
		return;
	}
}

/* REQ-M-21, once for the whole message: the first failing step is the refusal
 * byte. */
static void validate_data(ntl_wired_t *w)
{
	ntl_data_header_t h;
	ntl_registry_entry_t entry;
	uint8_t k_bw[16];
	uint8_t k_wb[16];
	size_t n = 0;
	uint16_t number = 0;
	int rc;

	rc = ntl_data_length_check(w->buf, w->buf_len, &h);
	if (rc != NTL_OK) {
		refuse_byte(w, NTL_REFUSAL_BAD_TAG); /* step 1 */
		return;
	}
	/* step 2: the sender is a battery entry of the registry */
	if (w->reg.view.file == NULL ||
	    ntl_registry_lookup(&w->reg.view, h.battery_id,
				NTL_REGISTRY_ROLE_BATTERY,
				&entry) != NTL_OK) {
		refuse_byte(w, NTL_REFUSAL_UNKNOWN_DEVICE);
		return;
	}
	/* step 3: a challenge W is outstanding and has not been used */
	if (!w->has_w) {
		refuse_byte(w, NTL_REFUSAL_BAD_STATE);
		return;
	}
	/* step 4: the tag, with K_BW of the sender and the W */
	if (w->cfg.keys == NULL ||
	    w->cfg.keys(w->cfg.key_ctx, h.battery_id, NTL_REGISTRY_ROLE_BATTERY,
			k_bw, k_wb) != NTL_OK) {
		refuse_byte(w, NTL_REFUSAL_BAD_TAG);
		return;
	}
	rc = ntl_data_open(k_bw, w->cfg.own_id, w->w, w->buf, w->buf_len, &h,
			   &n);
	if (rc != NTL_OK) {
		ntl_memzero(k_bw, sizeof(k_bw));
		ntl_memzero(k_wb, sizeof(k_wb));
		refuse_byte(w, NTL_REFUSAL_BAD_TAG);
		return;
	}
	/* step 5: accepted. The W is used up (REQ-N-6). */
	w->has_w = false;
	w->has_battery = true;
	w->battery_id = h.battery_id;
	w->registry_version = h.registry_version;
	memcpy(w->b, h.b, NTL_NONCE_LEN);
	if (ntl_sha256(w->buf + 20, n, w->payload_hash) != NTL_OK) {
		ntl_memzero(k_bw, sizeof(k_bw));
		ntl_memzero(k_wb, sizeof(k_wb));
		refuse_byte(w, NTL_REFUSAL_BAD_TAG);
		return;
	}
	/* REQ-M-63: which number the ACK carries */
	{
		size_t ulen = 0;
		const uint8_t *u;

		u = update_for(w, h.registry_version, &ulen);
		if (u != NULL && ulen > 0) {
			number = (uint16_t)NTL_REGISTRY_UPDATE_MESSAGE_NUMBER;
		} else {
			const ntl_offer_t *o = find_offer(w, h.battery_id, 0);

			number = o != NULL ? o->message_number : 0;
		}
	}
	rc = ntl_ack_seal(k_wb, h.b, w->cfg.own_id, w->w, w->payload_hash,
			  number, w->send_buf);
	ntl_memzero(k_bw, sizeof(k_bw));
	ntl_memzero(k_wb, sizeof(k_wb));
	if (rc != NTL_OK) {
		refuse_byte(w, NTL_REFUSAL_BAD_TAG);
		return;
	}
	/* VALIDATED: send the ACK, then deliver (REQ-M-36). */
	w->state = NTL_WIRED_VALIDATED;
	{
		ntl_wcommand_t *c = emit(w, NTL_WCMD_SEND_MESSAGE);

		if (c != NULL) {
			c->kind = (uint8_t)NTL_KIND_ACK;
			c->data = w->send_buf;
			c->len = NTL_ACK_LEN;
		}
		c = emit(w, NTL_WCMD_DELIVER_DATA);
		if (c != NULL) {
			c->sender_id = h.battery_id;
			c->registry_version = h.registry_version;
			c->data = w->buf + 20;
			c->len = n;
		}
	}
	w->ack_number = number;
	w->fetch_pending = (number != 0);
	w->fetch_built = false;
	w->state = NTL_WIRED_ACK_SENT;
	w->buf_len = 0;
}

static void handle_data_piece(ntl_wired_t *w, const uint8_t *data, size_t len)
{
	size_t total = w->buf_len + len;

	if (!w->active) {
		return;
	}
	if (data == NULL || len == 0) {
		return;
	}
	note_operation(w);
	if (w->state == NTL_WIRED_BROADCASTING || total > sizeof(w->buf)) {
		refuse_byte(w, NTL_REFUSAL_BAD_TAG); /* REQ-M-48 */
		return;
	}
	memcpy(w->buf + w->buf_len, data, len);
	w->buf_len = total;
	if (w->buf_len < 20) {
		w->state = NTL_WIRED_RECEIVING;
		return;
	}
	{
		uint16_t n = ntl_get_u16le(w->buf + 18);
		size_t full = (size_t)NTL_DATA_OVERHEAD + n;

		if (w->buf_len > full) {
			refuse_byte(w, NTL_REFUSAL_BAD_TAG); /* REQ-M-48 */
			return;
		}
		if (w->buf_len == full) {
			if (w->buf_len < NTL_DATA_OVERHEAD) {
				refuse_byte(w, NTL_REFUSAL_BAD_TAG);
				return;
			}
			validate_data(w);
			return;
		}
	}
	w->state = NTL_WIRED_RECEIVING;
}

/* REQ-M-66, REQ-A-27: the ACK without a download (DEF-M-10, 28 octets). It is
 * accepted only in ACK_SENT, after an ACK that carried a number of 1 to
 * 65 534 and before any fetched-data message was sent in this exchange; in
 * any other state the message is dropped and nothing changes. When the tag
 * verifies the payload of that number is delivered: (batteryId, number) is
 * reported once, the offer is dropped and nothing more is sent in the
 * exchange (a read is refused NOT_NOW). When it fails nothing is delivered and
 * the failure is reported as for a last ACK (REQ-M-60). */
static void handle_held(ntl_wired_t *w, const uint8_t *data, size_t len)
{
	ntl_wcommand_t *c;
	bool ok = false;

	if (!w->active || w->state != NTL_WIRED_ACK_SENT || !w->has_battery ||
	    w->ack_number == 0 ||
	    w->ack_number > (uint16_t)NTL_MAX_APP_MESSAGE_NUMBER) {
		return; /* dropped; no state change */
	}
	if (data != NULL && len == NTL_HELD_LEN && w->cfg.keys != NULL) {
		uint8_t k_bw[16];
		uint8_t k_wb[16];

		if (w->cfg.keys(w->cfg.key_ctx, w->battery_id,
				NTL_REGISTRY_ROLE_BATTERY, k_bw, k_wb) == NTL_OK) {
			ok = ntl_held_open(k_bw, w->battery_id, w->b,
					   w->ack_number, data, len) == NTL_OK;
			ntl_memzero(k_bw, sizeof(k_bw));
			ntl_memzero(k_wb, sizeof(k_wb));
		}
	}
	c = emit(w, NTL_WCMD_DELIVERY);
	if (c != NULL) {
		c->battery_id = w->battery_id;
		c->message_number = w->ack_number;
		c->delivered = ok;
	}
	if (!ok) {
		return; /* the state is unchanged (state.md §6.1) */
	}
	/* REQ-A-27: the payload is not offered again, and a read in this
	 * exchange is refused NOT_NOW (state.md §6.1, the ACK_SENT row). */
	drop_offer(w, w->battery_id, w->ack_number);
	w->fetch_pending = false;
	w->fetch_built = false;
	w->state = NTL_WIRED_FETCHING;
}

const ntl_wcommands_t *ntl_wired_handle(ntl_wired_t *w, const ntl_wevent_t *ev)
{
	if (w == NULL) {
		return NULL;
	}
	w->out.count = 0;
	if (ev == NULL) {
		return &w->out;
	}
	switch (ev->type) {
	case NTL_WEV_BROADCAST_STARTED:
		w->broadcast_failures = 0;
		break;
	case NTL_WEV_BROADCAST_FAILED: {
		ntl_wcommand_t *c;

		if (w->active) {
			break;
		}
		w->broadcast_failures++;
		c = emit(w, NTL_WCMD_RESTART_BROADCAST_IN);
		if (c != NULL) {
			c->arg = ntl_broadcast_retry_ms(w->broadcast_failures);
		}
		break;
	}
	case NTL_WEV_EXCHANGE_OPENED: {
		ntl_wcommand_t *c;

		if (w->active) {
			/* REQ-B-7: a second peer is not served; the binding
			 * disconnects or drops it, the record is untouched. */
			c = emit(w, NTL_WCMD_CLOSE_EXCHANGE);
			if (c != NULL) {
				if (ev->peer != NULL && ev->peer_len > 0) {
					memcpy(c->peer, ev->peer,
					       ev->peer_len > NTL_PEER_LEN
						       ? NTL_PEER_LEN
						       : ev->peer_len);
					c->peer_len = ev->peer_len > NTL_PEER_LEN
						      ? NTL_PEER_LEN
						      : ev->peer_len;
				}
			}
			break;
		}
		reset_exchange(w);
		w->active = true;
		w->peer_len = ev->peer_len > NTL_PEER_LEN ? NTL_PEER_LEN
							  : ev->peer_len;
		if (ev->peer != NULL && w->peer_len > 0) {
			memcpy(w->peer, ev->peer, w->peer_len);
		}
		w->state = NTL_WIRED_EXCHANGE_OPEN;
		c = emit(w, NTL_WCMD_STOP_BROADCAST);
		(void)c;
		/* REQ-S-3: the setup timer runs from ExchangeOpened to the first
		 * NTL operation. */
		w->setup_running = true;
		c = emit(w, NTL_WCMD_START_TIMER);
		if (c != NULL) {
			c->code = NTL_WTIMER_SETUP;
			c->arg = setup_ms(w);
		}
		break;
	}
	case NTL_WEV_EXCHANGE_CLOSED:
		if (w->active &&
		    (ev->peer == NULL || peer_is(w, ev->peer, ev->peer_len))) {
			close_exchange(w, false);
		}
		break;
	case NTL_WEV_REQUESTED:
		handle_read(w);
		break;
	case NTL_WEV_MESSAGE_RECEIVED:
		if (ev->kind == (uint8_t)NTL_KIND_READ) {
			if (w->active && ev->data != NULL && ev->len == 1 &&
			    ev->data[0] == NTL_READ_REQUEST_OCTET) {
				handle_read(w);
			} else if (w->active && ev->len == 0) {
				handle_read(w); /* a pulled read, no octet */
			}
		} else if (ev->kind == (uint8_t)NTL_KIND_DATA) {
			handle_data_piece(w, ev->data, ev->len);
		} else if (ev->kind == (uint8_t)NTL_KIND_ACK8 &&
			   ev->len == NTL_HELD_LEN) {
			/* REQ-M-66: the ACK without a download, 28 octets.
			 * The two messages on this path are told apart by
			 * their length: 16 octets is the last ACK, 28 octets
			 * is this one (REQ-M-66). */
			handle_held(w, ev->data, ev->len);
		} else if (ev->kind == (uint8_t)NTL_KIND_ACK8) {
			/* REQ-M-60: the last ACK of the fetched data */
			ntl_wcommand_t *c;
			bool ok = false;

			if (!w->active || w->state != NTL_WIRED_FETCHING ||
			    !w->fetch_built) {
				break;
			}
			if (ev->len == NTL_ACK8_LEN && ev->data != NULL &&
			    w->cfg.keys != NULL) {
				uint8_t k_bw[16];
				uint8_t k_wb[16];

				if (w->cfg.keys(w->cfg.key_ctx, w->battery_id,
						NTL_REGISTRY_ROLE_BATTERY, k_bw,
						k_wb) == NTL_OK) {
					ok = ntl_ack8_open(k_bw, w->fetch_nonce,
							   w->battery_id, w->b,
							   w->fetch_hash, ev->data,
							   ev->len) == NTL_OK;
					ntl_memzero(k_bw, sizeof(k_bw));
					ntl_memzero(k_wb, sizeof(k_wb));
				}
			}
			c = emit(w, NTL_WCMD_DELIVERY);
			if (c != NULL) {
				c->battery_id = w->battery_id;
				c->message_number = w->fetch_number;
				c->delivered = ok;
			}
			if (ok) {
				/* REQ-A-27: a payload marked delivered is not
				 * offered again; an offer with another number,
				 * given meanwhile, stays */
				drop_offer(w, w->battery_id, w->fetch_number);
			}
			if (!ok) {
				break; /* the idle timer ends it (REQ-M-57) */
			}
		}
		break;
	case NTL_WEV_MESSAGE_DELIVERED:
		if (ev->kind == (uint8_t)NTL_KIND_FETCHED_DATA &&
		    w->active && w->state == NTL_WIRED_FETCHING &&
		    !w->cfg.binding.pulled && w->fetch_sent < w->fetch_len) {
			send_fetched_piece(w);
		}
		break;
	case NTL_WEV_DELIVERY_FAILED:
		/* REQ-S-11: a confirmation older than the state is ignored */
		w->late_confirms++;
		break;
	case NTL_WEV_TIMER_FIRED:
		if (w->active &&
		    (ev->timer == (uint8_t)NTL_WTIMER_SETUP ||
		     ev->timer == (uint8_t)NTL_WTIMER_IDLE)) {
			close_exchange(w, true);
		}
		break;
	case NTL_WEV_RADIO_UNAVAILABLE:
	default:
		break;
	}
	return &w->out;
}
