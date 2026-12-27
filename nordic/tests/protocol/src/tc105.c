/*
 * TC-105: a battery device far behind — oldest first, as many whole
 * changes as fit, the rest in a further exchange (REQ-R-17, REQ-R-20,
 * REQ-R-21, REQ-R-22; conformance.md TC-105).
 *
 * This file is built into the large test image only (CONFIG_NTL_TEST_LARGE:
 * NTL_MAX_PAYLOAD = 65 535, platform native_sim): the case needs 65 565 octets
 * of signed changes (465 changes of 141 octets: 6 + 71 + 64) and two
 * sessions of 66 kB. It signs the changes with the demo platform key of
 * conformance §2.1 through PSA (the test has that private key), so every
 * signature is a real ECDSA P-256 / SHA-256 signature and the device verifies
 * it with the real platform key.
 *
 * The numbers are those of the case (conformance.md TC-105): the 464 oldest
 * changes are 65 424 octets (464 x 141; the 465th would make 65 565 > 65 535);
 * a battery at version 465 gets two changes, 282 octets.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <psa/crypto.h>

#include "ntl/ntl_codec.h"
#include "ntl/ntl_registry.h"
#include "ntl/ntl_session.h"
#include "ntl/ntl_store.h"
#include "ntl/ntl_types.h"

#define N_CHANGES      465u
#define CHANGE_LEN     141u  /* 6 + 71 + 64: the count, the entry, the signature */
#define BODY_LEN       70u   /* a wired entry: 4 + 1 + 33 + 16 + 16 */
#define FIRST_FROM     2u
#define WIRED_VERSION  467u
#define V_FROM_2       65424u /* 464 x 141 */
#define N_FETCH        65424u
#define N_PIECE        512u   /* maxPiece(515) */

#define PLATFORM_PRIV                                                         \
	"0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
#define PLATFORM_PUB                                                          \
	"03bd629835defd5cb0f5470b7c8e34147b2baa6f2fdb61ce578f271c921b9f48f7"
#define WIRED_PUB                                                             \
	"021c4e364de9b0dae6d5cfd5f1aee849548c982529a17187ef4144828db1154f24"
#define BATTERY_PUB                                                           \
	"034081abe6356bd585b3fe8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba758"
#define K_BW_HEX "20e3f93df46fafa16c8315777f6a8613"
#define K_WB_HEX "c36967cb54bb0b86b7707a09fb6fa3e9"
#define K_BC_HEX "00112233445566778899aabbccddeeff"
#define WIRED_ID 101u
#define BATTERY_ID 202u

static uint8_t g_list[N_CHANGES * CHANGE_LEN];  /* 65 565 octets */
static uint8_t g_reg474[40000];                 /* the wired registry file */
static uint8_t g_reg2[256];                     /* the demo registry at 2 */
static uint8_t g_work[40000];                   /* the battery's buffer */
static uint8_t g_fetched[30 + N_FETCH];         /* the fetched message */
static uint8_t g_wired_buf[40000];
static ntl_wired_t g_wired;
static ntl_registry_entry_t g_entries[2 + N_CHANGES];

static int hx(const char *h, uint8_t *out, size_t cap)
{
	size_t n = strlen(h) / 2u;

	if (n > cap) {
		return -1;
	}
	for (size_t i = 0; i < n; i++) {
		unsigned v = 0;

		for (int k = 0; k < 2; k++) {
			char c = h[2 * i + k];
			unsigned d;

			if (c >= '0' && c <= '9') {
				d = (unsigned)(c - '0');
			} else if (c >= 'a' && c <= 'f') {
				d = (unsigned)(c - 'a' + 10);
			} else {
				return -1;
			}
			v = v * 16u + d;
		}
		out[i] = (uint8_t)v;
	}
	return (int)n;
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)(v >> 8);
}

static void put32be(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

/* The 465 signed changes 2 -> 3 ... 466 -> 467, each the add of a wired
 * device (70-octet body), signed with the demo platform key: a change is
 * u16le(from) || u16le(to) || u16le(1) || operation || body || signature(64)
 * (DEF-R-5: one entry, the count k = 1). */
static int build_changes(void)
{
	static const char label[] = "NTL-v1 registry"; /* 15 octets */
	uint8_t priv[32], pub[33], sig[64];
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = 0;
	psa_status_t st;

	if (hx(PLATFORM_PRIV, priv, sizeof(priv)) != 32) {
		return -1;
	}
	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attr, 256);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
	st = psa_import_key(&attr, priv, 32, &key);
	if (st != PSA_SUCCESS) {
		return -2;
	}
	for (uint32_t i = 0; i < N_CHANGES; i++) {
		uint8_t body[BODY_LEN];
		uint8_t in[15 + 4 + 2 + 1 + BODY_LEN];
		uint8_t *c = &g_list[i * CHANGE_LEN];
		size_t siglen = 0;
		uint16_t from = (uint16_t)(FIRST_FROM + i);
		uint16_t to = (uint16_t)(from + 1u);

		memset(body, 0, sizeof(body));
		put32be(body, 1000u + i);
		body[4] = NTL_REGISTRY_ROLE_WIRED;
		if (hx(WIRED_PUB, body + 5, 33) != 33) {
			return -3;
		}
		memset(body + 5 + 33, (int)(0x10u + (i & 0x0fu)), 16); /* uuid */
		memset(body + 5 + 33 + 16, (int)(0x40u + (i & 0x0fu)), 16); /* K_bc */
		memcpy(in, label, 15);
		put16(in + 15, from);
		put16(in + 17, to);
		put16(in + 19, 1u); /* the count k = 1 (REQ-R-15) */
		in[21] = 0x01u; /* add */
		memcpy(in + 22, body, BODY_LEN);
		st = psa_sign_message(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), in,
				      sizeof(in), sig, sizeof(sig), &siglen);
		if (st != PSA_SUCCESS || siglen != 64) {
			(void)psa_destroy_key(key);
			return -4;
		}
		put16(c, from);
		put16(c + 2, to);
		put16(c + 4, 1u); /* the count k = 1 */
		c[6] = 0x01u;
		memcpy(c + 7, body, BODY_LEN);
		memcpy(c + 7 + BODY_LEN, sig, 64);
	}
	(void)psa_destroy_key(key);
	if (hx(PLATFORM_PUB, pub, 33) != 33) {
		return -5;
	}
	/* every signature verifies with the platform public key (REQ-R-16) */
	for (uint32_t i = 0; i < N_CHANGES; i++) {
		ntl_change_t ch;

		if (ntl_change_parse(&g_list[i * CHANGE_LEN], CHANGE_LEN, &ch) !=
			    NTL_OK ||
		    ntl_change_verify(pub, &ch) != NTL_OK) {
			return -6;
		}
	}
	return 0;
}

struct t105_store {
	const uint8_t *file;
	size_t file_len;
	uint16_t version;
	const uint8_t *kept;
	size_t kept_len;
};

static bool s_registry_get(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	struct t105_store *s = ctx;

	if (s->file == NULL || s->file_len > cap) {
		return false;
	}
	memcpy(buf, s->file, s->file_len);
	*len = s->file_len;
	return true;
}

static bool s_registry_commit(void *ctx, const uint8_t *file, size_t len,
			      uint16_t version)
{
	struct t105_store *s = ctx;

	(void)file;
	(void)len;
	s->version = version;
	return true;
}

static const uint8_t *s_changes_get(void *ctx, size_t *len)
{
	struct t105_store *s = ctx;

	*len = s->kept_len;
	return s->kept;
}

static bool s_changes_append(void *ctx, const uint8_t *list, size_t len)
{
	(void)ctx;
	(void)list;
	(void)len;
	return false;
}

static bool s_pkey_get(void *ctx, uint8_t out[33])
{
	(void)ctx;
	return hx(PLATFORM_PUB, out, 33) == 33;
}

static bool s_pkey_put(void *ctx, const uint8_t key[33])
{
	(void)ctx;
	(void)key;
	return false;
}

static int t105_keys(void *ctx, uint32_t peer_id, uint8_t role,
		     uint8_t k_bw[16], uint8_t k_wb[16])
{
	(void)ctx;
	if ((peer_id != WIRED_ID && peer_id != BATTERY_ID)) {
		return NTL_ERR_NOT_FOUND;
	}
	(void)role;
	if (hx(K_BW_HEX, k_bw, 16) != 16 || hx(K_WB_HEX, k_wb, 16) != 16) {
		return NTL_ERR_CRYPTO;
	}
	return NTL_OK;
}

static uint32_t t105_time(void *ctx)
{
	(void)ctx;
	return 1767225600u;
}

static bool t105_commit(void *ctx, const uint8_t *file, size_t len,
			uint16_t version, const uint8_t *change,
			size_t change_len)
{
	uint16_t *v = ctx;

	(void)file;
	(void)len;
	(void)change;
	(void)change_len;
	*v = version;
	return true;
}

/* builds the registry entries: 101 wired, 202 battery, 1000 .. 1471 wired */
static int build_entries(void)
{
	uint8_t pub_w[33], pub_b[33];

	memset(g_entries, 0, sizeof(g_entries));
	if (hx(WIRED_PUB, pub_w, 33) != 33 || hx(BATTERY_PUB, pub_b, 33) != 33) {
		return -1;
	}
	g_entries[0].device_id = WIRED_ID;
	g_entries[0].role = NTL_REGISTRY_ROLE_WIRED;
	memcpy(g_entries[0].public_key, pub_w, 33);
	memset(g_entries[0].service_uuid, 0x31, 16);
	if (hx(K_BC_HEX, g_entries[0].broadcast_key, 16) != 16) {
		return -1;
	}
	g_entries[1].device_id = BATTERY_ID;
	g_entries[1].role = NTL_REGISTRY_ROLE_BATTERY;
	memcpy(g_entries[1].public_key, pub_b, 33);
	for (uint32_t i = 0; i < N_CHANGES; i++) {
		ntl_registry_entry_t *e = &g_entries[2 + i];

		e->device_id = 1000u + i;
		e->role = NTL_REGISTRY_ROLE_WIRED;
		memcpy(e->public_key, pub_w, 33);
		memset(e->service_uuid, (int)(0x10u + (i & 0x0fu)), 16);
		memset(e->broadcast_key, (int)(0x40u + (i & 0x0fu)), 16);
	}
	return 0;
}

/* the whole case; NULL on pass, a literal message on failure */
const char *tc105_run(void)
{
	static const char *const why_base = "TC-105 demo octets";
	const uint8_t *sel = NULL;
	size_t sel_len = 0, applied = 0, used = 0, reg_len = 0;
	uint8_t platform[33], k_bw[16], k_wb[16], b12[12], payload[12];
	uint8_t data_msg[64];
	uint16_t ack_number = 0;
	ntl_registry_holder_t holder;
	ntl_registry_t view;
	struct t105_store store;
	ntl_store_t st;
	ntl_wired_config_t cfg;
	uint16_t committed = 0;

	if (hx(PLATFORM_PUB, platform, 33) != 33 ||
	    hx(K_BW_HEX, k_bw, 16) != 16 || hx(K_WB_HEX, k_wb, 16) != 16 ||
	    hx("0f1e2d3c4b5a69788796a5b4", b12, 12) != 12) {
		return why_base;
	}
	memset(payload, 0x37, sizeof(payload));
	if (build_changes() != 0) {
		return "TC-105 the 465 signed changes (PSA signing)";
	}
	if (build_entries() != 0) {
		return "TC-105 the registry entries";
	}
	if (ntl_registry_encode(g_entries, 2u + N_CHANGES, WIRED_VERSION,
				g_reg474, sizeof(g_reg474)) != NTL_OK) {
		return "TC-105 the wired registry at 467";
	}
	reg_len = (size_t)10 + 70 + 54 + (size_t)N_CHANGES * 70u;
	if (ntl_registry_decode(g_reg474, reg_len, &view) != NTL_OK ||
	    view.version != WIRED_VERSION || view.entry_count != 2 + N_CHANGES) {
		return "TC-105 the wired registry decodes";
	}
	if (ntl_registry_encode(g_entries, 2, 2, g_reg2, sizeof(g_reg2)) !=
	    NTL_OK) {
		return "TC-105 the demo registry at 2";
	}

	/* REQ-R-21: the 464 oldest changes (2 -> 3 ... 465 -> 466), 65 424
	 * octets; the 465th does not fit (465 x 141 =65 565 > 65 535) */
	if (ntl_changes_select(g_list, sizeof(g_list), FIRST_FROM,
			       WIRED_VERSION, 65535u, &sel, &sel_len) !=
		    NTL_OK ||
	    sel_len != V_FROM_2 || sel != g_list) {
		return "TC-105 the selection from version 2 is 65 424 octets";
	}
	{
		ntl_change_t ch;

		if (ntl_change_parse(sel, sel_len, &ch) != NTL_OK ||
		    ch.from_version != 2 || ch.to_version != 3) {
			return "TC-105 the list starts with 2 -> 3";
		}
		if (ntl_change_parse(sel + (N_CHANGES - 2u) * CHANGE_LEN,
				     CHANGE_LEN, &ch) != NTL_OK ||
		    ch.from_version != 465 || ch.to_version != 466) {
			return "TC-105 the list ends with 465 -> 466";
		}
	}
	/* the battery at version 2 applies them in order: version 466 */
	if (ntl_registry_holder_init(&holder, g_work, sizeof(g_work), g_reg2,
				     134) != NTL_OK) {
		return "TC-105 the battery's registry at 2";
	}
	if (ntl_registry_apply_list(&holder, platform, sel, sel_len,
				    t105_commit, NULL, &committed, &applied,
				    &used) != NTL_OK ||
	    applied != 464u || used != V_FROM_2 ||
	    holder.view.version != 466u || committed != 466u) {
		return "TC-105 the battery applies the 464 changes and is at 466";
	}
	/* its next exchange: 466 in the data message, the single change
	 * 466 -> 467 */
	if (ntl_changes_select(g_list, sizeof(g_list), 466u, WIRED_VERSION,
			       65535u, &sel, &sel_len) != NTL_OK ||
	    sel_len != CHANGE_LEN) {
		return "TC-105 the selection from 466 is one change";
	}
	if (ntl_registry_apply_list(&holder, platform, sel, sel_len,
				    t105_commit, NULL, &committed, &applied,
				    &used) != NTL_OK ||
	    applied != 1u || holder.view.version != WIRED_VERSION) {
		return "TC-105 the battery applies 466 -> 467";
	}
	/* the battery at 465: two changes, 282 octets */
	if (ntl_changes_select(g_list, sizeof(g_list), 465u, WIRED_VERSION,
			       65535u, &sel, &sel_len) != NTL_OK ||
	    sel_len != 2u * CHANGE_LEN) {
		return "TC-105 the selection from 465 is 282 octets";
	}
	/* a version that is not the start of a change selects nothing */
	if (ntl_changes_select(g_list, sizeof(g_list), 467u, WIRED_VERSION,
			       65535u, &sel, &sel_len) != NTL_OK ||
	    sel_len != 0u) {
		return "TC-105 a list starts with the change of the device's version";
	}

	/* the wired device at 467, holding the changes: the ACK carries 65 535
	 * and the first fetch carries the 464 oldest changes, 65 424 octets
	 * in pieces (REQ-M-63, REQ-R-20) */
	memset(&store, 0, sizeof(store));
	store.file = g_reg474;
	store.file_len = reg_len;
	store.version = WIRED_VERSION;
	store.kept = g_list;
	store.kept_len = sizeof(g_list);
	memset(&st, 0, sizeof(st));
	st.registry_get = s_registry_get;
	st.registry_commit = s_registry_commit;
	st.changes_get = s_changes_get;
	st.changes_append = s_changes_append;
	st.platform_key_get = s_pkey_get;
	st.platform_key_put = s_pkey_put;
	st.ctx = &store;
	memset(&cfg, 0, sizeof(cfg));
	cfg.own_id = WIRED_ID;
	cfg.registry_buf = g_wired_buf;
	cfg.registry_cap = sizeof(g_wired_buf);
	cfg.keys = t105_keys;
	cfg.store = &st;
	cfg.time_now = t105_time;
	cfg.binding.max_piece = (uint16_t)N_PIECE;
	cfg.binding.pulled = true;
	ntl_wired_init(&g_wired, &cfg);
	if (ntl_wired_registry_version(&g_wired) != WIRED_VERSION) {
		return "TC-105 the wired device at 467";
	}
	if (!ntl_wired_set_position(&g_wired, -393176, 173840)) {
		return "TC-105 the position";
	}
	{
		ntl_wevent_t ev;
		const ntl_wcommands_t *cmds;
		uint8_t w[8];
		size_t n = 0;
		size_t got = 0;

		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_WEV_EXCHANGE_OPENED;
		(void)ntl_wired_handle(&g_wired, &ev);
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_WEV_REQUESTED;
		ev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
		cmds = ntl_wired_handle(&g_wired, &ev);
		(void)cmds;
		if (!g_wired.has_w) {
			return "TC-105 the nonce message";
		}
		memcpy(w, g_wired.w, 8);
		if (ntl_data_seal(k_bw, BATTERY_ID, 2, b12, WIRED_ID, w,
				  payload, 12, data_msg, sizeof(data_msg)) !=
		    NTL_OK) {
			return "TC-105 the data message at version 2";
		}
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_WEV_MESSAGE_RECEIVED;
		ev.kind = (uint8_t)NTL_KIND_DATA;
		ev.data = data_msg;
		ev.len = 48;
		cmds = ntl_wired_handle(&g_wired, &ev);
		for (size_t i = 0; i < cmds->count; i++) {
			const ntl_wcommand_t *c = &cmds->cmd[i];

			if (c->type == NTL_WCMD_SEND_MESSAGE &&
			    c->kind == (uint8_t)NTL_KIND_ACK && c->len == 18) {
				ack_number = (uint16_t)(c->data[0] |
							((uint16_t)c->data[1]
							 << 8));
			}
		}
		if (ack_number != 65535u) {
			return "TC-105 the ACK carries 65 535";
		}
		/* the reads: one piece of the fetched data each */
		for (int i = 0; i < 200; i++) {
			memset(&ev, 0, sizeof(ev));
			ev.type = NTL_WEV_REQUESTED;
			ev.kind = (uint8_t)NTL_KIND_FETCHED_DATA;
			cmds = ntl_wired_handle(&g_wired, &ev);
			for (size_t k = 0; k < cmds->count; k++) {
				const ntl_wcommand_t *c = &cmds->cmd[k];

				if (c->type != NTL_WCMD_SEND_MESSAGE ||
				    c->kind !=
					    (uint8_t)NTL_KIND_FETCHED_DATA) {
					continue;
				}
				if (got + c->len > sizeof(g_fetched)) {
					return "TC-105 the fetched data fit";
				}
				memcpy(g_fetched + got, c->data, c->len);
				got += c->len;
			}
			if (got >= 30u + N_FETCH) {
				break;
			}
			memset(&ev, 0, sizeof(ev));
			ev.type = NTL_WEV_MESSAGE_DELIVERED;
			ev.kind = (uint8_t)NTL_KIND_FETCHED_DATA;
			(void)ntl_wired_handle(&g_wired, &ev);
		}
		if (got != 30u + N_FETCH) {
			return "TC-105 the fetch is 65 454 octets (30 + 65 424)";
		}
		{
			ntl_fetched_header_t fh;

			if (ntl_fetched_length_check(g_fetched, got, &fh) !=
				    NTL_OK ||
			    fh.length != N_FETCH) {
				return "TC-105 the fetched length field 65 424";
			}
			if (ntl_fetched_open(k_wb, WIRED_ID, BATTERY_ID, b12,
					     65535u, g_fetched, got, &fh,
					     &n) != NTL_OK ||
			    n != N_FETCH) {
				return "TC-105 the fetched message opens";
			}
			if (memcmp(g_fetched + 14, g_list, N_FETCH) != 0) {
				return "TC-105 the payload is the 464 oldest changes";
			}
		}
	}
	return NULL;
}
