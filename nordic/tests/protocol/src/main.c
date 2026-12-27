/*
 * NTL 1.0.0 conformance suite — ztest wrapper over src/ntl/ntl_vectors.c.
 *
 * One ztest case per entry of the vector table of ntl_vectors.c: the vectors
 * V1 ... V6 and the negative cases of spec/scripts/ntl-vectors.json, the
 * known answers TC-1 ... TC-21, and the core-on-a-wire cases S-* of
 * state.md §6. The vector functions are the same the application's boot
 * self-test runs (CONFIG_NTL_SELFTEST).
 *
 * Two cases use the platform's random generator directly: its failure
 * (TC-95) and the UUID octet order (REQ-G-1).
 */

#include <zephyr/ztest.h>

#include <string.h>

#include "ntl/ntl_ble.h"
#include <zephyr/sys/printk.h>
#include "ntl/ntl_p256.h"
#include "ntl/ntl_bytes.h"
#include "ntl/ntl_codec.h"
#include "ntl/ntl_crypto.h"
#include "ntl/ntl_registry.h"
#include "ntl/ntl_session.h"
#include "ntl/ntl_store.h"
#include "ntl/ntl_vectors.h"

/* The platform's random generator (REQ-C-12). A fixed, non-zero sequence is
 * enough for the vector functions (they do not depend on the values drawn;
 * the exact octets of the vectors are checked by the cases with their own
 * values). fail_random makes it fail, as TC-95 asks. */
static uint32_t rand_state;
static int fail_random;

int ntl_random(uint8_t *out, size_t len)
{
	if (fail_random || ntl_vector_random_fail()) {
		return -1;
	}
	for (size_t i = 0; i < len; i++) {
		rand_state++;
		out[i] = (uint8_t)((rand_state & 0x3Fu) + 1u);
	}
	return 0;
}

static void ntl_before(void *fixture)
{
	(void)fixture;
	fail_random = 0;
	zassert_equal(ntl_crypto_init(), NTL_OK, "psa_crypto_init");
}

static void run_vector(const char *name)
{
	int rc = ntl_vector_run(name);

	zassert_equal(rc, 0, "%s failed at: %s", name, ntl_vector_fail_reason());
}

ZTEST(ntl_protocol, test_tc01_ecdh_p256_known_answer) { run_vector("TC-1"); }
ZTEST(ntl_protocol, test_tc02_key_schedule) { run_vector("TC-2"); }
ZTEST(ntl_protocol, test_tc04_hkdf_rfc5869) { run_vector("TC-4"); }
ZTEST(ntl_protocol, test_tc05_aes_gcm_with_aad) { run_vector("TC-5"); }
ZTEST(ntl_protocol, test_tc06_aes_gcm_empty) { run_vector("TC-6"); }
ZTEST(ntl_protocol, test_tc07_tag_rejection) { run_vector("TC-7"); }
ZTEST(ntl_protocol, test_tc21_demo_registry) { run_vector("TC-21"); }

ZTEST(ntl_protocol, test_v1_empty_data) { run_vector("V1"); }
ZTEST(ntl_protocol, test_v2_twelve_octets) { run_vector("V2"); }
ZTEST(ntl_protocol, test_v3_pieces) { run_vector("V3"); }
ZTEST(ntl_protocol, test_v4_fetched_data) { run_vector("V4"); }
ZTEST(ntl_protocol, test_v5_not_ready) { run_vector("V5"); }
ZTEST(ntl_protocol, test_v6_registry_update) { run_vector("V6"); }
/* V7 — one signed change that holds four devices (DEF-R-5), the
 * structure of its change without ECDSA, and the seven negative cases of TC-108 */
ZTEST(ntl_protocol, test_v7_registry_several_devices) { run_vector("V7"); }
ZTEST(ntl_protocol, test_v7_change_parse) { run_vector("V7-parse"); }
ZTEST(ntl_protocol, test_v7_negatives) { run_vector("V-neg7"); }
ZTEST(ntl_protocol, test_v_negatives) { run_vector("V-neg"); }

ZTEST(ntl_protocol, test_s01_exchange) { run_vector("S-01"); }
ZTEST(ntl_protocol, test_req_a27_offered_once) { run_vector("REQ-A-27"); }
ZTEST(ntl_protocol, test_s02_empty_push) { run_vector("S-02"); }
ZTEST(ntl_protocol, test_s03_nonce_checks) { run_vector("S-03"); }
ZTEST(ntl_protocol, test_s04_wired_refusals) { run_vector("S-04"); }
ZTEST(ntl_protocol, test_s05_refusal_bytes) { run_vector("S-05"); }
ZTEST(ntl_protocol, test_s06_pieces) { run_vector("S-06"); }
ZTEST(ntl_protocol, test_s07_not_ready) { run_vector("S-07"); }
ZTEST(ntl_protocol, test_s08_registry_update) { run_vector("S-08"); }
ZTEST(ntl_protocol, test_s09_give_changes) { run_vector("S-09"); }
ZTEST(ntl_protocol, test_s10_after_update) { run_vector("S-10"); }
ZTEST(ntl_protocol, test_s11_broadcast_verdicts) { run_vector("S-11"); }
ZTEST(ntl_protocol, test_s12_submit) { run_vector("S-12"); }
ZTEST(ntl_protocol, test_s13_retry) { run_vector("S-13"); }
ZTEST(ntl_protocol, test_s14_ack_and_fetch_checks) { run_vector("S-14"); }
ZTEST(ntl_protocol, test_s15_timers) { run_vector("S-15"); }
ZTEST(ntl_protocol, test_s16_loss_of_power) { run_vector("S-16"); }
ZTEST(ntl_protocol, test_s17_aad_vectors) { run_vector("S-17"); }
ZTEST(ntl_protocol, test_s18_fetched_in_pieces) { run_vector("S-18"); }
ZTEST(ntl_protocol, test_s19_w_used_up) { run_vector("S-19"); }
ZTEST(ntl_protocol, test_s20_fetched_too_many) { run_vector("S-20"); }
ZTEST(ntl_protocol, test_tc03_demo_key_pair) { run_vector("TC-3"); }
ZTEST(ntl_protocol, test_tc84_not_ready_repeated) { run_vector("TC-84"); }
/* REQ-A-25, TC-109 — the battery device decides before the fetch */
ZTEST(ntl_protocol, test_tc109_fetch_decision) { run_vector("TC-109"); }

/* the ACK without a download (DEF-M-10, REQ-M-65, REQ-M-66) — the
 * layout and the check (TC-110), a lost last ACK and the message (TC-111) */
ZTEST(ntl_protocol, test_tc110_held) { run_vector("TC-110"); }
ZTEST(ntl_protocol, test_tc111_held_lost_last_ack) { run_vector("TC-111"); }
/* a signed change with several entries — applied in one step, refused
 * as a whole when one entry is not possible, and a change of 300 entries */
ZTEST(ntl_protocol, test_t280_change_of_several_entries) { run_vector("T280-several"); }
ZTEST(ntl_protocol, test_t280_impossible_entry) { run_vector("T280-impossible"); }
#if NTL_MAX_PAYLOAD >= 65535
ZTEST(ntl_protocol, test_t280_large_change) { run_vector("T280-large"); }
#endif
ZTEST(ntl_protocol, test_t280_truncated_change) { run_vector("T280-truncated"); }
ZTEST(ntl_protocol, test_tc106_announced_payload) { run_vector("TC-106"); }
#if NTL_MAX_PAYLOAD >= 65535
ZTEST(ntl_protocol, test_tc94_largest_payload) { run_vector("TC-94"); }
#endif
ZTEST(ntl_protocol, test_tc98_ack_other_exchange) { run_vector("TC-98"); }
ZTEST(ntl_protocol, test_tc99_fetched_other_exchange) { run_vector("TC-99"); }
ZTEST(ntl_protocol, test_tc100_last_ack_other_payload) { run_vector("TC-100"); }
ZTEST(ntl_protocol, test_tc81_handler_once_after_last_piece) { run_vector("TC-81"); }
ZTEST(ntl_protocol, test_tc85_not_ready_limit) { run_vector("TC-85"); }
ZTEST(ntl_protocol, test_tc86_message_numbers) { run_vector("TC-86"); }
ZTEST(ntl_protocol, test_tc103_api) { run_vector("TC-103"); }
ZTEST(ntl_protocol, test_tc95c_n_draw_fails) { run_vector("TC-95(c)"); }
ZTEST(ntl_protocol, test_req_m_2_advertising_data) { run_vector("AD (REQ-M-2)"); }


/* the further cases of the test table, each as a case of its own
 * (the vector of the same name in ntl_vectors.c; "TC-n (1.0.0)" is the check
 * of the old case n with the octets and messages of 1.0.0). */
ZTEST(ntl_protocol, test_tc09_data_message) { run_vector("TC-9 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc10_record_decode_and_lengths) { run_vector("TC-10 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc11_registry_v2_validator) { run_vector("TC-11 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc12_unknown_device) { run_vector("TC-12 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc13_broadcast_mac_and_cmac_selfcheck) { run_vector("TC-13 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc15_ack_message) { run_vector("TC-15 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc19_empty_payload) { run_vector("TC-19 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc22_session_att_answers) { run_vector("TC-22 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc23_payload_length_boundary) { run_vector("TC-23 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc23_session_lengths) { run_vector("TC-23 (session) (1.0.0)"); }
ZTEST(ntl_protocol, test_tc24_radio_outcome) { run_vector("TC-24 (1.0.0)"); }
ZTEST(ntl_protocol, test_req_s_6_transport_retry) { run_vector("REQ-S-6 (1.0.0)"); }
ZTEST(ntl_protocol, test_req_k_2_restart_and_req_k_7_link) { run_vector("REQ-K-2 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc28_wired_setup_timer) { run_vector("TC-28 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc29_wired_idle_timer) { run_vector("TC-29 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc30_battery_discover_timer) { run_vector("TC-30 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc32_nonce_frame) { run_vector("TC-32 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc33_frames_to_refuse) { run_vector("TC-33 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc35_one_nonce_per_connection) { run_vector("TC-35 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc39_position_input) { run_vector("TC-39 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc40_data_write_not_retried) { run_vector("TC-40 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc41_frames_of_req_i_8) { run_vector("TC-41 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc42_largest_message_and_payload_limit) { run_vector("TC-42 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc43_wired_checks) { run_vector("TC-43 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc44_refusals_and_missing_answers) { run_vector("TC-44 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc45_mac_retries_used_up) { run_vector("TC-45 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc46_frame_heard_twice) { run_vector("TC-46 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc47_exchange_record_154) { run_vector("TC-47 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc48_answer_before_confirm) { run_vector("TC-48 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc49_sequence_numbers_and_pairs) { run_vector("TC-49 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc50_refused_first_info_request) { run_vector("TC-50 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc52_late_answer_in_sending_and_wait_ack) { run_vector("TC-52 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc53_timeout_at_the_original_deadline) { run_vector("TC-53 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc54_other_outcomes_unchanged) { run_vector("TC-54 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc55_late_confirm_after_a_dropped_message) { run_vector("TC-55 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc56_late_answer_on_802154) { run_vector("TC-56 (1.0.0)"); }
ZTEST(ntl_protocol, test_v6_w_and_b_all_zero_codec_only) { run_vector("V6 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc62_erased_device_and_store) { run_vector("TC-62 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc63_data_with_another_w) { run_vector("TC-63 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc64_ack_other_w_other_b_other_hash) { run_vector("TC-64 (1.0.0)"); }
ZTEST(ntl_protocol, test_tc61_recorded_nonce_frame_accepted) { run_vector("TC-97"); }

/* the new cases TC-79 and TC-96; TC-105 only where the large image is
 * built (CONFIG_NTL_TEST_LARGE: NTL_MAX_PAYLOAD = 65 535, tests/protocol/src/
 * tc105.c, NTL_TEST_TC105). */
ZTEST(ntl_protocol, test_tc79_exchange_closed_half_way) { run_vector("TC-79"); }
ZTEST(ntl_protocol, test_tc96_every_message_replayed) { run_vector("TC-96"); }
#if defined(NTL_TEST_TC105)
ZTEST(ntl_protocol, test_tc105_late_battery_changes) { run_vector("TC-105"); }
#endif

/* ------------------------------------------------------------------------- */
/* TC-95: the random generator fails — a Refuse(NOT_NOW), no message         */
/* (REQ-N-14, REQ-N-15, REQ-N-16).                                            */
/* ------------------------------------------------------------------------- */

static uint8_t tc95_reg[192];
static size_t tc95_reglen;
static ntl_wired_t tc95_wired;
static uint8_t tc95_regbuf[192];

static bool tc95_registry_get(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	(void)ctx;
	if (tc95_reglen > cap) {
		return false;
	}
	memcpy(buf, tc95_reg, tc95_reglen);
	*len = tc95_reglen;
	return true;
}

static bool tc95_commit(void *ctx, const uint8_t *file, size_t len,
			uint16_t version)
{
	(void)ctx;
	(void)version;
	memcpy(tc95_reg, file, len);
	tc95_reglen = len;
	return true;
}

static const uint8_t *tc95_changes_get(void *ctx, size_t *len)
{
	(void)ctx;
	*len = 0;
	return NULL;
}

static uint32_t tc95_time(void *ctx)
{
	(void)ctx;
	return 1767225600u; /* the time of the vectors, DEF-4 */
}

static int tc95_keys(void *ctx, uint32_t peer_id, uint8_t role, uint8_t k_bw[16],
		     uint8_t k_wb[16])
{
	(void)ctx;
	(void)peer_id;
	(void)role;
	memset(k_bw, 0x33, 16);
	memset(k_wb, 0x44, 16);
	return NTL_OK;
}

ZTEST(ntl_protocol, test_tc95_random_generator_fails)
{
	ntl_registry_entry_t e[2];
	ntl_store_t store;
	ntl_wired_config_t cfg;
	ntl_battery_t battery;
	ntl_battery_config_t bcfg;
	ntl_wevent_t wev;
	ntl_bevent_t bev;
	const ntl_wcommands_t *cmds;
	const ntl_bcommands_t *bcmds;
	uint8_t bcast[NTL_BROADCAST_PAYLOAD_LEN];
	bool refused = false;
	bool sent = false;
	int rc;

	/* a valid compressed P-256 point (the generator G): the registry
	 * encode checks the key of an entry (REQ-R-6) */
	static const uint8_t g_point[33] = {
		0x03, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
		0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77,
		0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1,
		0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
	};

	memset(e, 0, sizeof(e));
	e[0].device_id = 101;
	e[0].role = NTL_REGISTRY_ROLE_WIRED;
	memcpy(e[0].public_key, g_point, sizeof(g_point));
	memset(e[0].broadcast_key, 0x11, 16);
	e[1].device_id = 202;
	e[1].role = NTL_REGISTRY_ROLE_BATTERY;
	memcpy(e[1].public_key, g_point, sizeof(g_point));
	rc = ntl_registry_encode(e, 2, 5, tc95_reg, sizeof(tc95_reg));
	zassert_equal(rc, NTL_OK, "registry encode (%d)", rc);
	tc95_reglen = 10 + 70 + 54;

	memset(&store, 0, sizeof(store));
	store.registry_get = tc95_registry_get;
	store.registry_commit = tc95_commit;
	store.changes_get = tc95_changes_get;

	memset(&cfg, 0, sizeof(cfg));
	cfg.own_id = 101;
	cfg.registry_buf = tc95_regbuf;
	cfg.registry_cap = sizeof(tc95_regbuf);
	cfg.keys = tc95_keys;
	cfg.time_now = tc95_time;
	cfg.store = &store;
	cfg.binding.max_piece = 64;
	cfg.binding.pulled = true;
	ntl_wired_init(&tc95_wired, &cfg);
	zassert_equal(ntl_wired_set_position(&tc95_wired, -393176, 173840), true,
		      "position");

	/* (a) the wired device's draw of W fails (REQ-N-14) */
	zassert_equal(ntl_wired_broadcast_payload(&tc95_wired, bcast), NTL_OK,
		      "broadcast");
	memset(&wev, 0, sizeof(wev));
	wev.type = NTL_WEV_EXCHANGE_OPENED;
	(void)ntl_wired_handle(&tc95_wired, &wev);
	fail_random = 1;
	memset(&wev, 0, sizeof(wev));
	wev.type = NTL_WEV_REQUESTED;
	wev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
	cmds = ntl_wired_handle(&tc95_wired, &wev);
	fail_random = 0;
	for (size_t i = 0; i < cmds->count; i++) {
		if (cmds->cmd[i].type == NTL_WCMD_REFUSE &&
		    cmds->cmd[i].code == (uint32_t)NTL_REFUSE_NOT_NOW) {
			refused = true;
		}
		if (cmds->cmd[i].type == NTL_WCMD_SEND_MESSAGE) {
			sent = true;
		}
	}
	zassert_true(refused, "a failing generator is Refuse(NOT_NOW)");
	zassert_false(sent, "no nonce message is built");
	zassert_equal(ntl_wired_state(&tc95_wired), NTL_WIRED_EXCHANGE_OPEN,
		      "the state is unchanged");
	zassert_true(ntl_wired_broadcast_payload(&tc95_wired, bcast) != NTL_OK,
		     "no broadcast while the exchange is open");

	/* (b) the battery's draw of B fails: no data message, outcome PROTOCOL */
	memset(&bcfg, 0, sizeof(bcfg));
	bcfg.own_id = 202;
	bcfg.registry_buf = tc95_regbuf;
	bcfg.registry_cap = sizeof(tc95_regbuf);
	bcfg.keys = tc95_keys;
	bcfg.store = &store;
	bcfg.binding.max_piece = 64;
	bcfg.binding.pulled = true;
	bcfg.params.read_timeout_ms = 5000;
	bcfg.params.write_timeout_ms = 5000;
	bcfg.params.ack_timeout_ms = 5000;
	bcfg.params.cooldown_ms = 8000;
	ntl_battery_init(&battery, &bcfg);
	/* the wired device is closed first: the battery opens a fresh exchange */
	memset(&wev, 0, sizeof(wev));
	wev.type = NTL_WEV_EXCHANGE_CLOSED;
	(void)ntl_wired_handle(&tc95_wired, &wev);
	if (ntl_wired_state(&tc95_wired) != NTL_WIRED_BROADCASTING) {
		zassert_equal(ntl_wired_handle(&tc95_wired, NULL)->count, 0,
			      "quiet after the close");
	}
	zassert_equal(ntl_battery_submit(&battery, (const uint8_t *)"NTL1 data 12",
					 12),
		      NTL_OK, "submit");
	zassert_equal(ntl_wired_broadcast_payload(&tc95_wired, bcast), NTL_OK,
		      "broadcast 2");
	zassert_equal(ntl_battery_on_broadcast(&battery, bcast,
					       sizeof(bcast), NULL, 0, -40),
		      NTL_VERDICT_ACCEPT, "accept");
	memset(&bev, 0, sizeof(bev));
	bev.type = NTL_BEV_EXCHANGE_OPENED;
	bcmds = ntl_battery_handle(&battery, &bev);
	(void)bcmds;
	/* a nonce message of the wired device, then fail the draw of B */
	{
		uint8_t msg[21];

		memset(&wev, 0, sizeof(wev));
		wev.type = NTL_WEV_EXCHANGE_OPENED;
		(void)ntl_wired_handle(&tc95_wired, &wev);
		memset(&wev, 0, sizeof(wev));
		wev.type = NTL_WEV_REQUESTED;
		wev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
		cmds = ntl_wired_handle(&tc95_wired, &wev);
		sent = false;
		for (size_t i = 0; i < cmds->count; i++) {
			if (cmds->cmd[i].type == NTL_WCMD_SEND_MESSAGE &&
			    cmds->cmd[i].len == 21) {
				memcpy(msg, cmds->cmd[i].data, 21);
				sent = true;
			}
		}
		zassert_true(sent, "the nonce message");
		memset(&bev, 0, sizeof(bev));
		bev.type = NTL_BEV_MESSAGE_RECEIVED;
		bev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
		bev.data = msg;
		bev.len = 21;
		fail_random = 1;
		bcmds = ntl_battery_handle(&battery, &bev);
		fail_random = 0;
		sent = false;
		refused = false;
		for (size_t i = 0; i < bcmds->count; i++) {
			if (bcmds->cmd[i].type == NTL_BCMD_SEND_MESSAGE) {
				sent = true;
			}
			if (bcmds->cmd[i].type == NTL_BCMD_REPORT_OUTCOME &&
			    (uint32_t)bcmds->cmd[i].arg ==
				    (uint32_t)NTL_OUTCOME_PROTOCOL) {
				refused = true;
			}
		}
		zassert_false(sent, "no data message is built with a failing B");
		zassert_true(refused, "the outcome is PROTOCOL");
	}
}

/* REQ-G-1: the 128-bit UUID is on the air with its octets reversed. */
ZTEST(ntl_protocol, test_req_g_1_uuid_wire_order)
{
	const uint8_t uuid[16] = { 0x12, 0x34, 0x56, 0x78, 0x12, 0x34,
				   0x56, 0x78, 0x12, 0x34, 0x56, 0x78,
				   0x9a, 0xbc, 0xde, 0xf0 };
	uint8_t wire[16];

	ntl_ble_uuid128_wire_order(uuid, wire);
	zassert_equal(wire[0], 0xf0, "the last octet of the UUID is first");
	zassert_equal(wire[15], 0x12, "the first octet is last");
}

/* ---------------------------------------------------------------------- */
/* The stack probes of the role work threads : the paths of an exchange fit into the stack of the  */
/* thread that runs them. The adapters run the core on their work threads  */
/* (CONFIG_NTL_WIRED_WORK_STACK_SIZE, CONFIG_NTL_BATTERY_WORK_STACK_SIZE;  */
/* nordic/Kconfig: default 4096), so each probe runs the path in a       */
/* thread of PROBE_STACK_SIZE (CONFIG_NTL_WORK_STACK_SIZE of this test     */
/* image, 4096), measures the high-water mark with                     */
/* k_thread_stack_space_get() and requires a quarter of the stack unused, */
/*. The cryptography is the real one (PSA).      */
/* ---------------------------------------------------------------------- */

#define PROBE_STACK_SIZE CONFIG_NTL_WORK_STACK_SIZE

/* The demo keys of conformance §2.1 and §3 (the same as the vectors). */
#define PROBE_D_WIRED \
	"000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5"
#define PROBE_D_BATTERY \
	"000000005a6b7c8d9eafb0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b"
#define PROBE_PUB_WIRED \
	"021c4e364de9b0dae6d5cfd5f1aee849548c982529a17187ef4144828db1154f24"
#define PROBE_PUB_BATTERY \
	"034081abe6356bd585b3fe8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba758"
#define PROBE_PLATFORM_PUB \
	"03bd629835defd5cb0f5470b7c8e34147b2baa6f2fdb61ce578f271c921b9f48f7"
#define PROBE_K_BC "00112233445566778899aabbccddeeff"
#define PROBE_K_BW "20e3f93df46fafa16c8315777f6a8613"
#define PROBE_K_WB "c36967cb54bb0b86b7707a09fb6fa3e9"

/* the two signed changes of V6 (conformance §2.1): 5 -> 6 adds battery 303,
 * 6 -> 7 adds wired 102 */
#define PROBE_CHANGE0 \
	"050006000100010000012f01034081abe6356bd585b3fe8a764fe0c2fa5a3b3c" \
	"232a8a041f9b9b2e4f092ba75800000000000000000000000000000000bfa4d4" \
	"2a8ae59e134eb5ddebf99efecf623d32d8138c02be801bd5aade4856dc8f6ff5" \
	"acb780e5ff8eaceb41bfdda3ac208ca443a929b696ecff3e860e9e5578"
#define PROBE_CHANGE1 \
	"060007000100010000006600021c4e364de9b0dae6d5cfd5f1aee849548c9825" \
	"29a17187ef4144828db1154f24d1e2f3a4b5c697880011223344556677001122" \
	"33445566778899aabbccddeeff2c294c7b402b975642c34c2b2cd8da3883fd54" \
	"eb5fbf0eafcd8f47608a8903e897a4aa725727ed56975c6f0ef95624003d3938" \
	"cd7714dc44181dd381276c8f6e"

static size_t probe_hex(const char *hex, uint8_t *out, size_t cap)
{
	size_t n = 0;

	while (hex[0] != '\0' && hex[1] != '\0' && n < cap) {
		unsigned v = 0;

		for (int k = 0; k < 2; k++) {
			char c = hex[k];
			unsigned d;

			if (c >= '0' && c <= '9') {
				d = (unsigned)(c - '0');
			} else if (c >= 'a' && c <= 'f') {
				d = (unsigned)(c - 'a' + 10);
			} else {
				return n;
			}
			v = v * 16u + d;
		}
		out[n++] = (uint8_t)v;
		hex += 2;
	}
	return n;
}

/* the probe store, in RAM: the registry file and its version, no kept
 * changes, the platform public key */
static uint8_t probe_reg[512]; /* the demo registry plus the entries of changes */
static size_t probe_reglen;
static uint16_t probe_reg_version;
static int probe_commits;
static uint8_t probe_wbuf[512];
static uint8_t probe_bbuf[512];

static bool probe_registry_get(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	(void)ctx;
	if (probe_reglen == 0 || probe_reglen > cap) {
		return false;
	}
	memcpy(buf, probe_reg, probe_reglen);
	*len = probe_reglen;
	return true;
}

static bool probe_registry_commit(void *ctx, const uint8_t *file, size_t len,
				  uint16_t version)
{
	(void)ctx;
	if (len > sizeof(probe_reg)) {
		return false;
	}
	memcpy(probe_reg, file, len);
	probe_reglen = len;
	probe_reg_version = version;
	probe_commits++;
	return true;
}

static const uint8_t *probe_changes_get(void *ctx, size_t *len)
{
	(void)ctx;
	*len = 0;
	return NULL;
}

static bool probe_changes_append(void *ctx, const uint8_t *list, size_t len)
{
	(void)ctx;
	(void)list;
	(void)len;
	return false;
}

static bool probe_pkey_get(void *ctx, uint8_t out[33])
{
	(void)ctx;
	return probe_hex(PROBE_PLATFORM_PUB, out, 33) == 33;
}

static bool probe_pkey_put(void *ctx, const uint8_t key[33])
{
	(void)ctx;
	(void)key;
	return false;
}

static ntl_store_t probe_store = {
	.registry_get = probe_registry_get,
	.registry_commit = probe_registry_commit,
	.changes_get = probe_changes_get,
	.changes_append = probe_changes_append,
	.platform_key_get = probe_pkey_get,
	.platform_key_put = probe_pkey_put,
	.ctx = NULL,
};

/* the demo registry of conformance §3 (101 wired, 202 battery) at `version` */
static int probe_registry_build(uint16_t version)
{
	ntl_registry_entry_t e[2];

	memset(e, 0, sizeof(e));
	e[0].device_id = 101u;
	e[0].role = NTL_REGISTRY_ROLE_WIRED;
	e[1].device_id = 202u;
	e[1].role = NTL_REGISTRY_ROLE_BATTERY;
	if (probe_hex(PROBE_PUB_WIRED, e[0].public_key, 33) != 33 ||
	    probe_hex(PROBE_PUB_BATTERY, e[1].public_key, 33) != 33 ||
	    probe_hex("1234567812345678123456789abcdef0", e[0].service_uuid,
		      16) != 16 ||
	    probe_hex(PROBE_K_BC, e[0].broadcast_key, 16) != 16) {
		return -1;
	}
	if (ntl_registry_encode(e, 2u, version, probe_reg, sizeof(probe_reg)) !=
	    NTL_OK) {
		return -2;
	}
	probe_reglen = 10u + 70u + 54u;
	probe_reg_version = version;
	probe_commits = 0;
	return 0;
}

static ntl_wired_t probe_wired;
static ntl_battery_t probe_battery;

/* the key provider of the probes: the derivation of REQ-C-2 and REQ-C-3,
 * cached as the adapters cache the keys at boot (REQ-C-4) */
typedef struct {
	const char *name;
	const char *own_priv;
	const char *peer_pub;
	uint32_t peer_id;
	uint8_t peer_role;
} probe_keys_t;

static const probe_keys_t k_probe_wired = {
	"wired", PROBE_D_WIRED, PROBE_PUB_BATTERY, 202u,
	NTL_REGISTRY_ROLE_BATTERY
};
static const probe_keys_t k_probe_battery = {
	"battery", PROBE_D_BATTERY, PROBE_PUB_WIRED, 101u,
	NTL_REGISTRY_ROLE_WIRED
};

static bool probe_cache_valid;
static uint32_t probe_cache_peer;
static uint8_t probe_cache_role;
static uint8_t probe_cache_bw[16];
static uint8_t probe_cache_wb[16];

static uint32_t probe_time_now(void *ctx)
{
	(void)ctx;
	return 1767225600u;
}

static int probe_keys_derive(const probe_keys_t *k, uint32_t peer_id,
			     uint8_t role_required, uint8_t k_bw[16],
			     uint8_t k_wb[16])
{
	uint8_t priv[32], comp[33], pub[65], z[32];
	int rc;

	if (k == NULL || peer_id != k->peer_id ||
	    role_required != k->peer_role) {
		return NTL_ERR_NOT_FOUND;
	}
	if (probe_hex(k->own_priv, priv, sizeof(priv)) != 32 ||
	    probe_hex(k->peer_pub, comp, sizeof(comp)) != 33) {
		return NTL_ERR_FORMAT;
	}
	rc = ntl_p256_decompress(comp, pub);
	if (rc == NTL_OK) {
		rc = ntl_ecdh_shared_secret(priv, pub, z);
	}
	if (rc == NTL_OK) {
		rc = ntl_key_schedule(z, k_bw, k_wb);
	}
	ntl_memzero(z, sizeof(z));
	return rc;
}

static int probe_keys_get(void *ctx, uint32_t peer_id, uint8_t role_required,
			  uint8_t k_bw[16], uint8_t k_wb[16])
{
	int rc;

	if (probe_cache_valid && probe_cache_peer == peer_id &&
	    probe_cache_role == role_required) {
		memcpy(k_bw, probe_cache_bw, 16);
		memcpy(k_wb, probe_cache_wb, 16);
		return NTL_OK;
	}
	rc = probe_keys_derive(ctx, peer_id, role_required, k_bw, k_wb);
	if (rc == NTL_OK) {
		probe_cache_valid = true;
		probe_cache_peer = peer_id;
		probe_cache_role = role_required;
		memcpy(probe_cache_bw, k_bw, 16);
		memcpy(probe_cache_wb, k_wb, 16);
	}
	return rc;
}

/* the key provider of a device that reads the peer's public key out of its
 * registry (the derivation of a peer that was not known before) */
static int probe_reg_keys_get(void *ctx, uint32_t peer_id,
			      uint8_t role_required, uint8_t k_bw[16],
			      uint8_t k_wb[16])
{
	const char *own_priv = ctx;
	ntl_registry_t reg;
	ntl_registry_entry_t e;
	uint8_t priv[32], pub[65], z[32];
	int rc;

	if (own_priv == NULL ||
	    ntl_registry_decode(probe_reg, probe_reglen, &reg) != NTL_OK ||
	    ntl_registry_lookup(&reg, peer_id, role_required, &e) != NTL_OK) {
		return NTL_ERR_NOT_FOUND;
	}
	if (probe_hex(own_priv, priv, sizeof(priv)) != 32 ||
	    ntl_registry_public_key(&e, pub) != NTL_OK) {
		return NTL_ERR_FORMAT;
	}
	rc = ntl_ecdh_shared_secret(priv, pub, z);
	if (rc == NTL_OK) {
		rc = ntl_key_schedule(z, k_bw, k_wb);
	}
	ntl_memzero(z, sizeof(z));
	return rc;
}

static void probe_batt_params(struct ntl_battery_config *p)
{
	memset(p, 0, sizeof(*p));
	p->read_timeout_ms = 5000u;
	p->write_timeout_ms = 5000u;
	p->ack_timeout_ms = 5000u;
	p->cooldown_ms = 8000u;
	p->retry_max = 2u;
	p->not_ready_max = 2u;
	p->not_ready_wait_ms = 2000u;
}

/* the broadcast of the demo wired device 101 (conformance §2.1, V2) */
static int probe_broadcast(uint8_t out[24])
{
	ntl_record_t r;
	uint8_t k_bc[16];

	if (probe_hex(PROBE_K_BC, k_bc, 16) != 16) {
		return -1;
	}
	memset(&r, 0, sizeof(r));
	r.device_id = 101u;
	r.time = 1767225600u;
	r.latitude_e4 = -393176;
	r.longitude_e4 = 173840;
	return ntl_broadcast_payload_encode(&r, k_bc, out) == NTL_OK ? 0 : -2;
}

/* A battery device (in probe_battery) with the demo registry; returns 0 or a
 * negative code. */
static int probe_battery_init(void)
{
	ntl_battery_config_t cfg;

	if (probe_registry_build(5u) != 0) {
		return -1;
	}
	memset(&cfg, 0, sizeof(cfg));
	cfg.own_id = 202u;
	cfg.registry_buf = probe_bbuf;
	cfg.registry_cap = sizeof(probe_bbuf);
	cfg.keys = probe_keys_get;
	cfg.key_ctx = (void *)&k_probe_battery;
	cfg.store = &probe_store;
	probe_batt_params(&cfg.params);
	cfg.binding.max_piece = 244u;
	cfg.binding.pulled = true;
	ntl_battery_init(&probe_battery, &cfg);
	return 0;
}

/* Brings the battery device of probe_battery to WAIT_ACK: the broadcast of
 * 101, the nonce message, the data message sent. Returns 0 or a negative
 * code. */
static int probe_battery_to_wait_ack(void)
{
	const ntl_bcommands_t *bc;
	ntl_bevent_t ev;
	uint8_t bcast[24];
	const char *w_hex = "0102030405060708";
	uint8_t k_bc[16];
	const uint8_t payload[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };

	if (probe_broadcast(bcast) != 0 ||
	    probe_hex(PROBE_K_BC, k_bc, 16) != 16) {
		return -1;
	}
	if (ntl_battery_submit(&probe_battery, payload, sizeof(payload)) !=
	    NTL_OK) {
		return -2;
	}
	if (ntl_battery_on_broadcast(&probe_battery, bcast, sizeof(bcast), NULL,
				     0, -40) != NTL_VERDICT_ACCEPT) {
		return -3;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_EXCHANGE_OPENED;
	bc = ntl_battery_handle(&probe_battery, &ev);
	if (bc == NULL) {
		return -4;
	}
	/* the nonce message of the wired device 101 */
	{
		uint8_t w[8];
		uint8_t msg[21];

		probe_hex(w_hex, w, 8);
		if (ntl_nonce_message_encode(NTL_PROTOCOL_VERSION, 101u, w,
					     k_bc, msg) != NTL_OK) {
			return -5;
		}
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_BEV_MESSAGE_RECEIVED;
		ev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
		ev.data = msg;
		ev.len = 21u;
		bc = ntl_battery_handle(&probe_battery, &ev);
		if (bc == NULL) {
			return -6;
		}
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_DELIVERED;
	ev.kind = (uint8_t)NTL_KIND_DATA;
	bc = ntl_battery_handle(&probe_battery, &ev);
	if (bc == NULL || ntl_battery_state(&probe_battery) !=
				  NTL_BATTERY_WAIT_ACK) {
		return -7;
	}
	return 0;
}

/* The ACK of the data message (message number `number`) for the battery's
 * current exchange. */
static int probe_ack_message(uint16_t number, uint8_t out[18])
{
	const uint8_t payload[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
	uint8_t k_bw[16], k_wb[16], hash[32], w[8];

	if (probe_keys_get((void *)&k_probe_battery, 101u,
			   NTL_REGISTRY_ROLE_WIRED, k_bw, k_wb) != NTL_OK) {
		return -1;
	}
	if (probe_hex("0102030405060708", w, 8) != 8 ||
	    ntl_sha256(payload, sizeof(payload), hash) != NTL_OK) {
		return -2;
	}
	if (ntl_ack_seal(k_wb, probe_battery.b, 101u, w, hash, number, out) !=
	    NTL_OK) {
		return -3;
	}
	ntl_memzero(k_bw, sizeof(k_bw));
	ntl_memzero(k_wb, sizeof(k_wb));
	return 0;
}

/* (1) wired DATA-write path: the wired device receives the data message of a
 * battery (the pieces, the tag, the ACK). */
static int probe_wired_data_path(void)
{
	ntl_wired_config_t cfg;
	ntl_wevent_t ev;
	const ntl_wcommands_t *wc;
	uint8_t w[8], b[12], payload[12], msg[64];
	uint8_t k_bw[16], k_wb[16];
	bool ack = false;

	if (probe_keys_get((void *)&k_probe_wired, 202u,
			   NTL_REGISTRY_ROLE_BATTERY, k_bw, k_wb) != NTL_OK) {
		return -1;
	}
	if (probe_registry_build(5u) != 0) {
		return -2;
	}
	memset(&cfg, 0, sizeof(cfg));
	cfg.own_id = 101u;
	cfg.registry_buf = probe_wbuf;
	cfg.registry_cap = sizeof(probe_wbuf);
	cfg.keys = probe_keys_get;
	cfg.key_ctx = (void *)&k_probe_wired;
	cfg.store = &probe_store;
	cfg.time_now = probe_time_now;
	cfg.params.broadcast_period_ms = 1000u;
	cfg.params.broadcast_restart_after_exchange_ms = 2000u;
	cfg.binding.max_piece = 244u;
	cfg.binding.pulled = true;
	ntl_wired_init(&probe_wired, &cfg);
	if (!ntl_wired_set_position(&probe_wired, -393176, 173840)) {
		return -3;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_EXCHANGE_OPENED;
	(void)ntl_wired_handle(&probe_wired, &ev);
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_REQUESTED;
	ev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
	wc = ntl_wired_handle(&probe_wired, &ev);
	if (wc == NULL || !probe_wired.has_w) {
		return -4;
	}
	memcpy(w, probe_wired.w, 8);
	memset(b, 0x33, sizeof(b));
	memset(payload, 0x11, sizeof(payload));
	if (ntl_data_seal(k_bw, 202u, 5u, b, 101u, w, payload,
			  sizeof(payload), msg, sizeof(msg)) != NTL_OK) {
		return -5;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_DATA;
	ev.data = msg;
	ev.len = NTL_DATA_OVERHEAD + sizeof(payload);
	wc = ntl_wired_handle(&probe_wired, &ev);
	for (size_t i = 0; wc != NULL && i < wc->count; i++) {
		if (wc->cmd[i].type == NTL_WCMD_SEND_MESSAGE &&
		    wc->cmd[i].kind == (uint8_t)NTL_KIND_ACK &&
		    wc->cmd[i].len == NTL_ACK_LEN) {
			ack = true;
		}
	}
	ntl_memzero(k_bw, sizeof(k_bw));
	ntl_memzero(k_wb, sizeof(k_wb));
	return ack ? 0 : -6;
}

/* (2) battery ACK path: the battery verifies the ACK of its data message. */
static int probe_battery_ack_path(void)
{
	ntl_bevent_t ev;
	const ntl_bcommands_t *bc;
	uint8_t k_bw[16], k_wb[16], ack[NTL_ACK_LEN];
	bool ok = false;

	if (probe_keys_get((void *)&k_probe_battery, 101u,
			   NTL_REGISTRY_ROLE_WIRED, k_bw, k_wb) != NTL_OK) {
		return -1;
	}
	ntl_memzero(k_bw, sizeof(k_bw));
	ntl_memzero(k_wb, sizeof(k_wb));
	if (probe_battery_init() != 0 || probe_battery_to_wait_ack() != 0) {
		return -2;
	}
	if (probe_ack_message(0u, ack) != 0) {
		return -3;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_ACK;
	ev.data = ack;
	ev.len = NTL_ACK_LEN;
	bc = ntl_battery_handle(&probe_battery, &ev);
	for (size_t i = 0; bc != NULL && i < bc->count; i++) {
		if (bc->cmd[i].type == NTL_BCMD_REPORT_OUTCOME &&
		    bc->cmd[i].arg == (uint64_t)NTL_OUTCOME_OK) {
			ok = true;
		}
	}
	return ok ? 0 : -4;
}

/* (3) battery broadcast path: the acceptance rule of a broadcast (the code
 * under K_bc, the verdict) and the candidate with its open command. */
static int probe_battery_broadcast_path(void)
{
	uint8_t bcast[24];
	const uint8_t payload[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
	const ntl_bcommands_t *bc;
	bool open = false;

	if (probe_battery_init() != 0 || probe_broadcast(bcast) != 0) {
		return -1;
	}
	if (ntl_battery_submit(&probe_battery, payload,
			       sizeof(payload)) != NTL_OK) {
		return -2;
	}
	if (ntl_battery_on_broadcast(&probe_battery, bcast, sizeof(bcast),
				     NULL, 0, -57) != NTL_VERDICT_ACCEPT) {
		return -3;
	}
	bc = &probe_battery.out;
	for (size_t i = 0; bc != NULL && i < bc->count; i++) {
		if (bc->cmd[i].type == NTL_BCMD_OPEN_EXCHANGE) {
			open = true;
		}
	}
	if (ntl_battery_state(&probe_battery) != NTL_BATTERY_CANDIDATE) {
		return -4;
	}
	return open ? 0 : -5;
}

/* (4) the key derivation path itself (REQ-C-2, REQ-C-3). */
static int probe_keys_derivation_path(void)
{
	uint8_t k_bw[16], k_wb[16];

	probe_cache_valid = false;
	if (probe_keys_derive(&k_probe_wired, k_probe_wired.peer_id,
			      k_probe_wired.peer_role, k_bw, k_wb) != NTL_OK) {
		return -1;
	}
	if (probe_hex(PROBE_K_BW, k_bw, 16) != 16 ||
	    probe_hex(PROBE_K_WB, k_wb, 16) != 16) {
		return -2;
	}
	/* the schedule gives the keys of the vectors: Z -> K_BW, K_WB */
	{
		uint8_t exp_bw[16], exp_wb[16];

		if (probe_hex(PROBE_K_BW, exp_bw, 16) != 16 ||
		    probe_hex(PROBE_K_WB, exp_wb, 16) != 16 ||
		    memcmp(k_bw, exp_bw, 16) != 0 ||
		    memcmp(k_wb, exp_wb, 16) != 0) {
			return -3;
		}
	}
	ntl_memzero(k_bw, sizeof(k_bw));
	ntl_memzero(k_wb, sizeof(k_wb));
	return 0;
}

/* (5) the battery applies a signed registry change: the fetched list is the
 * signed change 5 -> 6 of V6; the battery verifies the ECDSA signature with
 * the platform public key and commits the new registry (REQ-R-17, REQ-R-18). */
static int probe_battery_registry_change(void)
{
	ntl_bevent_t ev;
	const ntl_bcommands_t *bc;
	uint8_t k_bw[16], k_wb[16], ack[NTL_ACK_LEN], nn[12], fm[256];
	uint8_t change[160];
	size_t clen;

	if (probe_battery_init() != 0 || probe_battery_to_wait_ack() != 0) {
		return -1;
	}
	if (probe_ack_message((uint16_t)NTL_REGISTRY_UPDATE_MESSAGE_NUMBER,
			      ack) != 0) {
		return -2;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_ACK;
	ev.data = ack;
	ev.len = NTL_ACK_LEN;
	(void)ntl_battery_handle(&probe_battery, &ev);
	/* the fetched data: the signed change 5 -> 6, message number 65 535 */
	clen = probe_hex(PROBE_CHANGE0, change, sizeof(change));
	if (clen != 125u) { /* the battery add of V6: 6 + 1 + 54 + 64 */
		return -3;
	}
	if (probe_keys_get((void *)&k_probe_battery, 101u,
			   NTL_REGISTRY_ROLE_WIRED, k_bw, k_wb) != NTL_OK) {
		return -4;
	}
	memset(nn, 0x77, sizeof(nn));
	if (ntl_fetched_seal(k_wb, nn, 101u, 202u, probe_battery.b,
			     (uint16_t)NTL_REGISTRY_UPDATE_MESSAGE_NUMBER,
			     change, clen, fm, sizeof(fm)) != NTL_OK) {
		return -5;
	}
	ntl_memzero(k_wb, sizeof(k_wb));
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_FETCHED_DATA;
	ev.data = fm;
	ev.len = (size_t)NTL_FETCH_OVERHEAD + clen;
	bc = ntl_battery_handle(&probe_battery, &ev);
	if (bc == NULL) {
		return -6;
	}
	if (probe_commits != 1 || probe_reg_version != 6u) {
		return -7;
	}
	ntl_memzero(k_bw, sizeof(k_bw));
	return 0;
}

/* (6) the derivation of a new peer's keys right after the change that added
 * it: the change 6 -> 7 of V6 adds the wired device 102; after the battery
 * applied it the battery derives the keys of peer 102 out of its registry. */
static int probe_battery_keys_after_change(void)
{
	ntl_bevent_t ev;
	/* The two changes are 266 octets (checked below). The buffers of this
	 * stand-in for the wired device lie on the measured stack: they are
	 * no larger than the message. */
	uint8_t k_bw[16], k_wb[16], ack[NTL_ACK_LEN], nn[12];
	uint8_t fm[NTL_FETCH_OVERHEAD + 266u];
	uint8_t list[266];
	size_t total, c1;

	if (probe_battery_init() != 0 || probe_battery_to_wait_ack() != 0) {
		return -1;
	}
	if (probe_ack_message((uint16_t)NTL_REGISTRY_UPDATE_MESSAGE_NUMBER,
			      ack) != 0) {
		return -2;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_ACK;
	ev.data = ack;
	ev.len = NTL_ACK_LEN;
	(void)ntl_battery_handle(&probe_battery, &ev);
	c1 = probe_hex(PROBE_CHANGE0, list, sizeof(list));
	total = c1 + probe_hex(PROBE_CHANGE1, list + c1, sizeof(list) - c1);
	if (c1 != 125u || total != 266u) {
		return -3;
	}
	if (probe_keys_get((void *)&k_probe_battery, 101u,
			   NTL_REGISTRY_ROLE_WIRED, k_bw, k_wb) != NTL_OK) {
		return -4;
	}
	memset(nn, 0x77, sizeof(nn));
	if (ntl_fetched_seal(k_wb, nn, 101u, 202u, probe_battery.b,
			     (uint16_t)NTL_REGISTRY_UPDATE_MESSAGE_NUMBER,
			     list, total, fm, sizeof(fm)) != NTL_OK) {
		return -5;
	}
	ntl_memzero(k_wb, sizeof(k_wb));
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_FETCHED_DATA;
	ev.data = fm;
	ev.len = (size_t)NTL_FETCH_OVERHEAD + total;
	(void)ntl_battery_handle(&probe_battery, &ev);
	if (probe_reg_version != 7u) {
		return -6;
	}
	/* REQ-C-2, REQ-C-3: the keys of the new peer 102, out of the registry */
	probe_cache_valid = false;
	if (probe_reg_keys_get((void *)PROBE_D_BATTERY, 102u,
			       NTL_REGISTRY_ROLE_WIRED, k_bw, k_wb) != NTL_OK) {
		return -7;
	}
	if (probe_hex(PROBE_K_BW, k_bw, 16) != 16 ||
	    probe_hex(PROBE_K_WB, k_wb, 16) != 16) {
		return -8;
	}
	ntl_memzero(k_bw, sizeof(k_bw));
	ntl_memzero(k_wb, sizeof(k_wb));
	return 0;
}

K_THREAD_STACK_DEFINE(probe_stack, PROBE_STACK_SIZE);
static struct k_thread probe_thread_data;
static int (*probe_fn)(void);
static size_t probe_unused;
static int probe_rc;

static void probe_entry(void *p1, void *p2, void *p3)
{
	(void)p1;
	(void)p2;
	(void)p3;

	probe_rc = probe_fn();
	(void)k_thread_stack_space_get(k_current_get(), &probe_unused);
}

/* Runs `fn` in a thread of PROBE_STACK_SIZE, prints the measured high-water
 * mark and requires a quarter of the stack unused. */
static void probe_run(int (*fn)(void), const char *what)
{
	k_tid_t tid;

	probe_fn = fn;
	probe_rc = -100;
	probe_unused = 0;
	tid = k_thread_create(&probe_thread_data, probe_stack,
			      K_THREAD_STACK_SIZEOF(probe_stack), probe_entry,
			      NULL, NULL, NULL, K_PRIO_PREEMPT(0), 0,
			      K_NO_WAIT);
	(void)k_thread_join(tid, K_FOREVER);
	printk("NTL STACK: %s: used %zu of %d bytes, unused %zu\n", what,
	       (size_t)PROBE_STACK_SIZE - probe_unused, (int)PROBE_STACK_SIZE,
	       probe_unused);
	zassert_equal(probe_rc, 0, "%s failed (%d)", what, probe_rc);
	zassert_true(probe_unused > 0,
		     "no unused stack measured (CONFIG_INIT_STACKS=y needed)");
	zassert_true(probe_unused >= PROBE_STACK_SIZE / 4,
		     "%s leaves %zu of %d bytes; at least a quarter is required",
		     what, probe_unused, (int)PROBE_STACK_SIZE);
}

/* Warms the key cache as the adapters do at boot: the derivation runs outside
 * the measured thread. Returns 0 or -1. */
static int probe_warm(const probe_keys_t *k)
{
	uint8_t k_bw[16], k_wb[16];

	probe_cache_valid = false;
	return probe_keys_get((void *)k, k->peer_id, k->peer_role, k_bw,
			      k_wb) == NTL_OK
		       ? 0
		       : -1;
}

ZTEST(ntl_protocol, test_wired_work_stack_data_path)
{
	zassert_equal(probe_registry_build(5u), 0, "the demo registry");
	zassert_equal(probe_warm(&k_probe_wired), 0,
		      "the probe keys were not derived");
	probe_run(probe_wired_data_path, "wired DATA path");
}

ZTEST(ntl_protocol, test_battery_work_stack_ack_path)
{
	zassert_equal(probe_registry_build(5u), 0, "the demo registry");
	zassert_equal(probe_warm(&k_probe_battery), 0,
		      "the probe keys were not derived");
	probe_run(probe_battery_ack_path, "battery ACK path");
}

ZTEST(ntl_protocol, test_battery_work_stack_broadcast_path)
{
	zassert_equal(probe_registry_build(5u), 0, "the demo registry");
	zassert_equal(probe_warm(&k_probe_battery), 0,
		      "the probe keys were not derived");
	probe_run(probe_battery_broadcast_path, "battery broadcast path");
}

ZTEST(ntl_protocol, test_keys_derivation_path_stack)
{
	probe_run(probe_keys_derivation_path,
		  "keys derivation path (REQ-C-2, REQ-C-3)");
}

ZTEST(ntl_protocol, test_battery_work_stack_registry_change)
{
	zassert_equal(probe_registry_build(5u), 0, "the demo registry");
	zassert_equal(probe_warm(&k_probe_battery), 0,
		      "the probe keys were not derived");
	probe_run(probe_battery_registry_change,
		  "battery registry change (ECDSA, commit)");
}

ZTEST(ntl_protocol, test_battery_work_stack_keys_after_change)
{
	zassert_equal(probe_registry_build(5u), 0, "the demo registry");
	zassert_equal(probe_warm(&k_probe_battery), 0,
		      "the probe keys were not derived");
	probe_run(probe_battery_keys_after_change,
		  "battery keys of the new peer after the change");
}

ZTEST_SUITE(ntl_protocol, NULL, NULL, ntl_before, NULL, NULL);
