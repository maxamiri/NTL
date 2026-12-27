/*
 * NTL firmware — the battery role over IEEE 802.15.4 (spec 1.0.0,
 * ieee802154.md §9.5, §9.7; CONFIG_NTL_ROLE_BATTERY with
 * CONFIG_NTL_RADIO_802154). See app_battery154.h.
 *
 * One thread runs the core (ntl_b154, CONFIG_NTL_BATTERY_WORK_STACK_SIZE):
 * every received frame, every transmission confirm, every timer, every
 * submission and the end of a listening window arrives in its event queue.
 * The receive callback is net_recv_data() in app_radio154.c: it only copies
 * the frame into the radio's queue. A transmission blocks until the driver
 * reports its result, and the confirm is put behind the frames that arrived
 * meanwhile: an ACK or refusal frame that arrived while the DATA frame was
 * still being retried by the radio is processed before the DATA frame's
 * confirm (REQ-S-11, §9.7).
 *
 * 1.0.0: the eight messages of DEF-7, the data message 36 + n and the
 * fetched-data message 30 + n in pieces of 103 octets (REQ-I-9), the request
 * frame 0x83 as the read (REQ-I-13), the refusal byte (0x88), the read again
 * after "not ready" (READ_FETCH); no stored value.
 */
#include "app_battery154.h"

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include "app_demo_registry.h"
#include "app_keys.h"
#include "app_radio154.h"
#include "app_store.h"
#include "ntl/ntl_154_battery.h"
#include "ntl/ntl_codec.h"
#include "ntl/ntl_frame154.h"
#include "ntl/ntl_session.h"
#if defined(CONFIG_NTL_BENCH)
#include "app_bench.h"
#endif

enum {
	B154_EV_RX = 0,     /* a received frame */
	B154_EV_CONFIRM,    /* the transmission confirm of a frame */
	B154_EV_TIMER,      /* a timer of the core expired */
	B154_EV_SUBMIT,     /* the submit loop asks for a payload */
	B154_EV_COUNTS,     /* the periodic counters lines */
	B154_EV_RADIO,      /* the radio could not receive: RadioUnavailable */
	B154_EV_WINDOW,     /* the listening window opened or closed (REQ-K-3) */
};

struct b154_ev {
	uint8_t type;
	uint8_t code; /* timer or frame type */
	uint8_t tx;   /* ntl_154_tx_t of the confirm */
	struct app_radio154_rx rx; /* EV_RX */
};

#define B154_EVQ 16u
K_MSGQ_DEFINE(g_b154_evq, sizeof(struct b154_ev), B154_EVQ, 4);

/* A bench image prints no lines for a full piece that went well: at 115200
 * baud they take longer than the piece itself. CONFIG_NTL_BENCH_TRACE and the
 * plain images print every frame. */
#if defined(CONFIG_NTL_BENCH) && !defined(CONFIG_NTL_BENCH_TRACE)
#define QUIET_PIECES 1
#else
#define QUIET_PIECES 0
#endif
static bool g_full_piece; /* the last frame was a full piece that went well */

static void note_frame(uint8_t ft, size_t len, bool ok)
{
	g_full_piece = QUIET_PIECES && ok && len == APP_RADIO154_MAX_PSDU &&
		       (ft == NTL_FT_154_DATA_PIECE || ft == NTL_FT_154_FETCHED_PIECE);
}
static uint32_t g_ev_dropped;

static app_keys_t g_keys;
static ntl_battery_t g_bat;
static uint8_t g_registry_buf[NTL_REGISTRY_MAX]; /* the session's registry file */
static ntl_154_battery_t g_b154;
static ntl_154_bops_t g_ops;
static K_SEM_DEFINE(g_outcome_sem, 0, 1);
static struct k_work_delayable g_timers[NTL_BTIMER_COUNT];
static int g_repeat;
static bool g_done;
static struct k_work_delayable g_win_work;
static bool g_win_on;
static bool g_win_armed;
static bool g_bench_pending;
static uint32_t g_bench_outcome;

static void rx_tick(void);

/* the times of one exchange (the bench line) */
static uint32_t g_t_bcast;
static uint32_t g_t_nonce;
static uint32_t g_t_data;
static uint32_t g_t_ack;
static uint32_t g_last_rx_uptime;
#if defined(CONFIG_NTL_BENCH)
static bool g_ack_seen; /* an ACK frame was accepted in this submission */
#endif

#if defined(CONFIG_NTL_BENCH)
static uint32_t g_reads_fetch; /* reads of the fetched data in this exchange */
static uint32_t g_retries;     /* retries of this submission (REQ-S-6) */
#endif

static const uint32_t backoff_ms[] = {
	CONFIG_NTL_BACKOFF_1_MS,
	CONFIG_NTL_BACKOFF_2_MS,
};

BUILD_ASSERT(CONFIG_NTL_RETRY_MAX <= ARRAY_SIZE(backoff_ms),
	     "CONFIG_NTL_RETRY_MAX needs that many CONFIG_NTL_BACKOFF_n_MS values");

static const char *state_name(ntl_battery_state_t s)
{
	switch (s) {
	case NTL_BATTERY_LISTENING:
		return "LISTENING";
	case NTL_BATTERY_CANDIDATE:
		return "CANDIDATE";
	case NTL_BATTERY_READ_NONCE:
		return "READ_NONCE";
	case NTL_BATTERY_SENDING:
		return "SENDING";
	case NTL_BATTERY_WAIT_ACK:
		return "WAIT_ACK";
	case NTL_BATTERY_READ_FETCH:
		return "READ_FETCH";
	case NTL_BATTERY_DONE:
		return "DONE";
	case NTL_BATTERY_END_EXCHANGE:
		return "END_EXCHANGE";
	case NTL_BATTERY_COOLDOWN:
	default:
		return "COOLDOWN";
	}
}

static const char *verdict_name(uint32_t v)
{
	switch (v) {
	case NTL_VERDICT_ACCEPT:
		return "ACCEPT";
	case NTL_VERDICT_BAD_LENGTH:
		return "BAD_LENGTH";
	case NTL_VERDICT_UNKNOWN_DEVICE:
		return "UNKNOWN_DEVICE";
	case NTL_VERDICT_BAD_MAC:
	default:
		return "BAD_MAC";
	}
}

static const char *outcome_name(uint32_t o)
{
	switch (o) {
	case NTL_OUTCOME_OK:
		return "OK";
	case NTL_OUTCOME_BAD_TAG:
		return "BAD_TAG";
	case NTL_OUTCOME_UNKNOWN_DEVICE:
		return "UNKNOWN_DEVICE";
	case NTL_OUTCOME_BAD_STATE:
		return "BAD_STATE";
	case NTL_OUTCOME_BAD_NONCE:
		return "BAD_NONCE";
	case NTL_OUTCOME_UNSUPPORTED_VERSION:
		return "UNSUPPORTED_VERSION";
	case NTL_OUTCOME_NOT_READY:
		return "NOT_READY";
	case NTL_OUTCOME_TIMEOUT:
		return "TIMEOUT";
	case NTL_OUTCOME_DISCONNECTED:
		return "DISCONNECTED";
	case NTL_OUTCOME_CANCELLED:
		return "CANCELLED";
	case NTL_OUTCOME_RADIO:
		return "RADIO";
	case NTL_OUTCOME_PROTOCOL:
		return "PROTOCOL";
	default:
		return "?";
	}
}

static const char *timer_name(uint32_t timer)
{
	switch (timer) {
	case NTL_BTIMER_READ:
		return "READ";
	case NTL_BTIMER_WRITE:
		return "WRITE";
	case NTL_BTIMER_ACK:
		return "ACK";
	case NTL_BTIMER_COOLDOWN:
	default:
		return "COOLDOWN";
	}
}

/* The two counters lines: the binding's counters (§9.7) and the verdicts. */
static void print_counts(void)
{
	printk("NTL BATTERY FRAMES bad_length=%u wrong_state=%u other_address=%u duplicate=%u\r\n",
	       (unsigned int)g_b154.c.bad_length,
	       (unsigned int)g_b154.c.wrong_state,
	       (unsigned int)g_b154.c.other_address,
	       (unsigned int)g_b154.c.duplicate);
	printk("NTL BATTERY COUNTS accept=%u bad_length=%u unknown_device=%u bad_mac=%u\r\n",
	       (unsigned int)ntl_battery_verdict_count(&g_bat,
						       NTL_VERDICT_ACCEPT),
	       (unsigned int)ntl_battery_verdict_count(&g_bat,
						       NTL_VERDICT_BAD_LENGTH),
	       (unsigned int)ntl_battery_verdict_count(&g_bat,
						       NTL_VERDICT_UNKNOWN_DEVICE),
	       (unsigned int)ntl_battery_verdict_count(&g_bat,
						       NTL_VERDICT_BAD_MAC));
}

/* The bench line of one payload: the outcome and the times from the broadcast
 * to the ACK. */
static void print_bench(uint32_t outcome)
{
	uint32_t n = (uint32_t)g_repeat;
	uint32_t t_ack = g_t_ack;
	uint32_t bcast_to_ack = 0;

	if (g_t_bcast == 0u) {
		t_ack = 0;
	} else if (t_ack != 0u && t_ack >= g_t_bcast) {
		bcast_to_ack = t_ack - g_t_bcast;
	}
	printk("NTL BATTERY: bench %u/%u len=%u outcome %s (0x%04x) bcast=%u nonce=%u data=%u ack=%u bcast_to_ack=%u ms\r\n",
	       (unsigned int)n,
	       (unsigned int)CONFIG_NTL_BENCH_REPEAT,
	       (unsigned int)CONFIG_NTL_BENCH_PAYLOAD_LEN,
	       outcome_name(outcome), (unsigned int)outcome,
	       (unsigned int)g_t_bcast, (unsigned int)g_t_nonce,
	       (unsigned int)g_t_data, (unsigned int)t_ack,
	       (unsigned int)bcast_to_ack);
}

/* the events of the binding (ntl_154_battery.h), as the console lines */
static void on_bev(void *ctx, const ntl_154_battery_ev_t *ev)
{
	ARG_UNUSED(ctx);
	switch (ev->type) {
	case NTL_154_BEV_VERDICT:
		printk("NTL BATTERY: verdict %s\r\n", verdict_name(ev->code));
		break;
	case NTL_154_BEV_DATA_WRITTEN:
		if (!g_full_piece)
		printk("NTL BATTERY: DATA written (%u octets)\r\n",
		       (unsigned int)ev->len);
		break;
	case NTL_154_BEV_DROPPED:
		printk("NTL BATTERY: dropped %s\r\n",
		       ntl_154_drop_name((ntl_154_drop_t)ev->code));
		break;
	case NTL_154_BEV_OUTCOME:
		printk("NTL BATTERY: outcome %s (0x%04x)\r\n",
		       outcome_name(ev->code), (unsigned int)ev->code);
		g_bench_pending = true;
		g_bench_outcome = ev->code;
		k_sem_give(&g_outcome_sem);
#if defined(CONFIG_NTL_BENCH)
		app_bench_note_outcome(ev->code);
#endif
		break;
	case NTL_154_BEV_OPENED:
		g_t_bcast = g_last_rx_uptime;
		break;
	case NTL_154_BEV_CLOSED:
		break;
	case NTL_154_BEV_DATA_ACKED:
		g_t_data = k_uptime_get_32();
		break;
	case NTL_154_BEV_FETCH_RECV:
#if defined(CONFIG_NTL_BENCH)
		app_bench_note_fetch_piece();
#endif
		break;
	default:
		break;
	}
}

static void post(const struct b154_ev *ev)
{
	if (k_msgq_put(&g_b154_evq, ev, K_NO_WAIT) != 0) {
		g_ev_dropped++;
		printk("NTL BATTERY: event queue full, %u dropped (event %u)\r\n",
		       (unsigned int)g_ev_dropped, (unsigned int)ev->type);
	}
}

/* Carries out the operations of the binding module (ntl_154_battery.h). */
static void run_ops(void)
{
	for (size_t i = 0; i < g_ops.count; i++) {
		const ntl_154_bop_entry_t *op = &g_ops.op[i];
		struct b154_ev ev;

		switch (op->op) {
		case NTL_154_BOP_SEND: {
			char hex[2 * NTL_154_ADDR_LEN + 1];
			int rc = app_radio154_tx(op->data, op->len - 2u);
			const char *result;

			if (rc == 0) {
				result = "ack";
			} else if (rc == -ENOMSG) {
				result = "no_ack";
			} else if (rc == -EBUSY) {
				result = "busy";
			} else {
				result = "error";
			}
			note_frame(op->frame_type, op->len, rc == 0);
			if (!g_full_piece)
			printk("NTL BATTERY: tx type=0x%02x len=%u seq=%u peer=%s result=%s\r\n",
			       (unsigned int)op->frame_type,
			       (unsigned int)op->len,
			       (unsigned int)op->data[2],
			       app_radio154_hex(hex, op->data + 5,
						NTL_154_ADDR_LEN),
			       result);
			if (op->frame_type == NTL_FT_154_ACK8 &&
			    (size_t)op->len == 24u + NTL_HELD_LEN) {
				/* DEF-M-10, REQ-M-65: the ACK without a download */
				printk("NTL BATTERY: HELD sent (%u octets)\r\n",
				       (unsigned int)NTL_HELD_LEN);
			}
#if defined(CONFIG_NTL_BENCH_TRACE)
			{
				static char trace[2 * APP_RADIO154_MAX_PSDU + 1];

				printk("NTL BATTERY: tx data=%s\r\n",
				       app_radio154_hex(trace, op->data,
							op->len));
			}
#endif
#if defined(CONFIG_NTL_BENCH)
			if (op->frame_type == NTL_FT_154_DATA_PIECE) {
				app_bench_note_data_piece();
			}
			if (op->frame_type == NTL_FT_154_REQUEST) {
				g_reads_fetch++;
			}
#endif
			/* the confirm goes behind the frames that arrived while the
			 * transmission was in progress (REQ-S-11) */
			memset(&ev, 0, sizeof(ev));
			ev.type = B154_EV_CONFIRM;
			ev.code = op->frame_type;
			ev.tx = rc == 0
					? (uint8_t)NTL_154_TX_ACKED
					: (rc == -ENOMSG
						   ? (uint8_t)NTL_154_TX_NO_ACK
						   : (uint8_t)NTL_154_TX_REFUSED);
			post(&ev);
			break;
		}
		case NTL_154_BOP_TIMER_START:
			if (op->code < NTL_BTIMER_COUNT) {
				if (!g_full_piece)
				printk("NTL BATTERY: timer %s start %u ms\r\n",
				       timer_name(op->code),
				       (unsigned int)op->arg);
				k_work_reschedule(&g_timers[op->code],
						  K_MSEC(op->arg));
			}
#if defined(CONFIG_NTL_BENCH)
			if (op->code == (uint8_t)NTL_BTIMER_COOLDOWN &&
			    g_bat.pending) {
				g_retries++;
			}
#endif
			break;
		case NTL_154_BOP_TIMER_CANCEL:
			if (op->code < NTL_BTIMER_COUNT) {
				k_work_cancel_delayable(&g_timers[op->code]);
			}
			break;
		default:
			break;
		}
	}
}

/* the radio's receive callback (net_recv_data in app_radio154.c): it copies
 * the frame into the event queue and returns; the core runs in the worker */
static void b154_on_rx(const struct app_radio154_rx *f)
{
	struct b154_ev ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = B154_EV_RX;
	ev.rx = *f;
	post(&ev);
}

static bool describe_rx(const struct app_radio154_rx *rx, uint8_t *ft,
			uint8_t *seq, uint8_t peer[NTL_154_ADDR_LEN],
			bool *broadcast)
{
	ntl_frame154_frame_t f;

	if (ntl_frame154_decode(rx->data, rx->len, &f) != NTL_OK) {
		return false;
	}
	*ft = f.frame_type;
	*seq = f.seq;
	memcpy(peer, f.src, NTL_154_ADDR_LEN);
	*broadcast = f.broadcast;
	return true;
}

static void print_rx(const struct app_radio154_rx *rx, ntl_154_drop_t d)
{
	uint8_t ft = 0;
	uint8_t seq = 0;
	uint8_t peer[NTL_154_ADDR_LEN];
	bool bcast = false;
	char hex[2 * NTL_154_ADDR_LEN + 1];
	const char *result;

	if (d == NTL_154_OK) {
		result = "ok";
	} else if (d == NTL_154_DROP_FCS) {
		result = "fcs";
	} else {
		result = ntl_154_drop_name(d);
	}
	if (!describe_rx(rx, &ft, &seq, peer, &bcast)) {
		printk("NTL BATTERY: rx len=%u rssi=%d result=bad_frame\r\n",
		       (unsigned int)rx->len, (int)rx->rssi);
		return;
	}
	note_frame(ft, rx->len, d == NTL_154_OK);
	if (!g_full_piece)
	printk("NTL BATTERY: rx type=0x%02x len=%u seq=%u peer=%s rssi=%d result=%s\r\n",
	       (unsigned int)ft, (unsigned int)rx->len,
	       (unsigned int)seq,
	       bcast ? "ffff"
		     : app_radio154_hex(hex, peer, NTL_154_ADDR_LEN),
	       (int)rx->rssi, result);
#if defined(CONFIG_NTL_BENCH_TRACE)
	{
		static char trace[2 * APP_RADIO154_MAX_PSDU + 1];

		printk("NTL BATTERY: rx data=%s\r\n",
		       app_radio154_hex(trace, rx->data, rx->len));
	}
#endif
}

/* the payload of one bench submission: the repeat number and a pattern, no
 * key and no secret in it (REQ-A-19: the payload is opaque to the protocol) */
static void make_payload(uint32_t n, uint8_t *out, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		out[i] = (uint8_t)(0xA5u ^ (uint8_t)(i + n));
	}
}

/* REQ-A-22: the time and the position of every accepted broadcast. */
static void battery_on_broadcast(void *ctx, uint32_t time, int32_t latitude_e4,
				 int32_t longitude_e4)
{
	ARG_UNUSED(ctx);
	printk("NTL BATTERY: broadcast time=%u lat=%d lon=%d\r\n",
	       (unsigned int)time, (int)latitude_e4, (int)longitude_e4);
}

/* REQ-A-25: the application keeps only the message number of the payload it
 * received last (a fetch reported with OK) and says no to exactly that one. A
 * payload counts as received only when its fetch was OK: "not ready" and a
 * failed fetch leave the number as it was, so the number is fetched again. */
static uint16_t g_last_fetch_number;

static bool battery_wants(void *ctx, uint16_t message_number)
{
	ARG_UNUSED(ctx);
	return message_number != g_last_fetch_number;
}

/* REQ-A-26: the fetched payload, "not ready" or the failure of the fetch. */
static void battery_on_fetch(void *ctx, uint32_t outcome, uint16_t message_number,
			     const uint8_t *payload, size_t len)
{
	ARG_UNUSED(ctx);
	if (outcome == NTL_OUTCOME_OK) {
		g_last_fetch_number = message_number; /* REQ-A-25 */
	}
#if defined(CONFIG_NTL_BENCH)
	/* the checksum of the received octets, for the comparison of the test round */
	char sha[65];

	app_bench_sha_hex(payload, outcome == NTL_OUTCOME_OK ? len : 0u, sha);
#else
	const char *sha = "-";

	(void)payload;
#endif
	printk("NTL BATTERY: fetch outcome %s (0x%04x) msgnum=%u len=%u sha256=%s\r\n",
	       outcome_name(outcome), (unsigned int)outcome,
	       (unsigned int)message_number, (unsigned int)len, sha);
}

static void handle_ev(struct b154_ev *ev)
{
	ntl_battery_state_t before = ntl_battery_state(&g_bat);
	ntl_battery_state_t after;

	switch (ev->type) {
	case B154_EV_RX: {
		ntl_154_drop_t d;
		ntl_frame154_frame_t f;
		bool decoded = ntl_frame154_decode(ev->rx.data, ev->rx.len,
						   &f) == NTL_OK;

		g_last_rx_uptime = ev->rx.uptime_ms;
		d = ntl_154_battery_on_frame(&g_b154, ev->rx.data, ev->rx.len,
					     ev->rx.rssi, &g_ops);
		print_rx(&ev->rx, d);
		if (d == NTL_154_OK && decoded) {
			if (f.frame_type == NTL_FT_154_NONCE_MESSAGE) {
				g_t_nonce = ev->rx.uptime_ms;
			} else if (f.frame_type == NTL_FT_154_ACK ||
				   f.frame_type == NTL_FT_154_REFUSAL) {
				g_t_ack = ev->rx.uptime_ms;
#if defined(CONFIG_NTL_BENCH)
				if (f.frame_type == NTL_FT_154_ACK) {
					g_ack_seen = true;
				}
#endif
			}
		}
		if (d == NTL_154_OK) {
			run_ops();
		}
		break;
	}
	case B154_EV_CONFIRM:
		ntl_154_battery_on_confirm(&g_b154, ev->code,
					   (ntl_154_tx_t)ev->tx, &g_ops);
		run_ops();
		break;
	case B154_EV_TIMER:
		if (ev->code < NTL_BTIMER_COUNT) {
			printk("NTL BATTERY: timer %s expired\r\n",
			       timer_name(ev->code));
		}
		ntl_154_battery_on_timer(&g_b154, ev->code, &g_ops);
		run_ops();
		break;
	case B154_EV_SUBMIT: {
		/* static, not on this thread's stack: the size is that of the
		 * payload sent, up to 65 535 octets; ntl_battery_submit() copies */
		static uint8_t payload[CONFIG_NTL_BENCH_PAYLOAD_LEN + 1];
		size_t len = CONFIG_NTL_BENCH_PAYLOAD_LEN;
		int rc;

		make_payload((uint32_t)g_repeat, payload, len);
		rc = ntl_battery_submit(&g_bat, payload, len);
		if (rc == NTL_OK) {
			g_repeat++;
			g_t_bcast = 0;
			g_t_nonce = 0;
			g_t_data = 0;
			g_t_ack = 0;
			printk("NTL BATTERY: submit len=%u\r\n",
			       (unsigned int)len);
		} else if (rc != (int)NTL_OUTCOME_BAD_STATE) {
			printk("NTL BATTERY: submit refused (0x%04x)\r\n",
			       (unsigned int)rc);
		}
		break;
	}
	case B154_EV_COUNTS:
		app_radio154_print_repeats();
		print_counts();
		break;
	case B154_EV_RADIO:
		ntl_154_battery_on_radio_unavailable(&g_b154, &g_ops);
		run_ops();
		break;
	case B154_EV_WINDOW:
		if (g_win_armed) {
			g_win_on = !g_win_on;
			k_work_reschedule(&g_win_work,
					  K_MSEC(g_win_on
							 ? CONFIG_NTL_SCAN_WINDOW_MS
							 : CONFIG_NTL_SCAN_PERIOD_MS -
								   CONFIG_NTL_SCAN_WINDOW_MS));
		}
		rx_tick();
		break;
	default:
		break;
	}
	after = ntl_battery_state(&g_bat);
	if (after != before) {
		printk("NTL BATTERY: state %s\r\n", state_name(after));
	}
	if (g_bench_pending) {
		g_bench_pending = false;
		print_bench(g_bench_outcome);
		print_counts();
	}
	rx_tick();
}

static void worker_thread(void *p1, void *p2, void *p3)
{
	struct b154_ev ev;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		if (k_msgq_get(&g_b154_evq, &ev, K_FOREVER) == 0) {
			handle_ev(&ev);
		}
	}
}

static void radio_failed(int rc)
{
	struct b154_ev ev;

	printk("NTL BATTERY: radio unavailable, receiver start failed (%d)\r\n",
	       rc);
	memset(&ev, 0, sizeof(ev));
	ev.type = B154_EV_RADIO;
	post(&ev);
}

/* REQ-K-3 and the §9.7 rows: where the receiver is on. */
static void rx_tick(void)
{
	ntl_battery_state_t st = ntl_battery_state(&g_bat);
	bool pending = g_bat.pending;
	bool exchange = st == NTL_BATTERY_CANDIDATE ||
			st == NTL_BATTERY_READ_NONCE ||
			st == NTL_BATTERY_SENDING || st == NTL_BATTERY_WAIT_ACK ||
			st == NTL_BATTERY_READ_FETCH;
	bool window_cycle = st == NTL_BATTERY_LISTENING && pending;
	bool on;
	const char *why;

	if (window_cycle) {
		if (!g_win_armed) {
			g_win_on = true;
			g_win_armed = true;
			k_work_reschedule(&g_win_work,
					  K_MSEC(CONFIG_NTL_SCAN_WINDOW_MS));
		}
	} else if (g_win_armed) {
		g_win_armed = false;
		g_win_on = false;
		k_work_cancel_delayable(&g_win_work);
	}
	on = exchange || (window_cycle && g_win_on);
	if (on == app_radio154_rx_on()) {
		return;
	}
	if (on) {
		int rc = app_radio154_rx(true);

		if (rc != 0) {
			radio_failed(rc);
			return;
		}
		why = exchange ? "exchange" : "window";
	} else {
		(void)app_radio154_rx(false);
		why = window_cycle
			      ? "outside the window"
			      : (st == NTL_BATTERY_LISTENING
					 ? "no payload pending"
					 : state_name(st));
	}
	printk("NTL BATTERY: receiver %s (%s)\r\n", on ? "on" : "off", why);
}

static void win_work_fn(struct k_work *work)
{
	struct b154_ev ev;

	ARG_UNUSED(work);
	memset(&ev, 0, sizeof(ev));
	ev.type = B154_EV_WINDOW;
	post(&ev);
}

static void timer_work_fn(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);
	struct b154_ev ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = B154_EV_TIMER;
	for (size_t i = 0; i < NTL_BTIMER_COUNT; i++) {
		if (&g_timers[i] == dwork) {
			ev.code = (uint8_t)i;
			break;
		}
	}
	post(&ev);
}

static void counts_thread(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		struct b154_ev ev;

		k_sleep(K_MSEC(CONFIG_NTL_BENCH_COUNTS_MS));
		memset(&ev, 0, sizeof(ev));
		ev.type = B154_EV_COUNTS;
		post(&ev);
	}
}

#if !defined(CONFIG_NTL_BENCH)
/* The submit loop: CONFIG_NTL_BENCH_REPEAT payloads (0: endless), one after
 * the outcome of the previous one (REQ-S-10). */
static void submit_thread(void *p1, void *p2, void *p3)
{
	unsigned int n = 0;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		struct b154_ev ev;

		k_sleep(K_MSEC(200));
		if (CONFIG_NTL_BENCH_REPEAT > 0 && n >= CONFIG_NTL_BENCH_REPEAT) {
			if (!g_done) {
				g_done = true;
				printk("NTL BATTERY: bench payloads done (%u)\r\n",
				       n);
			}
			k_sleep(K_SECONDS(1));
			continue;
		}
		memset(&ev, 0, sizeof(ev));
		ev.type = B154_EV_SUBMIT;
		post(&ev);
		n++;
		k_sem_take(&g_outcome_sem, K_FOREVER);
		k_sleep(K_SECONDS(CONFIG_NTL_BATTERY_INTERVAL_S));
	}
}
#endif

static int parse_addr(const char *s, uint8_t out[NTL_154_ADDR_LEN])
{
	if (strlen(s) != 2u * NTL_154_ADDR_LEN) {
		return -EINVAL;
	}
	for (size_t i = 0; i < NTL_154_ADDR_LEN; i++) {
		int hi = s[2 * i];
		int lo = s[2 * i + 1];

		hi = (hi <= '9') ? hi - '0' : (hi | 0x20) - 'a' + 10;
		lo = (lo <= '9') ? lo - '0' : (lo | 0x20) - 'a' + 10;
		if (hi < 0 || hi > 15 || lo < 0 || lo > 15) {
			return -EINVAL;
		}
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

K_THREAD_STACK_DEFINE(b154_stack, CONFIG_NTL_BATTERY_WORK_STACK_SIZE);
static struct k_thread b154_thread_data;
#if !defined(CONFIG_NTL_BENCH)
K_THREAD_STACK_DEFINE(b154_submit_stack, 1024);
static struct k_thread b154_submit_thread_data;
#endif
K_THREAD_STACK_DEFINE(b154_counts_stack, 768);
static struct k_thread b154_counts_thread_data;

int app_battery154_start(void)
{
	ntl_battery_config_t cfg;
	uint8_t own[NTL_154_ADDR_LEN];
	uint8_t *own_ptr = NULL;
	int rc;

	printk("NTL BATTERY: restart (spec 1.0.0)\r\n");
	rc = app_store_init();
	if (rc != 0) {
		return rc;
	}
	rc = app_keys_init(&g_keys, NTL_REGISTRY_ROLE_BATTERY);
	if (rc != NTL_OK) {
		printk("NTL BATTERY: no valid registry or no battery entry for %u (%d); not starting\r\n",
		       (unsigned int)CONFIG_NTL_DEVICE_ID, rc);
		return rc;
	}
	(void)app_keys_cache_peers(&g_keys);

	if (strlen(CONFIG_NTL_154_EXT_ADDR) > 0u) {
		if (parse_addr(CONFIG_NTL_154_EXT_ADDR, own) != 0) {
			printk("NTL BATTERY: CONFIG_NTL_154_EXT_ADDR is not 16 hex characters; not starting\r\n");
			return -EINVAL;
		}
		own_ptr = own;
	}
	rc = app_radio154_init(CONFIG_NTL_154_PAN_ID, CONFIG_NTL_154_CHANNEL,
			       CONFIG_NTL_154_TX_POWER_DBM, own_ptr);
	if (rc != 0) {
		printk("NTL BATTERY: radio init failed (%d); not starting\r\n",
		       rc);
		return rc;
	}

	memset(&cfg, 0, sizeof(cfg));
	cfg.own_id = g_keys.own_id;
	cfg.registry_buf = g_registry_buf;
	cfg.registry_cap = sizeof(g_registry_buf);
	cfg.store = app_store();
	cfg.platform_key = NULL;
	cfg.keys = app_keys_provider;
	cfg.key_ctx = &g_keys;
	/* REQ-A-21: the parameters the application supplies */
	cfg.params.scan_window_ms = CONFIG_NTL_SCAN_WINDOW_MS;
	cfg.params.scan_period_ms = CONFIG_NTL_SCAN_PERIOD_MS;
	cfg.params.read_timeout_ms = CONFIG_NTL_READ_TIMEOUT_MS;
	cfg.params.write_timeout_ms = CONFIG_NTL_WRITE_TIMEOUT_MS;
	cfg.params.ack_timeout_ms = CONFIG_NTL_ACK_TIMEOUT_MS;
	cfg.params.cooldown_ms = CONFIG_NTL_COOLDOWN_MS;
	cfg.params.retry_max = CONFIG_NTL_RETRY_MAX;
	cfg.params.backoff_ms = backoff_ms;
	cfg.params.not_ready_max = CONFIG_NTL_NOTREADY_MAX;
	cfg.params.not_ready_wait_ms = CONFIG_NTL_NOTREADY_WAIT_MS;
	/* REQ-BC-6, REQ-BC-10: the 802.15.4 binding: 103 octets, pushed */
	cfg.binding = ntl_frame154_binding();
	cfg.on_fetch_decision = battery_wants; /* REQ-A-25 */
	cfg.on_fetch = battery_on_fetch;
	cfg.on_broadcast = battery_on_broadcast;
	ntl_battery_init(&g_bat, &cfg);
	/* the provider follows the registry the core
	 * uses now (a signed change applied in an exchange drops the old keys). */
	app_keys_follow(&g_keys, &g_bat.reg.view);
	ntl_154_battery_init(&g_b154, &g_bat, CONFIG_NTL_154_PAN_ID,
			     app_radio154_own(), app_radio154_first_seq(),
			     on_bev, NULL);

	{
		char hex[2 * NTL_154_ADDR_LEN + 1];

		printk("NTL BATTERY: ready device=%u addr=%s channel=%u pan=0x%04x\r\n",
		       (unsigned int)g_keys.own_id,
		       app_radio154_hex(hex, app_radio154_own(),
				NTL_154_ADDR_LEN),
		       (unsigned int)CONFIG_NTL_154_CHANNEL,
		       (unsigned int)CONFIG_NTL_154_PAN_ID);
		printk("NTL BATTERY: 802.15.4 raw mode, tx power %d dBm, sequence number %u, receiver %u ms in %u ms, registry version %u, notReadyMax %u, notReadyWaitMs %u\r\n",
		       (int)CONFIG_NTL_154_TX_POWER_DBM,
		       (unsigned int)g_b154.seq,
		       (unsigned int)CONFIG_NTL_SCAN_WINDOW_MS,
		       (unsigned int)CONFIG_NTL_SCAN_PERIOD_MS,
		       (unsigned int)g_bat.reg.view.version,
		       (unsigned int)CONFIG_NTL_NOTREADY_MAX,
		       (unsigned int)CONFIG_NTL_NOTREADY_WAIT_MS);
	}

	app_radio154_set_rx_handler(b154_on_rx);
	for (size_t i = 0; i < NTL_BTIMER_COUNT; i++) {
		k_work_init_delayable(&g_timers[i], timer_work_fn);
	}
	k_work_init_delayable(&g_win_work, win_work_fn);
	(void)k_thread_create(&b154_thread_data, b154_stack,
			      K_THREAD_STACK_SIZEOF(b154_stack), worker_thread,
			      NULL, NULL, NULL, K_PRIO_PREEMPT(5), 0,
			      K_NO_WAIT);
#if defined(CONFIG_NTL_BENCH)
	app_bench_start();
#else
	(void)k_thread_create(&b154_submit_thread_data, b154_submit_stack,
			      K_THREAD_STACK_SIZEOF(b154_submit_stack),
			      submit_thread, NULL, NULL, NULL, K_PRIO_PREEMPT(6),
			      0, K_NO_WAIT);
#endif
	(void)k_thread_create(&b154_counts_thread_data, b154_counts_stack,
			      K_THREAD_STACK_SIZEOF(b154_counts_stack),
			      counts_thread, NULL, NULL, NULL,
			      K_PRIO_PREEMPT(7), 0, K_NO_WAIT);
	rx_tick();
	return 0;
}

#if defined(CONFIG_NTL_BENCH)
int app_bench_battery_start(uint32_t *outcome, uint32_t *ms, uint32_t *pieces,
			    int32_t *msgnum)
{
	size_t len = 0;
	const uint8_t *payload = app_bench_payload(&len);
	int rc;
	uint32_t t0;

	k_sem_reset(&g_outcome_sem);
	g_ack_seen = false;
	g_bench_pending = false;
	g_reads_fetch = 0;
	g_retries = 0;
	rc = ntl_battery_submit(&g_bat, payload, len);
	if (rc != NTL_OK) {
		return rc;
	}
	t0 = (uint32_t)k_uptime_get();
	k_sem_take(&g_outcome_sem, K_FOREVER);
	*ms = (uint32_t)k_uptime_get() - t0;
	*pieces = app_bench_pieces();
	*outcome = NTL_OUTCOME_OK;
	(void)app_bench_take_outcome(outcome);
	*msgnum = g_ack_seen ? (int32_t)g_bat.ack_number : -1;
	for (uint32_t k = 0; k < g_retries; k++) {
		app_bench_note_retry();
	}
	if (g_reads_fetch > 0u) {
		uint32_t nr = g_reads_fetch -
			      (*outcome == (uint32_t)NTL_OUTCOME_NOT_READY ? 0u : 1u);

		for (uint32_t k = 0; k < nr; k++) {
			app_bench_note_notready();
		}
	}
	return NTL_OK;
}

void app_bench_battery_info(uint16_t *regver, uint32_t *notready_max,
			    uint32_t *notready_wait_ms)
{
	*regver = g_bat.reg.view.version;
	*notready_max = CONFIG_NTL_NOTREADY_MAX;
	*notready_wait_ms = CONFIG_NTL_NOTREADY_WAIT_MS;
}

uint16_t app_bench_battery_registry_version(void)
{
	return g_bat.reg.view.version;
}
#endif
