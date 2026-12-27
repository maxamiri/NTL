/*
 * NTL firmware — the wired role over IEEE 802.15.4 (spec 1.0.0,
 * ieee802154.md §9.5, §9.6; CONFIG_NTL_ROLE_WIRED with
 * CONFIG_NTL_RADIO_802154). See app_wired154.h.
 *
 * One thread runs the core (ntl_w154, CONFIG_NTL_WIRED_WORK_STACK_SIZE):
 * every received frame, every transmission confirm, every timer, every
 * broadcast period and every bench command arrives in its event queue. The
 * receive callback is net_recv_data() in app_radio154.c: it only copies the
 * frame into the radio's queue. A transmission blocks until the driver reports
 * its result, and the confirm is put behind the frames that arrived meanwhile,
 * so an answer of the battery is processed before the confirm (REQ-S-11).
 *
 * 1.0.0: the eight frame types 0x81 … 0x88 (DEF-I-2), the data message 36 + n
 * received in pieces (0x84) and the fetched-data message 30 + n sent in pieces
 * back to back (0x86, REQ-I-13), the refusal byte (0x88), the last ACK (0x87),
 * the broadcast payload built by the core, the offers and the signed registry
 * changes, the two time limits the application supplies (REQ-A-21).
 */
#include "app_wired154.h"

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include "app_demo_registry.h"
#include "app_keys.h"
#include "app_radio154.h"
#include "app_store.h"
#include "app_time.h"
#include "ntl/ntl_154_wired.h"
#include "ntl/ntl_codec.h"
#include "ntl/ntl_frame154.h"
#include "ntl/ntl_session.h"
#if defined(CONFIG_NTL_BENCH)
#include "app_bench.h"
#endif

/* The events of the worker thread. */
enum {
	W154_EV_RX = 0,   /* a received frame */
	W154_EV_CONFIRM,  /* the transmission confirm of a frame */
	W154_EV_TIMER,    /* a timer of the core expired */
	W154_EV_BCAST_TICK,  /* the broadcast period */
	W154_EV_BCAST_START, /* the restart delay elapsed */
	W154_EV_COUNTS,      /* the periodic counters line */
};

struct w154_ev {
	uint8_t type;
	uint8_t code;   /* timer or frame type */
	bool ok;        /* the confirm: MAC acknowledgement received */
	struct app_radio154_rx rx; /* W154_EV_RX */
};

#define W154_EVQ 16u
K_MSGQ_DEFINE(g_w154_evq, sizeof(struct w154_ev), W154_EVQ, 4);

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
static ntl_wired_t g_wired;
static uint8_t g_registry_buf[NTL_REGISTRY_MAX]; /* the session's registry file */
static ntl_154_wired_t g_b154;
static ntl_154_wops_t g_ops;
static struct k_work_delayable g_setup_work;
static struct k_work_delayable g_idle_work;
static struct k_work_delayable g_bcast_work;
static uint32_t g_last_counts[14];
static bool g_counts_printed;

static const char *state_name(ntl_wired_state_t s)
{
	switch (s) {
	case NTL_WIRED_BROADCASTING:
		return "BROADCASTING";
	case NTL_WIRED_EXCHANGE_OPEN:
		return "EXCHANGE_OPEN";
	case NTL_WIRED_NONCE_ISSUED:
		return "NONCE_ISSUED";
	case NTL_WIRED_RECEIVING:
		return "RECEIVING";
	case NTL_WIRED_VALIDATED:
		return "VALIDATED";
	case NTL_WIRED_ACK_SENT:
		return "ACK_SENT";
	case NTL_WIRED_FETCHING:
		return "FETCHING";
	case NTL_WIRED_REJECTED:
	default:
		return "REJECTED";
	}
}

static const char *close_name(uint32_t c)
{
	switch (c) {
	case NTL_154_CLOSE_ACK:
		return "ACK";
	case NTL_154_CLOSE_REFUSAL:
		return "REFUSAL";
	case NTL_154_CLOSE_IDLE:
		return "IDLE";
	case NTL_154_CLOSE_SETUP:
		return "SETUP";
	case NTL_154_CLOSE_LAST_ACK:
	default:
		return "LAST_ACK";
	}
}

/* The counters of §9.6 and the rows of the transmission confirm. */
static void counters_vec(uint32_t *v)
{
	v[0] = g_b154.c.bad_length;
	v[1] = g_b154.c.wrong_direction;
	v[2] = g_b154.c.unknown_type;
	v[3] = g_b154.c.duplicate;
	v[4] = g_b154.c.other_address;
	v[5] = g_b154.c.no_exchange;
	v[6] = g_b154.c.restart_delay;
	v[7] = g_b154.c.refused;
	v[8] = g_b154.ack_lost;
	v[9] = g_b154.frame_lost;
	v[10] = g_b154.fetch_lost;
	v[11] = g_b154.late_confirm;
	v[12] = g_b154.bcast_failed;
	v[13] = g_b154.ops_dropped;
}

static void print_counts(void)
{
	uint32_t v[14];

	counters_vec(v);
	printk("NTL WIRED COUNTS bad_length=%u wrong_direction=%u unknown_type=%u duplicate=%u other_address=%u no_exchange=%u restart_delay=%u refused=%u ack_lost=%u frame_lost=%u fetch_lost=%u late_confirm=%u bcast_failed=%u ops_dropped=%u\r\n",
	       (unsigned int)v[0], (unsigned int)v[1], (unsigned int)v[2],
	       (unsigned int)v[3], (unsigned int)v[4], (unsigned int)v[5],
	       (unsigned int)v[6], (unsigned int)v[7], (unsigned int)v[8],
	       (unsigned int)v[9], (unsigned int)v[10], (unsigned int)v[11],
	       (unsigned int)v[12], (unsigned int)v[13]);
	memcpy(g_last_counts, v, sizeof(v));
	g_counts_printed = true;
}

/* True (and prints) when a counter changed since the last COUNTS line. */
static void counts_on_change(void)
{
	uint32_t v[14];

	if (!g_counts_printed) {
		print_counts();
		return;
	}
	counters_vec(v);
	if (memcmp(v, g_last_counts, sizeof(v)) != 0) {
		print_counts();
	}
}

/* the events of the binding (ntl_154_wired.h), as the console lines */
static void on_ev(void *ctx, const ntl_154_wired_ev_t *ev)
{
	char peer[2 * NTL_154_ADDR_LEN + 1];

	ARG_UNUSED(ctx);
	switch (ev->type) {
	case NTL_154_WEV_OPENED:
		printk("NTL WIRED: exchange opened peer=%s\r\n",
		       app_radio154_hex(peer, ev->peer, NTL_154_ADDR_LEN));
		break;
	case NTL_154_WEV_NONCE_ISSUED:
		/* neither W nor B is printed (the recordings take them from
		 * the frames) */
		printk("NTL WIRED: nonce message issued\r\n");
		break;
	case NTL_154_WEV_REFUSED:
		printk("NTL WIRED: refused %s (count=%u)\r\n",
		       ntl_154_refuse_name(ev->code),
		       (unsigned int)ev->count);
		break;
	case NTL_154_WEV_DELIVERED:
		printk("NTL WIRED: DATA delivered: sender_id=%u payload_len=%u\r\n",
		       (unsigned int)ev->id, (unsigned int)ev->len);
		break;
	case NTL_154_WEV_DELIVERY:
		printk("NTL WIRED: delivery battery_id=%u msgnum=%u delivered=%u\r\n",
		       (unsigned int)ev->id, (unsigned int)ev->count,
		       (unsigned int)ev->code);
		break;
	case NTL_154_WEV_CLOSED:
		printk("NTL WIRED: exchange closed (%s)\r\n",
		       close_name(ev->code));
		break;
	case NTL_154_WEV_DROPPED:
		printk("NTL WIRED: dropped %s\r\n",
		       ntl_154_drop_name((ntl_154_drop_t)ev->code));
		break;
	case NTL_154_WEV_ACK_LOST:
		printk("NTL WIRED: ACK frame lost, MAC retries used up (ack_lost=%u)\r\n",
		       (unsigned int)ev->count);
		break;
	case NTL_154_WEV_FETCH_LOST:
		printk("NTL WIRED: fetched-data frame lost, MAC retries used up (fetch_lost=%u)\r\n",
		       (unsigned int)ev->count);
		break;
	case NTL_154_WEV_FRAME_LOST:
		printk("NTL WIRED: frame lost, MAC retries used up (frame_lost=%u)\r\n",
		       (unsigned int)ev->count);
		break;
	case NTL_154_WEV_LATE_CONFIRM:
	default:
		printk("NTL WIRED: late confirm ignored (count=%u)\r\n",
		       (unsigned int)g_b154.late_confirm);
		break;
	}
}

static void post(const struct w154_ev *ev)
{
	if (k_msgq_put(&g_w154_evq, ev, K_NO_WAIT) != 0) {
		g_ev_dropped++;
		printk("NTL WIRED: event queue full, %u dropped (event %u)\r\n",
		       (unsigned int)g_ev_dropped, (unsigned int)ev->type);
	}
}

/* the radio's receive callback (net_recv_data in app_radio154.c): it copies
 * the frame into the event queue and returns; the core runs in the worker */
static void w154_on_rx(const struct app_radio154_rx *f)
{
	struct w154_ev ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = W154_EV_RX;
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
		printk("NTL WIRED: rx len=%u rssi=%d result=bad_frame\r\n",
		       (unsigned int)rx->len, (int)rx->rssi);
		return;
	}
	note_frame(ft, rx->len, d == NTL_154_OK);
	if (!g_full_piece)
	printk("NTL WIRED: rx type=0x%02x len=%u seq=%u peer=%s rssi=%d result=%s\r\n",
	       (unsigned int)ft, (unsigned int)rx->len, (unsigned int)seq,
	       bcast ? "ffff"
		     : app_radio154_hex(hex, peer, NTL_154_ADDR_LEN),
	       (int)rx->rssi, result);
#if defined(CONFIG_NTL_BENCH_TRACE)
	{
		static char trace[2 * APP_RADIO154_MAX_PSDU + 1];

		printk("NTL WIRED: rx data=%s\r\n",
		       app_radio154_hex(trace, rx->data, rx->len));
	}
#endif
}

/* Carries out the operations of the binding module (ntl_154_wired.h). */
static void run_ops(void)
{
	for (size_t i = 0; i < g_ops.count; i++) {
		const ntl_154_wop_entry_t *op = &g_ops.op[i];
		struct w154_ev ev;

		switch (op->op) {
		case NTL_154_WOP_SEND: {
			char hex[2 * NTL_154_ADDR_LEN + 1];
			const uint8_t *dst = op->frame_type == NTL_FT_154_BROADCAST
						     ? NULL
						     : op->data + 5;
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
			printk("NTL WIRED: tx type=0x%02x len=%u seq=%u peer=%s result=%s\r\n",
			       (unsigned int)op->frame_type,
			       (unsigned int)op->len,
			       (unsigned int)op->data[2],
			       dst == NULL
				       ? "ffff"
				       : app_radio154_hex(hex, dst,
							  NTL_154_ADDR_LEN),
			       result);
#if defined(CONFIG_NTL_BENCH_TRACE)
			{
				static char trace[2 * APP_RADIO154_MAX_PSDU + 1];

				printk("NTL WIRED: tx data=%s\r\n",
				       app_radio154_hex(trace, op->data,
							op->len));
			}
#endif
			/* the confirm goes behind the frames that arrived
			 * while the transmission was in progress (REQ-S-11) */
			memset(&ev, 0, sizeof(ev));
			ev.type = W154_EV_CONFIRM;
			ev.code = op->frame_type;
			ev.ok = (rc == 0);
			post(&ev);
			break;
		}
		case NTL_154_WOP_STOP_BROADCAST:
			break;
		case NTL_154_WOP_BROADCAST_IN:
			printk("NTL WIRED: broadcast restarts in %u ms\r\n",
			       (unsigned int)op->arg);
			k_work_reschedule(&g_bcast_work, K_MSEC(op->arg));
			break;
		case NTL_154_WOP_TIMER_START: {
			struct k_work_delayable *w = op->code == NTL_WTIMER_SETUP
							     ? &g_setup_work
							     : &g_idle_work;

			if (!g_full_piece)
			printk("NTL WIRED: timer %s %s %u ms\r\n",
			       op->code == NTL_WTIMER_SETUP ? "SETUP" : "IDLE",
			       k_work_delayable_is_pending(w) ? "restart"
							      : "start",
			       (unsigned int)op->arg);
			k_work_reschedule(w, K_MSEC(op->arg));
			break;
		}
		case NTL_154_WOP_TIMER_CANCEL:
			k_work_cancel_delayable(op->code == NTL_WTIMER_SETUP
							? &g_setup_work
							: &g_idle_work);
			break;
		case NTL_154_WOP_CLOSE:
			break;
		case NTL_154_WOP_DELIVER:
			/* the payload is not logged (REQ-A-19) */
#if defined(CONFIG_NTL_BENCH)
			if (app_bench_notready_armed(op->arg)) {
				/* the offer is withdrawn now, the
				 * fetch answers a length 0 (REQ-M-54) */
				app_bench_disarm();
				ntl_wired_withdraw_offer(&g_wired, op->arg);
				printk("NTL WIRED: offer withdrawn (%u): the fetch answers not ready\r\n",
				       (unsigned int)op->arg);
			}
#endif
			break;
		case NTL_154_WOP_DELIVERY:
			/* reported by the ev callback (NTL_154_WEV_DELIVERY) */
			break;
		default:
			break;
		}
	}
}

/* The broadcast of one period (REQ-K-2, §9.6 BROADCASTING row). */
static void send_broadcast(void)
{
	uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN];
	uint8_t frame[NTL_154_WF_MAX];
	size_t len = 0;
	int rc;

	if (!ntl_154_wired_broadcasting(&g_b154)) {
		return;
	}
	if (ntl_wired_state(&g_wired) != NTL_WIRED_BROADCASTING) {
		return;
	}
	rc = ntl_wired_broadcast_payload(&g_wired, payload);
	if (rc != NTL_OK) {
		return;
	}
	rc = ntl_154_wired_broadcast_frame(&g_b154, payload, frame,
					   sizeof(frame), &len);
	if (rc != NTL_OK) {
		printk("NTL WIRED: broadcast frame build failed (%d)\r\n", rc);
		return;
	}
	rc = app_radio154_tx(frame, len - 2u);
	ntl_154_wired_broadcast_result(&g_b154, rc == 0);
	printk("NTL WIRED: tx type=0x%02x len=%u seq=%u peer=ffff result=%s\r\n",
	       (unsigned int)NTL_FT_154_BROADCAST, (unsigned int)len,
	       (unsigned int)frame[2],
	       rc == 0 ? "sent" : (rc == -EBUSY ? "busy" : "error"));
#if defined(CONFIG_NTL_BENCH_TRACE)
	{
		static char trace[2 * APP_RADIO154_MAX_PSDU + 1];

		printk("NTL WIRED: tx data=%s\r\n",
		       app_radio154_hex(trace, frame, len));
	}
#endif
	if (rc != 0) {
		counts_on_change();
	}
}

static void handle_ev(struct w154_ev *ev)
{
	ntl_wired_state_t before = ntl_wired_state(&g_wired);
	ntl_wired_state_t after;

	switch (ev->type) {
	case W154_EV_RX: {
		ntl_154_drop_t d = ntl_154_wired_on_frame(&g_b154, ev->rx.data,
							  ev->rx.len, &g_ops);

		print_rx(&ev->rx, d);
		if (d == NTL_154_OK) {
#if defined(CONFIG_NTL_BENCH)
			if (ev->rx.len >= 23u && ev->rx.data[22] ==
						    (uint8_t)NTL_FT_154_DATA_PIECE) {
				app_bench_note_data_piece();
			}
#endif
			run_ops();
		}
		break;
	}
	case W154_EV_CONFIRM:
		ntl_154_wired_on_confirm(&g_b154, ev->code, ev->ok, &g_ops);
		run_ops();
		break;
	case W154_EV_TIMER:
		printk("NTL WIRED: timer %s expired\r\n",
		       ev->code == NTL_WTIMER_SETUP ? "SETUP" : "IDLE");
		ntl_154_wired_on_timer(&g_b154, ev->code, &g_ops);
		run_ops();
		break;
	case W154_EV_BCAST_TICK:
		send_broadcast();
		break;
	case W154_EV_BCAST_START:
		ntl_154_wired_on_broadcast_start(&g_b154, &g_ops);
		run_ops();
		break;
	case W154_EV_COUNTS:
		app_radio154_print_repeats();
		print_counts();
		break;
	default:
		break;
	}
	after = ntl_wired_state(&g_wired);
	if (after != before) {
		printk("NTL WIRED: state %s\r\n", state_name(after));
	}
	counts_on_change();
}

static void worker_thread(void *p1, void *p2, void *p3)
{
	struct w154_ev ev;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		if (k_msgq_get(&g_w154_evq, &ev, K_FOREVER) == 0) {
			handle_ev(&ev);
		}
	}
}

/* The broadcast period (REQ-K-2): one tick per period. */
static void bcast_thread(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		int64_t now = k_uptime_get();
		int64_t period = CONFIG_NTL_ADV_PERIOD_MS;
		int64_t next = (now / period + 1) * period;
		struct w154_ev ev;

		k_sleep(K_MSEC(next - now));
		memset(&ev, 0, sizeof(ev));
		ev.type = W154_EV_BCAST_TICK;
		post(&ev);
	}
}

/* The counters line every CONFIG_NTL_BENCH_COUNTS_MS; a change is printed at
 * once by the worker. */
static void counts_thread(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		struct w154_ev ev;

		k_sleep(K_MSEC(CONFIG_NTL_BENCH_COUNTS_MS));
		memset(&ev, 0, sizeof(ev));
		ev.type = W154_EV_COUNTS;
		post(&ev);
	}
}

static void timer_work_fn(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);
	struct w154_ev ev;

	memset(&ev, 0, sizeof(ev));
	if (dwork == &g_setup_work) {
		ev.type = W154_EV_TIMER;
		ev.code = NTL_WTIMER_SETUP;
	} else if (dwork == &g_idle_work) {
		ev.type = W154_EV_TIMER;
		ev.code = NTL_WTIMER_IDLE;
	} else {
		ev.type = W154_EV_BCAST_START;
	}
	post(&ev);
}

/* REQ-A-1, DEF-4: the wired device's clock, the time of the broadcast record. */
static uint32_t wired_time_now(void *ctx)
{
	ARG_UNUSED(ctx);
	return app_epoch_now();
}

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

K_THREAD_STACK_DEFINE(w154_stack, CONFIG_NTL_WIRED_WORK_STACK_SIZE);
static struct k_thread w154_thread_data;
K_THREAD_STACK_DEFINE(w154_bcast_stack, 1024);
static struct k_thread w154_bcast_thread_data;
K_THREAD_STACK_DEFINE(w154_counts_stack, 768);
static struct k_thread w154_counts_thread_data;

int app_wired154_start(void)
{
	ntl_wired_config_t cfg;
	uint8_t own[NTL_154_ADDR_LEN];
	uint8_t *own_ptr = NULL;
	struct w154_ev ev;
	int rc;

	printk("NTL WIRED: restart (spec 1.0.0)\r\n");
	rc = app_store_init();
	if (rc != 0) {
		return rc;
	}
	rc = app_keys_init(&g_keys, NTL_REGISTRY_ROLE_WIRED);
	if (rc != NTL_OK) {
		printk("NTL WIRED: no valid registry or no wired entry for %u (%d); not starting\r\n",
		       (unsigned int)CONFIG_NTL_DEVICE_ID, rc);
		return rc;
	}
	(void)app_keys_cache_peers(&g_keys);

	if (strlen(CONFIG_NTL_154_EXT_ADDR) > 0u) {
		if (parse_addr(CONFIG_NTL_154_EXT_ADDR, own) != 0) {
			printk("NTL WIRED: CONFIG_NTL_154_EXT_ADDR is not 16 hex characters; not starting\r\n");
			return -EINVAL;
		}
		own_ptr = own;
	}
	rc = app_radio154_init(CONFIG_NTL_154_PAN_ID, CONFIG_NTL_154_CHANNEL,
			       CONFIG_NTL_154_TX_POWER_DBM, own_ptr);
	if (rc != 0) {
		printk("NTL WIRED: radio init failed (%d); not starting\r\n", rc);
		return rc;
	}

	memset(&cfg, 0, sizeof(cfg));
	cfg.own_id = g_keys.own_id;
	cfg.registry_buf = g_registry_buf;
	cfg.registry_cap = sizeof(g_registry_buf);
	cfg.store = app_store();
	cfg.keys = app_keys_provider;
	cfg.key_ctx = &g_keys;
	cfg.time_now = wired_time_now;
	cfg.params.broadcast_period_ms = CONFIG_NTL_ADV_PERIOD_MS;
	cfg.params.broadcast_restart_after_exchange_ms =
		CONFIG_NTL_ADV_RESTART_AFTER_DISCONNECT_MS;
	cfg.params.setup_timeout_ms = CONFIG_NTL_SETUP_TIMEOUT_MS;
	cfg.params.idle_timeout_ms = CONFIG_NTL_IDLE_TIMEOUT_MS;
	/* REQ-BC-6, REQ-BC-10: the 802.15.4 binding: 103 octets, pushed */
	cfg.binding = ntl_frame154_binding();
	ntl_wired_init(&g_wired, &cfg);
	/* the provider follows the registry the core
	 * uses now (a signed change applied by "changes" drops the old keys). */
	app_keys_follow(&g_keys, &g_wired.reg.view);
	if (!ntl_wired_set_position(&g_wired,
				    (int32_t)CONFIG_NTL_WIRED_LATITUDE_E4,
				    (int32_t)CONFIG_NTL_WIRED_LONGITUDE_E4)) {
		printk("NTL WIRED: the Kconfig position is outside the ranges of DEF-5\r\n");
	}
	ntl_154_wired_init(&g_b154, &g_wired, CONFIG_NTL_154_PAN_ID,
			   app_radio154_own(), app_radio154_first_seq(), on_ev,
			   NULL);

	{
		char hex[2 * NTL_154_ADDR_LEN + 1];

		printk("NTL WIRED: ready device=%u addr=%s channel=%u pan=0x%04x\r\n",
		       (unsigned int)g_keys.own_id,
		       app_radio154_hex(hex, app_radio154_own(),
				NTL_154_ADDR_LEN),
		       (unsigned int)CONFIG_NTL_154_CHANNEL,
		       (unsigned int)CONFIG_NTL_154_PAN_ID);
		printk("NTL WIRED: 802.15.4 raw mode, tx power %d dBm, sequence number %u, registry version %u, setup timeout %u ms, idle timeout %u ms\r\n",
		       (int)CONFIG_NTL_154_TX_POWER_DBM,
		       (unsigned int)g_b154.seq,
		       (unsigned int)ntl_wired_registry_version(&g_wired),
		       (unsigned int)CONFIG_NTL_SETUP_TIMEOUT_MS,
		       (unsigned int)CONFIG_NTL_IDLE_TIMEOUT_MS);
	}

	app_radio154_set_rx_handler(w154_on_rx);
	k_work_init_delayable(&g_setup_work, timer_work_fn);
	k_work_init_delayable(&g_idle_work, timer_work_fn);
	k_work_init_delayable(&g_bcast_work, timer_work_fn);

	(void)k_thread_create(&w154_thread_data, w154_stack,
			      K_THREAD_STACK_SIZEOF(w154_stack), worker_thread,
			      NULL, NULL, NULL, K_PRIO_PREEMPT(5), 0,
			      K_NO_WAIT);
	(void)k_thread_create(&w154_bcast_thread_data, w154_bcast_stack,
			      K_THREAD_STACK_SIZEOF(w154_bcast_stack),
			      bcast_thread, NULL, NULL, NULL, K_PRIO_PREEMPT(7),
			      0, K_NO_WAIT);
	(void)k_thread_create(&w154_counts_thread_data, w154_counts_stack,
			      K_THREAD_STACK_SIZEOF(w154_counts_stack),
			      counts_thread, NULL, NULL, NULL,
			      K_PRIO_PREEMPT(7), 0, K_NO_WAIT);

	/* the start: the broadcast period runs (BROADCAST_STARTED) */
	memset(&ev, 0, sizeof(ev));
	ev.type = W154_EV_BCAST_START;
	post(&ev);
#if defined(CONFIG_NTL_BENCH)
	app_bench_start();
#endif
	return 0;
}

#if defined(CONFIG_NTL_BENCH)
int app_bench_wired_offer(uint32_t battery_id, uint16_t number, size_t n)
{
	size_t len = 0;
	const uint8_t *payload = app_bench_payload(&len);

	ARG_UNUSED(n);
	return ntl_wired_offer(&g_wired, battery_id, number, payload, len);
}

int app_bench_wired_notready(uint32_t battery_id, uint16_t number, size_t n)
{
	int rc = app_bench_wired_offer(battery_id, number, n);

	if (rc == NTL_OK) {
		app_bench_arm(battery_id);
	}
	return rc;
}

int app_bench_wired_withdraw(uint32_t battery_id)
{
	int rc = NTL_ERR_NOT_FOUND;

	for (size_t i = 0; i < NTL_WIRED_OFFERS; i++) {
		if (g_wired.offers[i].used &&
		    g_wired.offers[i].battery_id == battery_id) {
			rc = NTL_OK;
		}
	}
	ntl_wired_withdraw_offer(&g_wired, battery_id);
	return rc;
}

int app_bench_wired_changes(const uint8_t *list, size_t len)
{
	return ntl_wired_give_registry_changes(&g_wired, list, len);
}

int app_bench_wired_position(int32_t lat_e4, int32_t lon_e4)
{
	return ntl_wired_set_position(&g_wired, lat_e4, lon_e4) ? NTL_OK
								 : NTL_ERR_FORMAT;
}

void app_bench_wired_info(uint16_t *regver, uint32_t *entries, int32_t *lat_e4,
			  int32_t *lon_e4)
{
	*regver = ntl_wired_registry_version(&g_wired);
	*entries = g_wired.reg.view.entry_count;
	*lat_e4 = 0;
	*lon_e4 = 0;
	(void)ntl_wired_get_position(&g_wired, lat_e4, lon_e4);
}
#endif
