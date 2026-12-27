/*
 * NTL firmware — the battery role over Bluetooth LE (spec 1.0.0,
 * gatt.md §5, state.md §6.2; CONFIG_NTL_ROLE_BATTERY, CONFIG_NTL_RADIO_BLE).
 *
 * The protocol core (ntl_battery_session.c, ntl_ble_bat.c) decides; this file
 * is the BLE binding's adapter: the scan reports, the connection and GATT
 * callbacks and the timers are turned into the binding-neutral events of
 * REQ-BC-2, and the commands the core returns (OpenExchange, CloseExchange,
 * SendMessage, Requested, timers, outcome) are carried out with the Zephyr
 * GATT client.
 *
 * 1.0.0: the eight messages of DEF-7 in pieces (a data message 36 + n and a
 * fetched-data message 30 + n, one write / one read per piece), the read again
 * after "not ready" (READ_FETCH), the refusal byte on the ack characteristic,
 * the time limits the application supplies (REQ-A-21: notReadyMax,
 * notReadyWaitMs). No stored value.
 */
#include "app_battery.h"

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/hci.h>

#include "app_stacks.h"

#include "ntl/ntl_accept.h"
#include "ntl/ntl_ble.h"
#include "ntl/ntl_ble_bat.h"
#include "ntl/ntl_bytes.h"
#include "ntl/ntl_registry.h"
#include "ntl/ntl_session.h"
#include "app_demo_registry.h"
#include "app_keys.h"
#include "app_store.h"
#if defined(CONFIG_NTL_BENCH)
#include "app_bench.h"
#endif

/* SCAN_PERIOD_MS / SCAN_WINDOW_MS (REQ-A-21) in 0.625 ms units. */
#define SCAN_INTERVAL_UNITS (((CONFIG_NTL_SCAN_PERIOD_MS) * 1000) / 625)
#define SCAN_WINDOW_UNITS   (((CONFIG_NTL_SCAN_WINDOW_MS) * 1000) / 625)

BUILD_ASSERT(SCAN_WINDOW_UNITS >= 0x0004 && SCAN_WINDOW_UNITS <= SCAN_INTERVAL_UNITS &&
	     SCAN_INTERVAL_UNITS <= 0x4000,
	     "CONFIG_NTL_SCAN_WINDOW_MS / CONFIG_NTL_SCAN_PERIOD_MS outside the Bluetooth scan range");

/* The scan report carries the address as the core event does (ntl_bevent_t:
 * addr[NTL_PEER_LEN], REQ-BC-9); a bt_addr_le_t is that: the type octet and
 * the six of the address. */
BUILD_ASSERT(sizeof(bt_addr_le_t) <= NTL_PEER_LEN,
	     "bt_addr_le_t is larger than the address of the core event");

static const struct bt_le_scan_param scan_param = BT_LE_SCAN_PARAM_INIT(
	BT_LE_SCAN_TYPE_PASSIVE, BT_LE_SCAN_OPT_NONE, SCAN_INTERVAL_UNITS,
	SCAN_WINDOW_UNITS);

/* REQ-A-21: the backoff list the application supplies (retryMax entries, the
 * prototype values of doc/implementing.md §6: 2000 ms, then 4000 ms). */
static const uint32_t backoff_ms[] = {
	CONFIG_NTL_BACKOFF_1_MS,
	CONFIG_NTL_BACKOFF_2_MS,
};

BUILD_ASSERT(CONFIG_NTL_RETRY_MAX <= ARRAY_SIZE(backoff_ms),
	     "CONFIG_NTL_RETRY_MAX needs that many CONFIG_NTL_BACKOFF_n_MS values");

static app_keys_t g_keys;
static ntl_battery_t g_bat;
static uint8_t g_registry_buf[NTL_REGISTRY_MAX]; /* the session's registry file */
static K_MUTEX_DEFINE(g_lock);

static struct bt_conn *g_conn;
static bool scanning;

static K_SEM_DEFINE(g_outcome_sem, 0, 1);

/* The four core timers are the values of ntl_battery_timer_t; the binding's
 * two (connect, discover) follow them. */
#define BAT_TIMER_COUNT    6u
static struct k_work_delayable g_timers[BAT_TIMER_COUNT];

struct ntl_ble_config {
	uint32_t connect_timeout_ms;
	uint32_t discover_timeout_ms;
	uint16_t preferred_mtu;
};
static struct ntl_ble_config g_ble_cfg;

/* The kind of the message the GATT client last wrote (DATA pieces, ACK8) and
 * the kind of the message a read expects (NONCE_MESSAGE or FETCHED_DATA). */
static uint8_t g_write_kind;
/* The last ACK is a write with response (gatt.md §5.1), and the core closes the
 * exchange right after it. A disconnect at once would cancel the write, and the
 * wired device would never learn of the delivery (REQ-A-27): the disconnect
 * waits for the write to end. It always ends: with its response, or with an
 * error when the link is lost or the ATT timeout expires. */
static atomic_t g_last_ack_busy;
static atomic_t g_close_waits;
static uint8_t g_read_kind;

#define BLE_TIMER_CONNECT  NTL_BLE_BAT_TIMER_CONNECT
#define BLE_TIMER_DISCOVER NTL_BLE_BAT_TIMER_DISCOVER
#define BLE_BEV_CONNECTED  NTL_BLE_BAT_BEV_CONNECTED
#define BLE_BEV_MTU        NTL_BLE_BAT_BEV_MTU
#define BLE_BEV_SERVICES   NTL_BLE_BAT_BEV_SERVICES
#define BLE_BEV_ATT_RESPONSE NTL_BLE_BAT_BEV_ATT_RESPONSE
static ntl_ble_bat_t g_batq;

#if defined(CONFIG_NTL_BENCH)
static bool g_submit_pending;
static uint32_t g_attempts;     /* OpenExchange commands of this submission */
static bool g_ack_seen;         /* an 18-octet ACK notification arrived (this submission) */
#endif

static void battery_pump(void);
static void battery_run(const ntl_bcommands_t *cmds);
static void ble_mtu_exchange(void);
static int start_discovery(void);
static void discover_failed_event(void);
static void bat_timer_start(uint32_t timer, uint32_t ms);
static void bat_timer_cancel(uint32_t timer);
static void bat_work_submit(void);

/* --------------------- the Bluetooth-callback work queue --------------- */

/*
 * No Bluetooth callback of the battery role calls the protocol core: the
 * crypto (CMAC, AES-GCM, SHA-256, ECDSA for a registry change) and the store
 * writes run on the battery work queue, thread ntl_bat_wq with the stack of
 * CONFIG_NTL_BATTERY_WORK_STACK_SIZE. The callbacks only copy and submit.
 */
#define BAT_CB_QUEUE 2
#define BAT_SCAN_QUEUE 8
#define BAT_WORK_PRIO 5

typedef struct {
	uint8_t type;   /* an ntl_bevent_type_t of the core */
	uint8_t kind;   /* ntl_kind_t of the message */
	bool issued;    /* DeliveryFailed */
	uint32_t outcome;
	bool has_data;
	uint16_t len;
	uint8_t data[NTL_BLE_MAX_PIECE]; /* the largest reply: one piece */
} bat_cb_event_t;

typedef struct {
	uint8_t addr[NTL_PEER_LEN];
	uint8_t addr_len;
	int8_t rssi;
	uint16_t len;
	bool has_payload;
	uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN];
	uint32_t uptime_ms;
} bat_scan_report_t;

static void bat_handle_broadcast(const bat_scan_report_t *rep);

static bat_cb_event_t g_cb_q[BAT_CB_QUEUE];
static uint8_t g_cb_head;
static uint8_t g_cb_tail;

static bat_scan_report_t g_scan_q[BAT_SCAN_QUEUE];
static uint8_t g_scan_head;
static uint8_t g_scan_tail;
static uint32_t g_scan_dropped;

K_THREAD_STACK_DEFINE(bat_wq_stack, CONFIG_NTL_BATTERY_WORK_STACK_SIZE);
static struct k_work_q bat_wq;
static struct k_work bat_work;
static const struct k_work_queue_config bat_wq_cfg = {
	.name = "ntl_bat_wq",
};

static void bat_work_fn(struct k_work *work)
{
	bool did_one = false;

	ARG_UNUSED(work);
	for (;;) {
		bat_scan_report_t rep;
		bat_cb_event_t cb;
		bool did = false;

		k_mutex_lock(&g_lock, K_FOREVER);
		if (g_scan_tail != g_scan_head) {
			rep = g_scan_q[g_scan_tail];
			g_scan_tail = (uint8_t)((g_scan_tail + 1u) % BAT_SCAN_QUEUE);
			bat_handle_broadcast(&rep);
			did = true;
		} else if (g_cb_tail != g_cb_head) {
			ntl_bevent_t ev;

			cb = g_cb_q[g_cb_tail];
			g_cb_tail = (uint8_t)((g_cb_tail + 1u) % BAT_CB_QUEUE);
			memset(&ev, 0, sizeof(ev));
			ev.type = (ntl_bevent_type_t)cb.type;
			ev.kind = cb.kind;
			ev.issued = cb.issued;
			ev.outcome = cb.outcome;
			if (cb.has_data) {
				ev.data = cb.data;
				ev.len = cb.len;
			}
			if (!ntl_ble_bat_push(&g_batq, &ev)) {
				printk("NTL BATTERY: event queue full, %u dropped (callback event %u)\r\n",
				       (unsigned int)ntl_ble_bat_dropped(&g_batq),
				       (unsigned int)ev.type);
			}
			battery_pump();
			did = true;
		} else if (ntl_ble_bat_pending(&g_batq)) {
			battery_pump();
			did = true;
		}
		k_mutex_unlock(&g_lock);
		if (!did) {
			break;
		}
		did_one = true;
	}
#if defined(CONFIG_INIT_STACKS) && defined(CONFIG_THREAD_STACK_INFO)
	if (did_one) {
		app_stacks_print_self("NTL BATTERY: ntl_bat_wq stack",
				      K_THREAD_STACK_SIZEOF(bat_wq_stack));
	}
#endif
}

static void bat_work_submit(void)
{
	int wrc = k_work_submit_to_queue(&bat_wq, &bat_work);

	if (wrc < 0) {
		printk("NTL BATTERY: work not submitted (%d)\r\n", wrc);
	}
}

static void battery_post(const ntl_bevent_t *ev)
{
	k_mutex_lock(&g_lock, K_FOREVER);
	if (!ntl_ble_bat_push(&g_batq, ev)) {
		printk("NTL BATTERY: event queue full, %u dropped (event %u)\r\n",
		       (unsigned int)ntl_ble_bat_dropped(&g_batq),
		       (unsigned int)ev->type);
	}
	k_mutex_unlock(&g_lock);
	bat_work_submit();
}

static void battery_post_ble(uint8_t ble_type, bool ok, uint16_t mtu)
{
	k_mutex_lock(&g_lock, K_FOREVER);
	if (!ntl_ble_bat_push_ble(&g_batq, ble_type, ok, mtu)) {
		printk("NTL BATTERY: event queue full, %u dropped (binding event %u)\r\n",
		       (unsigned int)ntl_ble_bat_dropped(&g_batq),
		       (unsigned int)ble_type);
	}
	k_mutex_unlock(&g_lock);
	bat_work_submit();
}

static void battery_post_link_lost(void)
{
	k_mutex_lock(&g_lock, K_FOREVER);
	if (!ntl_ble_bat_push_link_lost(&g_batq)) {
		printk("NTL BATTERY: event queue full, %u dropped (link loss)\r\n",
		       (unsigned int)ntl_ble_bat_dropped(&g_batq));
	}
	k_mutex_unlock(&g_lock);
	bat_work_submit();
}

/* Queues one callback event (the Bluetooth RX thread). A value longer than the
 * copy buffer is passed on as "no data": the consumers of the core check the
 * length first and reach the same outcome with NULL data. */
static void battery_cb_push(uint32_t type, uint8_t kind, bool issued,
			    const void *data, uint16_t len)
{
	uint8_t next = (uint8_t)((g_cb_head + 1u) % BAT_CB_QUEUE);

	k_mutex_lock(&g_lock, K_FOREVER);
	if (next == g_cb_tail) {
		k_mutex_unlock(&g_lock);
		printk("NTL BATTERY: callback event queue full, event %u dropped\r\n",
		       (unsigned int)type);
		return;
	}
	memset(&g_cb_q[g_cb_head], 0, sizeof(g_cb_q[g_cb_head]));
	g_cb_q[g_cb_head].type = (uint8_t)type;
	g_cb_q[g_cb_head].kind = kind;
	g_cb_q[g_cb_head].issued = issued;
	g_cb_q[g_cb_head].has_data = (data != NULL && len <= NTL_BLE_MAX_PIECE);
	g_cb_q[g_cb_head].len = g_cb_q[g_cb_head].has_data ? len : 0;
	if (g_cb_q[g_cb_head].has_data) {
		memcpy(g_cb_q[g_cb_head].data, data, len);
	}
	g_cb_head = next;
	k_mutex_unlock(&g_lock);
	bat_work_submit();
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

/* REQ-M-8: the verdict counters, counts only and no field values. */
static void print_counts(void)
{
	printk("NTL COUNTS accept=%u bad_length=%u unknown_device=%u bad_mac=%u\r\n",
	       (unsigned int)ntl_battery_verdict_count(&g_bat, NTL_VERDICT_ACCEPT),
	       (unsigned int)ntl_battery_verdict_count(&g_bat, NTL_VERDICT_BAD_LENGTH),
	       (unsigned int)ntl_battery_verdict_count(&g_bat, NTL_VERDICT_UNKNOWN_DEVICE),
	       (unsigned int)ntl_battery_verdict_count(&g_bat, NTL_VERDICT_BAD_MAC));
}

/* ------------------------------------------------------ the event queue -- */

static void battery_on_cmds(void *ctx, const ntl_bcommands_t *cmds)
{
	(void)ctx;
	battery_run(cmds);
}

static void battery_on_act(void *ctx, ntl_ble_bat_act_t what, uint32_t timer,
			   uint32_t ms)
{
	(void)ctx;
	switch (what) {
	case NTL_BLE_BAT_ACT_MTU_EXCHANGE:
		ble_mtu_exchange();
		break;
	case NTL_BLE_BAT_ACT_DISCOVER:
		if (start_discovery() != 0) {
			discover_failed_event();
		}
		break;
	case NTL_BLE_BAT_ACT_TIMER_START:
		bat_timer_start(timer, ms);
		break;
	case NTL_BLE_BAT_ACT_TIMER_CANCEL:
		bat_timer_cancel(timer);
		break;
	default:
		break;
	}
}

static void battery_pump(void)
{
	ntl_ble_bat_pump(&g_batq);
}

/* ------------------------------------------------------------- GATT ----- */

static struct bt_uuid_128 g_peer_svc_uuid;
static struct bt_uuid_128 g_nonce_uuid;
static struct bt_uuid_128 g_data_uuid;
static struct bt_uuid_128 g_ack_uuid;

static void uuid128_set(struct bt_uuid_128 *u, const uint8_t v[16])
{
	uint8_t wire[NTL_REGISTRY_UUID_LEN];

	ntl_ble_uuid128_wire_order(v, wire);
	u->uuid.type = BT_UUID_TYPE_128;
	memcpy(u->val, wire, sizeof(wire));
}

/* REQ-R-4, REQ-R-5: the three characteristic UUIDs of the wired device's
 * service UUID (octet 15 = F1/F2/F3). */
static int peer_characteristic_uuids(const uint8_t service_uuid[16])
{
	struct bt_uuid_128 *uuids[3] = { &g_nonce_uuid, &g_data_uuid, &g_ack_uuid };
	static const uint8_t tags[3] = { NTL_REGISTRY_TAG_NONCE,
					 NTL_REGISTRY_TAG_DATA,
					 NTL_REGISTRY_TAG_ACK };
	int rc;

	for (size_t i = 0; i < 3; i++) {
		uint8_t u[NTL_REGISTRY_UUID_LEN];

		rc = ntl_ble_characteristic_uuid(service_uuid, tags[i], u);
		if (rc != NTL_OK) {
			return rc;
		}
		memset(uuids[i], 0, sizeof(*uuids[i]));
		uuid128_set(uuids[i], u);
	}
	return NTL_OK;
}

enum {
	DISC_PRIMARY = 0,
	DISC_CHARACTERISTICS,
	DISC_DESCRIPTOR,
};

static struct {
	uint8_t step;
	uint16_t svc_start;
	uint16_t svc_end;
	uint16_t nonce_handle;
	uint16_t data_handle;
	uint16_t ack_handle;
	uint16_t ccc_handle;
	uint8_t chars;
	bool unknown_char;
} g_disc;

static struct bt_gatt_discover_params g_disc_params;
static struct bt_gatt_subscribe_params g_sub_params;
static struct bt_gatt_write_params g_write_params;
static struct bt_gatt_read_params g_read_params;
static struct bt_gatt_exchange_params g_mtu_params;
static uint8_t g_write_buf[NTL_BLE_MAX_PIECE];

static void on_mtu_exchange(struct bt_conn *conn, uint8_t err,
			    struct bt_gatt_exchange_params *params)
{
	uint16_t mtu;

	ARG_UNUSED(params);
	if (conn != g_conn) {
		return;
	}
	mtu = bt_gatt_get_mtu(conn);
	if (mtu == 0u) {
		printk("NTL BATTERY: MTU exchange: no ATT channel left (err 0x%02x)\r\n",
		       (unsigned int)err);
		return;
	}
	printk("NTL BATTERY: MTU %u negotiated (exchange %s, err 0x%02x)\r\n",
	       (unsigned int)mtu, err == 0u ? "ok" : "failed",
	       (unsigned int)err);
	battery_post_ble(BLE_BEV_MTU, err == 0u, mtu);
}

/* REQ-G-20: MessageDelivered(kind) for an ATT_WRITE_RSP of a data piece or of
 * the last ACK; an ATT_ERROR_RSP is a DeliveryFailed (the request was issued). */
static void on_write_done(struct bt_conn *conn, uint8_t err,
			  struct bt_gatt_write_params *params)
{
	ntl_bevent_t ev;

	ARG_UNUSED(params);
	printk("NTL BATTERY: write response, err 0x%02x\r\n", (unsigned int)err);
	if (atomic_cas(&g_last_ack_busy, 1, 0) && atomic_cas(&g_close_waits, 1, 0)) {
		(void)bt_conn_disconnect(conn, BT_HCI_ERR_REMOTE_USER_TERM_CONN);
	}
	memset(&ev, 0, sizeof(ev));
	ev.kind = g_write_kind;
	if (err == 0) {
		ev.type = NTL_BEV_MESSAGE_DELIVERED;
	} else {
		ev.type = NTL_BEV_DELIVERY_FAILED;
		ev.issued = true;
	}
	battery_post(&ev);
}

/* The notification of the ack characteristic: the 18-octet ACK, the 16-octet
 * last ACK (not received by the battery) or the 1-octet refusal byte (§3.8). */
static uint8_t on_notify(struct bt_conn *conn,
			 struct bt_gatt_subscribe_params *params,
			 const void *data, uint16_t length)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(params);
	if (data == NULL) {
		return BT_GATT_ITER_STOP;
	}
	printk("NTL BATTERY: notification of %u octets\r\n", (unsigned int)length);
#if defined(CONFIG_NTL_BENCH)
	if (length == NTL_ACK_LEN) {
		g_ack_seen = true;
	}
#endif
	battery_cb_push(NTL_BEV_MESSAGE_RECEIVED,
			length == NTL_REFUSAL_LEN ? (uint8_t)NTL_KIND_REFUSAL
						 : (uint8_t)NTL_KIND_ACK,
			false, data, length);
	return BT_GATT_ITER_CONTINUE;
}

/* The read of the nonce / fetch characteristic (REQ-G-23): the 21-octet nonce
 * message or one piece of the fetched-data message, at most maxPiece(MTU). */
static uint8_t on_read_cb(struct bt_conn *conn, uint8_t err,
			  struct bt_gatt_read_params *params, const void *data,
			  uint16_t length)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(params);
	if (err != 0 || data == NULL) {
		/* a read that was refused (REQ-BC-7): the wired device's state
		 * does not allow it (REQ-G-12) */
		battery_cb_push(NTL_BEV_REFUSED, g_read_kind, false, NULL, 0);
		return BT_GATT_ITER_STOP;
	}
	printk("NTL BATTERY: read of %u octets (kind %u)\r\n",
	       (unsigned int)length, (unsigned int)g_read_kind);
	battery_cb_push(NTL_BEV_MESSAGE_RECEIVED, g_read_kind, false, data,
			length);
	return BT_GATT_ITER_STOP;
}

static void discover_failed_event(void)
{
	printk("NTL BATTERY: the NTL service was not found (REQ-G-5)\r\n");
	battery_post_ble(BLE_BEV_SERVICES, false, 0);
}

/* REQ-G-4: subscribe to the ack characteristic (CCC 0x0001). */
static void subscribe_ack(struct bt_conn *conn)
{
	memset(&g_sub_params, 0, sizeof(g_sub_params));
	g_sub_params.notify = on_notify;
	g_sub_params.value = BT_GATT_CCC_NOTIFY;
	g_sub_params.value_handle = g_disc.ack_handle;
	g_sub_params.ccc_handle = g_disc.ccc_handle;
	if (bt_gatt_subscribe(conn, &g_sub_params) == 0) {
		printk("NTL BATTERY: service discovered, CCC 0x0001 written\r\n");
		printk("NTL BATTERY: discovery done: nonce 0x%04x data 0x%04x ack 0x%04x ccc 0x%04x\r\n",
		       (unsigned int)g_disc.nonce_handle,
		       (unsigned int)g_disc.data_handle,
		       (unsigned int)g_disc.ack_handle,
		       (unsigned int)g_disc.ccc_handle);
		battery_post_ble(BLE_BEV_SERVICES, true, 0);
	} else {
		printk("NTL BATTERY: subscribe to the ack characteristic failed (REQ-G-4)\r\n");
		battery_post_ble(BLE_BEV_SERVICES, false, 0);
	}
}

static uint8_t discover_step(struct bt_conn *conn, const struct bt_gatt_attr *attr);

static uint8_t discover_cb(struct bt_conn *conn, const struct bt_gatt_attr *attr,
			   struct bt_gatt_discover_params *params)
{
	uint8_t rc;

	ARG_UNUSED(params);
	k_mutex_lock(&g_lock, K_FOREVER);
	/* gatt.md §5.7.2: every ATT response received in DISCOVERING restarts
	 * the discover timer of the binding. */
	battery_post_ble(BLE_BEV_ATT_RESPONSE, true, 0);
	rc = discover_step(conn, attr);
	k_mutex_unlock(&g_lock);
	bat_work_submit();
	return rc;
}

static uint8_t discover_step(struct bt_conn *conn, const struct bt_gatt_attr *attr)
{
	if (g_disc.step == DISC_PRIMARY) {
		const struct bt_gatt_service_val *svc;

		if (attr == NULL) {
			discover_failed_event();
			return BT_GATT_ITER_STOP;
		}
		svc = attr->user_data;
		g_disc.svc_start = attr->handle;
		g_disc.svc_end = svc->end_handle;
		g_disc.step = DISC_CHARACTERISTICS;
		memset(&g_disc_params, 0, sizeof(g_disc_params));
		g_disc_params.func = discover_cb;
		g_disc_params.uuid = NULL;
		g_disc_params.start_handle = g_disc.svc_start;
		g_disc_params.end_handle = g_disc.svc_end;
		g_disc_params.type = BT_GATT_DISCOVER_CHARACTERISTIC;
		if (bt_gatt_discover(conn, &g_disc_params) != 0) {
			discover_failed_event();
		}
		return BT_GATT_ITER_STOP;
	}
	if (g_disc.step == DISC_CHARACTERISTICS) {
		const struct bt_gatt_chrc *chrc;

		if (attr == NULL) {
			if (g_disc.chars != 3u || g_disc.unknown_char ||
			    g_disc.nonce_handle == 0 || g_disc.data_handle == 0 ||
			    g_disc.ack_handle == 0) {
				discover_failed_event();
				return BT_GATT_ITER_STOP;
			}
			g_disc.step = DISC_DESCRIPTOR;
			memset(&g_disc_params, 0, sizeof(g_disc_params));
			g_disc_params.func = discover_cb;
			g_disc_params.start_handle =
				(uint16_t)(g_disc.ack_handle + 1u);
			g_disc_params.end_handle = g_disc.svc_end;
			g_disc_params.type = BT_GATT_DISCOVER_DESCRIPTOR;
			if (bt_gatt_discover(conn, &g_disc_params) != 0) {
				discover_failed_event();
			}
			return BT_GATT_ITER_STOP;
		}
		chrc = attr->user_data;
		g_disc.chars++;
		if (bt_uuid_cmp(chrc->uuid, &g_nonce_uuid.uuid) == 0) {
			g_disc.nonce_handle = chrc->value_handle;
		} else if (bt_uuid_cmp(chrc->uuid, &g_data_uuid.uuid) == 0) {
			g_disc.data_handle = chrc->value_handle;
		} else if (bt_uuid_cmp(chrc->uuid, &g_ack_uuid.uuid) == 0) {
			g_disc.ack_handle = chrc->value_handle;
		} else {
			g_disc.unknown_char = true;
		}
		return BT_GATT_ITER_CONTINUE;
	}
	/* DISC_DESCRIPTOR: the CCC of the ack characteristic (REQ-G-4). */
	if (attr == NULL) {
		if (g_disc.ccc_handle == 0) {
			discover_failed_event();
			return BT_GATT_ITER_STOP;
		}
		subscribe_ack(conn);
		return BT_GATT_ITER_STOP;
	}
	if (bt_uuid_cmp(attr->uuid, BT_UUID_GATT_CCC) == 0) {
		g_disc.ccc_handle = attr->handle;
	}
	return BT_GATT_ITER_CONTINUE;
}

/* --------------------------------------------------------- the commands - */

static void cmd_connect(uint32_t device_id, const uint8_t *addr, uint8_t addr_len)
{
	bt_addr_le_t peer;
	ntl_bevent_t ev;
	int rc;

	if (addr == NULL || addr_len != sizeof(peer)) {
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_BEV_DELIVERY_FAILED;
		ev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
		ev.issued = false;
		battery_post(&ev);
		return;
	}
	/* REQ-K-3: the scan stops when the session starts - before the
	 * connection is issued. */
	if (scanning) {
		rc = bt_le_scan_stop();
		if (rc == 0 || rc == -EALREADY) {
			scanning = false;
			printk("NTL BATTERY: scan stopped (REQ-K-3)\r\n");
		} else {
			printk("NTL BATTERY: scan stop failed (%d)\r\n", rc);
		}
	}
	/* The link parameters of the prototype (doc/implementing.md §6, gatt.md
	 * §5.9): connection interval 1000 ms, latency 0, supervision timeout
	 * 4000 ms. */
	memcpy(&peer, addr, sizeof(peer));
	rc = bt_conn_le_create(&peer, BT_CONN_LE_CREATE_CONN,
			       BT_LE_CONN_PARAM(800, 800, 0, 400), &g_conn);
	if (rc != 0) {
		printk("NTL BATTERY: connect failed (%d)\r\n", rc);
		g_conn = NULL;
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_BEV_DELIVERY_FAILED;
		ev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
		ev.issued = false;
		battery_post(&ev);
		return;
	}
	printk("NTL BATTERY: connecting to device_id=%u\r\n",
	       (unsigned int)device_id);
}

static int start_discovery(void)
{
	ntl_registry_entry_t entry;
	int rc;

	if (g_conn == NULL) {
		return -1;
	}
	rc = ntl_registry_lookup(&g_bat.reg.view, g_bat.wired_id,
				 NTL_REGISTRY_ROLE_WIRED, &entry);
	if (rc != NTL_OK) {
		return rc;
	}
	memset(&g_peer_svc_uuid, 0, sizeof(g_peer_svc_uuid));
	uuid128_set(&g_peer_svc_uuid, entry.service_uuid);
	rc = peer_characteristic_uuids(entry.service_uuid);
	if (rc != NTL_OK) {
		return rc;
	}
	memset(&g_disc, 0, sizeof(g_disc));
	g_disc.step = DISC_PRIMARY;
	memset(&g_disc_params, 0, sizeof(g_disc_params));
	g_disc_params.func = discover_cb;
	g_disc_params.uuid = &g_peer_svc_uuid.uuid;
	g_disc_params.start_handle = 0x0001;
	g_disc_params.end_handle = 0xFFFF;
	g_disc_params.type = BT_GATT_DISCOVER_PRIMARY;
	return bt_gatt_discover(g_conn, &g_disc_params);
}

/* Writes one piece (the data message or the last ACK). REQ-G-22: one ATT
 * operation at a time, each answered before the next; REQ-S-6: a write the
 * platform refuses at once (no ATT write request was sent) is a transport
 * failure with issued = false. */
static void gatt_write(uint16_t handle, const uint8_t *data, size_t len)
{
	ntl_bevent_t ev;

	if (len == 0u || len > sizeof(g_write_buf)) {
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_BEV_DELIVERY_FAILED;
		ev.kind = g_write_kind;
		ev.issued = false;
		battery_post(&ev);
		return;
	}
	memset(&g_write_params, 0, sizeof(g_write_params));
	g_write_params.func = on_write_done;
	g_write_params.handle = handle;
	g_write_params.offset = 0;
	g_write_params.data = g_write_buf;
	g_write_params.length = (uint16_t)len;
	memcpy(g_write_buf, data, len);
	atomic_set(&g_close_waits, 0);
	atomic_set(&g_last_ack_busy, g_write_kind == (uint8_t)NTL_KIND_ACK8 ? 1 : 0);
	if (g_conn == NULL || bt_gatt_write(g_conn, &g_write_params) != 0) {
		atomic_set(&g_last_ack_busy, 0);
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_BEV_DELIVERY_FAILED;
		ev.kind = g_write_kind;
		ev.issued = false;
		battery_post(&ev);
	}
}

static void gatt_read(uint16_t handle, uint8_t kind)
{
	ntl_bevent_t ev;
	int rc;

	g_read_kind = kind;
	memset(&g_read_params, 0, sizeof(g_read_params));
	g_read_params.func = on_read_cb;
	g_read_params.handle_count = 1;
	g_read_params.single.handle = handle;
	g_read_params.single.offset = 0;
	rc = (g_conn == NULL) ? -1 : bt_gatt_read(g_conn, &g_read_params);
	if (rc != 0) {
		/* the request could not be sent: a read that was not answered
		 * (REQ-S-4 READ_NONCE / READ_FETCH: PROTOCOL on a refusal) */
		memset(&ev, 0, sizeof(ev));
		ev.type = NTL_BEV_REFUSED;
		ev.kind = kind;
		battery_post(&ev);
	}
}

static void battery_update_scan(void)
{
	bool should_scan = (ntl_battery_state(&g_bat) == NTL_BATTERY_LISTENING);

	/* REQ-K-3: the scan stops when a session starts and in COOLDOWN. */
	if (should_scan && !scanning) {
		int rc = bt_le_scan_start(&scan_param, NULL);

		if (rc == 0) {
			scanning = true;
			printk("NTL BATTERY: scanning\r\n");
		}
	} else if (!should_scan && scanning) {
		(void)bt_le_scan_stop();
		scanning = false;
	}
}

static const char *timer_name(uint32_t timer)
{
	switch (timer) {
	case BLE_TIMER_CONNECT:
		return "CONNECT";
	case BLE_TIMER_DISCOVER:
		return "DISCOVER";
	case NTL_BTIMER_READ:
		return "READ";
	case NTL_BTIMER_WRITE:
		return "WRITE";
	case NTL_BTIMER_ACK:
		return "ACK";
	case NTL_BTIMER_COOLDOWN:
		return "COOLDOWN";
	default:
		return "?";
	}
}

static void bat_timer_start(uint32_t timer, uint32_t ms)
{
	if (timer < BAT_TIMER_COUNT) {
		printk("NTL BATTERY: timer %s %s %u ms\r\n", timer_name(timer),
		       k_work_delayable_is_pending(&g_timers[timer])
			       ? "restart"
			       : "start",
		       (unsigned int)ms);
		k_work_reschedule(&g_timers[timer], K_MSEC(ms));
	}
}

static void bat_timer_cancel(uint32_t timer)
{
	if (timer < BAT_TIMER_COUNT) {
		k_work_cancel_delayable(&g_timers[timer]);
	}
}

/* Carries out the commands of one event (lock held). */
static void battery_run(const ntl_bcommands_t *cmds)
{
	for (size_t i = 0; cmds != NULL && i < cmds->count; i++) {
		const ntl_bcommand_t *cmd = &cmds->cmd[i];

		switch (cmd->type) {
		case NTL_BCMD_OPEN_EXCHANGE:
#if defined(CONFIG_NTL_BENCH)
			g_attempts++;
#endif
			if (g_conn != NULL) {
				(void)bt_conn_disconnect(
					g_conn,
					BT_HCI_ERR_REMOTE_USER_TERM_CONN);
			}
			cmd_connect(cmd->device_id, cmd->peer, cmd->peer_len);
			ntl_ble_bat_opened(&g_batq);
			break;
		case NTL_BCMD_SEND_MESSAGE:
			g_write_kind = cmd->kind;
			if (cmd->kind == (uint8_t)NTL_KIND_ACK8 &&
			    cmd->len == NTL_HELD_LEN) {
				/* DEF-M-10, REQ-M-65: the ACK without a download */
				printk("NTL BATTERY: HELD written (%u octets)\r\n",
				       (unsigned int)cmd->len);
			} else if (cmd->kind == (uint8_t)NTL_KIND_ACK8) {
				printk("NTL BATTERY: ACK8 written (%u octets)\r\n",
				       (unsigned int)cmd->len);
			} else {
				printk("NTL BATTERY: DATA written (%u octets)\r\n",
				       (unsigned int)cmd->len);
#if defined(CONFIG_NTL_BENCH)
				app_bench_note_data_piece();
#endif
			}
			/* REQ-G-3, gatt.md §5.1: on the data characteristic for a
			 * piece of the data message, on the ack characteristic for
			 * the last ACK (DEF-M-9, 16 octets, REQ-M-60) or the ACK
			 * without a download (DEF-M-10, 28 octets, REQ-M-65). */
			gatt_write(cmd->kind == (uint8_t)NTL_KIND_ACK8
					   ? g_disc.ack_handle
					   : g_disc.data_handle,
				   cmd->data, cmd->len);
			break;
		case NTL_BCMD_REQUEST:
			/* REQ-BC-10, REQ-G-20, REQ-G-23: the read of the nonce
			 * message (first read) or of the next piece of the
			 * fetched data. */
			if (cmd->kind == (uint8_t)NTL_KIND_FETCHED_DATA) {
#if defined(CONFIG_NTL_BENCH)
				app_bench_note_fetch_piece();
#endif
				gatt_read(g_disc.nonce_handle,
					  (uint8_t)NTL_KIND_FETCHED_DATA);
			} else {
				gatt_read(g_disc.nonce_handle,
					  (uint8_t)NTL_KIND_NONCE_MESSAGE);
			}
			break;
		case NTL_BCMD_START_TIMER:
			bat_timer_start(cmd->code, (uint32_t)cmd->arg);
			break;
		case NTL_BCMD_CANCEL_TIMER:
			bat_timer_cancel(cmd->code);
			break;
		case NTL_BCMD_CLOSE_EXCHANGE:
			ntl_ble_bat_closed(&g_batq);
			if (g_conn != NULL) {
				/* after the last ACK: on_write_done disconnects,
				 * unless the write ended in the meantime */
				atomic_set(&g_close_waits, 1);
				if (atomic_get(&g_last_ack_busy) == 0 &&
				    atomic_cas(&g_close_waits, 1, 0)) {
					(void)bt_conn_disconnect(
						g_conn,
						BT_HCI_ERR_REMOTE_USER_TERM_CONN);
				}
			} else {
				ntl_bevent_t ev;

				memset(&ev, 0, sizeof(ev));
				ev.type = NTL_BEV_EXCHANGE_CLOSED;
				battery_post(&ev);
			}
			break;
		case NTL_BCMD_REPORT_OUTCOME: {
			uint32_t outcome = (uint32_t)cmd->arg;

			printk("NTL BATTERY: outcome %s (0x%04x)\r\n",
			       outcome_name(outcome), (unsigned int)outcome);
#if defined(CONFIG_NTL_BENCH)
			for (uint32_t k = 1; k < g_attempts; k++) {
				app_bench_note_retry();
			}
			app_bench_note_outcome(outcome);
			g_submit_pending = false;
#endif
			k_sem_give(&g_outcome_sem);
#if defined(CONFIG_THREAD_ANALYZER)
			app_stacks_print("NTL BATTERY: thread stacks after the session (CONFIG_THREAD_ANALYZER=y)");
#endif
			break;
		}
		default:
			break;
		}
	}
	battery_update_scan();
}

/* ---------------------------------------------- the BLE binding (gatt.md §5.7.2) */

static void ble_exchange_failed(uint32_t outcome)
{
	ntl_ble_bat_exchange_failed(&g_batq, outcome);
}

static void ble_mtu_exchange(void)
{
	uint16_t mtu;
	int rc;

	memset(&g_mtu_params, 0, sizeof(g_mtu_params));
	g_mtu_params.func = on_mtu_exchange;
	if (g_conn == NULL) {
		printk("NTL BATTERY: MTU exchange without a connection\r\n");
		ble_exchange_failed(NTL_OUTCOME_DISCONNECTED);
		return;
	}
	rc = bt_gatt_exchange_mtu(g_conn, &g_mtu_params);
	if (rc == 0) {
		return;
	}
	mtu = bt_gatt_get_mtu(g_conn);
	printk("NTL BATTERY: MTU exchange not sent (%d), MTU in force %u\r\n",
	       rc, (unsigned int)mtu);
	if (mtu == 0u) {
		ble_exchange_failed(NTL_OUTCOME_DISCONNECTED);
		return;
	}
	battery_post_ble(BLE_BEV_MTU, true, mtu);
}

/* --------------------------------------------------------------- timers -- */

static void timer_work_fn(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);
	ntl_bevent_t ev;
	size_t idx = 0;

	for (size_t i = 0; i < BAT_TIMER_COUNT; i++) {
		if (&g_timers[i] == dwork) {
			idx = i;
			break;
		}
	}
	printk("NTL BATTERY: timer %s expired\r\n", timer_name((uint32_t)idx));
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_TIMER_FIRED;
	ev.timer = (uint8_t)idx;
	battery_post(&ev);
}

/* ------------------------------------------------------------ scanning -- */

/* REQ-A-22: the time and the position of every accepted broadcast; the
 * protocol stores nothing of them and judges nothing. */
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

/* REQ-A-26: the fetched payload, "not ready" or the failure of the fetch. The
 * payload octets are not logged (REQ-A-19). */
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

static void bat_handle_broadcast(const bat_scan_report_t *rep)
{
	ntl_bevent_t ev;
	const ntl_bcommands_t *cmds;

	/* The acceptance rule applies in LISTENING only (REQ-S-4; REQ-K-3: the
	 * scan stops when the session starts). */
	if (ntl_battery_state(&g_bat) != NTL_BATTERY_LISTENING) {
		return;
	}
	/* REQ-BC-2: BroadcastReceived(payload, peer, rssi); the verdict is
	 * REQ-M-7 and the commands are those of ntl_battery_handle(). */
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_BROADCAST;
	ev.data = rep->has_payload ? rep->payload : NULL;
	ev.len = rep->len;
	memcpy(ev.addr, rep->addr, sizeof(ev.addr));
	ev.addr_len = rep->addr_len;
	ev.rssi = rep->rssi;
	cmds = ntl_battery_handle(&g_bat, &ev);
	if (g_bat.last_verdict == NTL_VERDICT_ACCEPT && rep->has_payload) {
		printk("NTL DISCOVERY t_ms=%u device_id=%u time=%u rssi=%d\r\n",
		       (unsigned int)rep->uptime_ms,
		       (unsigned int)ntl_get_u32le(rep->payload),
		       (unsigned int)ntl_get_u32le(rep->payload + 4),
		       (int)rep->rssi);
		print_counts();
	}
	battery_run(cmds);
	battery_pump();
}

/* The scan callback: it runs in the Bluetooth RX thread and only copies the
 * advertisement (address, RSSI, payload) into g_scan_q[] and submits the work
 * item; the acceptance rule and the session run in bat_work_fn(). */
static void on_scan_recv(const struct bt_le_scan_recv_info *info,
			 struct net_buf_simple *buf)
{
	const uint8_t *payload;
	size_t plen = 0;
	uint8_t next;
	uint32_t dropped;

	payload = ntl_ad_manufacturer_payload(buf->data, buf->len, &plen);
	if (payload == NULL) {
		return;
	}
	k_mutex_lock(&g_lock, K_FOREVER);
	next = (uint8_t)((g_scan_head + 1u) % BAT_SCAN_QUEUE);
	if (next == g_scan_tail) {
		g_scan_dropped++;
		dropped = g_scan_dropped;
		k_mutex_unlock(&g_lock);
		printk("NTL BATTERY: scan report queue full, report dropped (%u dropped)\r\n",
		       (unsigned int)dropped);
		return;
	}
	memset(&g_scan_q[g_scan_head], 0, sizeof(g_scan_q[g_scan_head]));
	g_scan_q[g_scan_head].addr_len = (uint8_t)sizeof(bt_addr_le_t);
	memcpy(g_scan_q[g_scan_head].addr, (const uint8_t *)info->addr,
	       sizeof(bt_addr_le_t));
	g_scan_q[g_scan_head].rssi = info->rssi;
	g_scan_q[g_scan_head].len = (uint16_t)plen;
	g_scan_q[g_scan_head].has_payload = (plen == NTL_BROADCAST_PAYLOAD_LEN);
	if (g_scan_q[g_scan_head].has_payload) {
		memcpy(g_scan_q[g_scan_head].payload, payload,
		       NTL_BROADCAST_PAYLOAD_LEN);
	}
	g_scan_q[g_scan_head].uptime_ms = k_uptime_get_32();
	g_scan_head = next;
	k_mutex_unlock(&g_lock);
	bat_work_submit();
}

static struct bt_le_scan_cb scan_cb = {
	.recv = on_scan_recv,
};

static void counts_thread(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	for (;;) {
		k_sleep(K_MSEC(CONFIG_NTL_SCAN_PERIOD_MS));
		print_counts();
	}
}

K_THREAD_STACK_DEFINE(counts_stack, 1024);
static struct k_thread counts_thread_data;

/* ------------------------------------------------------------- the submit */

#if defined(CONFIG_NTL_BENCH)
K_THREAD_STACK_DEFINE(submit_stack, 2048);
#else
static void submit_thread(void *p1, void *p2, void *p3)
{
	const uint8_t *payload = (const uint8_t *)CONFIG_NTL_BATTERY_PAYLOAD;
	size_t plen = strlen(CONFIG_NTL_BATTERY_PAYLOAD);
	int rc;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	for (;;) {
		k_mutex_lock(&g_lock, K_FOREVER);
		rc = ntl_battery_submit(&g_bat, payload, plen);
		k_mutex_unlock(&g_lock);
		if (rc == NTL_OK) {
			printk("NTL BATTERY: submit len=%u\r\n", (unsigned int)plen);
		} else if (rc != (int)NTL_OUTCOME_BAD_STATE) {
			printk("NTL BATTERY: submit refused (0x%04x)\r\n",
			       (unsigned int)rc);
			k_sleep(K_SECONDS(1));
			continue;
		}
		/* One outcome per submit (REQ-S-10), then the next submission. */
		k_sem_take(&g_outcome_sem, K_FOREVER);
		k_sleep(K_SECONDS(CONFIG_NTL_BATTERY_INTERVAL_S));
	}
}

K_THREAD_STACK_DEFINE(submit_stack, 2048);
static struct k_thread submit_thread_data;
#endif

#if defined(CONFIG_NTL_BENCH)
/* submit the pattern payload and wait for the one outcome. */
int app_bench_battery_start(uint32_t *outcome, uint32_t *ms, uint32_t *pieces,
			    int32_t *msgnum)
{
	size_t len = 0;
	const uint8_t *payload = app_bench_payload(&len);
	int rc;
	uint32_t t0;

	k_mutex_lock(&g_lock, K_FOREVER);
	g_attempts = 0;
	g_ack_seen = false;
	g_submit_pending = true;
	rc = ntl_battery_submit(&g_bat, payload, len);
	k_mutex_unlock(&g_lock);
	if (rc != NTL_OK) {
		g_submit_pending = false;
		return rc;
	}
	t0 = (uint32_t)k_uptime_get();
	k_sem_take(&g_outcome_sem, K_FOREVER);
	k_mutex_lock(&g_lock, K_FOREVER);
	*ms = (uint32_t)k_uptime_get() - t0;
	*pieces = app_bench_pieces();
	*outcome = NTL_OUTCOME_OK;
	(void)app_bench_take_outcome(outcome);
	*msgnum = g_ack_seen ? (int32_t)g_bat.ack_number : -1;
	/* the "not ready" answers of this exchange, as the core counted them */
	for (uint32_t k = 0; k < g_bat.not_ready_count; k++) {
		app_bench_note_notready();
	}
	k_mutex_unlock(&g_lock);
	return NTL_OK;
}
#endif

/* ------------------------------------------------------ connection ----- */

static void on_conn_connected(struct bt_conn *conn, uint8_t err)
{
	if (err != 0) {
		printk("NTL BATTERY: connection failed (0x%02x)\r\n", err);
		if (g_conn != NULL) {
			bt_conn_unref(g_conn);
			g_conn = NULL;
		}
		battery_post_ble(BLE_BEV_CONNECTED, false, 0);
		return;
	}
	g_conn = conn;
	printk("NTL BATTERY: connected\r\n");
	battery_post_ble(BLE_BEV_CONNECTED, true, 0);
}

static void on_conn_disconnected(struct bt_conn *conn, uint8_t reason)
{
	ARG_UNUSED(reason);
	if (conn != g_conn) {
		return;
	}
	bt_conn_unref(g_conn);
	g_conn = NULL;
	battery_post_link_lost();
}

BT_CONN_CB_DEFINE(battery_conn_cb) = {
	.connected = on_conn_connected,
	.disconnected = on_conn_disconnected,
};

int app_battery_start(void)
{
	ntl_battery_config_t cfg;
	int rc;

	printk("NTL BATTERY: restart (spec 1.0.0)\r\n");
	k_work_init_delayable(&g_timers[BLE_TIMER_CONNECT], timer_work_fn);
	k_work_init_delayable(&g_timers[BLE_TIMER_DISCOVER], timer_work_fn);
	k_work_init_delayable(&g_timers[NTL_BTIMER_READ], timer_work_fn);
	k_work_init_delayable(&g_timers[NTL_BTIMER_WRITE], timer_work_fn);
	k_work_init_delayable(&g_timers[NTL_BTIMER_ACK], timer_work_fn);
	k_work_init_delayable(&g_timers[NTL_BTIMER_COOLDOWN], timer_work_fn);
	k_work_init(&bat_work, bat_work_fn);
	k_work_queue_init(&bat_wq);
	k_work_queue_start(&bat_wq, bat_wq_stack,
			   K_THREAD_STACK_SIZEOF(bat_wq_stack), BAT_WORK_PRIO,
			   &bat_wq_cfg);

	rc = app_store_init();
	if (rc != 0) {
		return rc;
	}
	rc = app_keys_init(&g_keys, NTL_REGISTRY_ROLE_BATTERY);
	if (rc != NTL_OK) {
		printk("NTL BATTERY: no valid registry or no battery entry for %u (%d); no scan (REQ-R-1)\r\n",
		       (unsigned int)CONFIG_NTL_DEVICE_ID, rc);
		return rc;
	}
	/* REQ-C-4: K_BW and K_WB of the wired peers are derived once here, on
	 * the main thread (CONFIG_MAIN_STACK_SIZE), and cached. */
	(void)app_keys_cache_peers(&g_keys);

	memset(&cfg, 0, sizeof(cfg));
	cfg.own_id = g_keys.own_id;
	cfg.registry_buf = g_registry_buf;
	cfg.registry_cap = sizeof(g_registry_buf);
	cfg.keys = app_keys_provider;
	cfg.key_ctx = &g_keys;
	cfg.store = app_store();
	cfg.platform_key = NULL; /* read through the store at init (REQ-R-14) */
	/* REQ-A-21: the parameters the application supplies (doc/implementing.md §6). */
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
	/* REQ-BC-6, REQ-BC-10: the BLE binding is pulled; maxPiece(MTU) is the
	 * piece of the MTU the application asks for (REQ-M-27). */
	cfg.binding = ntl_ble_binding(CONFIG_NTL_PREFERRED_MTU);
	cfg.on_fetch_decision = battery_wants; /* REQ-A-25 */
	cfg.on_fetch = battery_on_fetch;
	cfg.on_broadcast = battery_on_broadcast;
	/* gatt.md §5.8 (REQ-G-21): the parameters of the BLE binding. */
	g_ble_cfg.connect_timeout_ms = CONFIG_NTL_CONNECT_TIMEOUT_MS;
	g_ble_cfg.discover_timeout_ms = CONFIG_NTL_DISCOVER_TIMEOUT_MS;
	g_ble_cfg.preferred_mtu = CONFIG_NTL_PREFERRED_MTU;
	{
		ntl_ble_bat_cfg_t bcfg = {
			.core = &g_bat,
			.connect_timeout_ms = g_ble_cfg.connect_timeout_ms,
			.discover_timeout_ms = g_ble_cfg.discover_timeout_ms,
			.on_cmds = battery_on_cmds,
			.on_act = battery_on_act,
			.ctx = NULL,
		};

		ntl_ble_bat_init(&g_batq, &bcfg);
	}
	ntl_battery_init(&g_bat, &cfg);
	/* the provider follows the registry the core
	 * uses now (a signed change applied in an exchange drops the old keys). */
	app_keys_follow(&g_keys, &g_bat.reg.view);

	memset(g_scan_q, 0, sizeof(g_scan_q));
	g_scan_head = 0;
	g_scan_tail = 0;
	g_scan_dropped = 0;

	printk("NTL BATTERY: scanning, window %u ms in %u ms (passive), largest piece %u, notReadyMax %u, notReadyWaitMs %u\r\n",
	       (unsigned int)CONFIG_NTL_SCAN_WINDOW_MS,
	       (unsigned int)CONFIG_NTL_SCAN_PERIOD_MS,
	       (unsigned int)cfg.binding.max_piece,
	       (unsigned int)CONFIG_NTL_NOTREADY_MAX,
	       (unsigned int)CONFIG_NTL_NOTREADY_WAIT_MS);

	bt_le_scan_cb_register(&scan_cb);
	rc = bt_le_scan_start(&scan_param, NULL);
	if (rc != 0) {
		printk("NTL BATTERY: scan start failed (%d)\r\n", rc);
		return rc;
	}
	scanning = true;
	(void)k_thread_create(&counts_thread_data, counts_stack,
			      K_THREAD_STACK_SIZEOF(counts_stack), counts_thread,
			      NULL, NULL, NULL, K_PRIO_PREEMPT(7), 0, K_NO_WAIT);
#if defined(CONFIG_NTL_BENCH)
	app_bench_start();
#else
	(void)k_thread_create(&submit_thread_data, submit_stack,
			      K_THREAD_STACK_SIZEOF(submit_stack), submit_thread,
			      NULL, NULL, NULL, K_PRIO_PREEMPT(6), 0, K_NO_WAIT);
#endif
	return 0;
}

#if defined(CONFIG_NTL_BENCH)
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
