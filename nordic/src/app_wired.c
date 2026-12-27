/*
 * NTL firmware — the wired role over Bluetooth LE (spec 1.0.0, gatt.md §5,
 * state.md §6.1; CONFIG_NTL_ROLE_WIRED, CONFIG_NTL_RADIO_BLE).
 *
 * The protocol core (ntl_wired_session.c) holds the state, the challenge W and
 * the message buffer; this file is the Zephyr adapter: it translates the GATT
 * requests, the connection callbacks and the timers into events of REQ-BC-2
 * and carries out the commands the core returns.
 *
 * 1.0.0: the eight messages of DEF-7 in pieces (the data message 36 + n
 * received piece by piece on the data characteristic, the fetched-data message
 * 30 + n given out one piece per read of the nonce / fetch characteristic),
 * the refusal byte on the ack characteristic, the broadcast payload built by
 * the core (ntl_wired_broadcast_payload), the offers of REQ-A-23 and the signed
 * registry changes of REQ-A-24, the two time limits the application supplies
 * (REQ-A-21: setupTimeoutMs, idleTimeoutMs). The first characteristic is
 * read-only.
 */
#include "app_wired.h"

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/hci.h>

#include "app_stacks.h"

#include "ntl/ntl_ble.h"
#include "ntl/ntl_ble_wired.h"
#include "ntl/ntl_registry.h"
#include "ntl/ntl_session.h"
#include "app_demo_registry.h"
#include "app_keys.h"
#include "app_store.h"
#include "app_time.h"
#if defined(CONFIG_NTL_BENCH)
#include "app_bench.h"
#endif

/* REQ-K-2: the broadcast period in units of 0.625 ms. */
#define ADV_INTERVAL_UNITS (((CONFIG_NTL_ADV_PERIOD_MS) * 1000) / 625)

BUILD_ASSERT(ADV_INTERVAL_UNITS >= 0x0020 && ADV_INTERVAL_UNITS <= 0x4000,
	     "CONFIG_NTL_ADV_PERIOD_MS outside the Bluetooth advertising interval range (20 ms to 10.24 s)");

BUILD_ASSERT(IS_ENABLED(CONFIG_BT_PERIPHERAL),
	     "the wired role needs the peripheral role: NTL_ROLE_WIRED selects BT_PERIPHERAL");

BUILD_ASSERT(sizeof(bt_addr_le_t) <= NTL_PEER_LEN,
	     "bt_addr_le_t is larger than the peer identity of the core event (REQ-BC-9)");

/* The link parameters are the central's choice (the battery device; vendor
 * settings, doc/implementing.md §3.2). The Nordic battery role connects with
 * 1000 ms, latency 0, 4000 ms. This device does not ask a phone to change to
 * them: at 1000 ms every piece of a message takes 2 s, and a push of 65,535
 * octets from a phone ended in a write timeout. */

static uint8_t adv_bytes[NTL_AD_LEN];

BUILD_ASSERT(NTL_AD_MFG_COMPANY_OFFSET + NTL_AD_COMPANY_LEN +
		     NTL_BROADCAST_PAYLOAD_LEN == NTL_AD_LEN,
	     "REQ-M-2: company identifier and payload fill the manufacturer AD");
BUILD_ASSERT(NTL_AD_FLAGS_VALUE_OFFSET + 1u == NTL_AD_MFG_OFFSET,
	     "REQ-M-2: the Flags AD is the 3 octets before the manufacturer AD");

static struct bt_data adv_ad[] = {
	{
		.type = BT_DATA_FLAGS,
		.data = adv_bytes + NTL_AD_FLAGS_VALUE_OFFSET,
		.data_len = 1,
	},
	{
		.type = BT_DATA_MANUFACTURER_DATA,
		.data = adv_bytes + NTL_AD_MFG_COMPANY_OFFSET,
		.data_len = NTL_AD_COMPANY_LEN + NTL_BROADCAST_PAYLOAD_LEN,
	},
};

static const struct bt_le_adv_param adv_param = BT_LE_ADV_PARAM_INIT(
	BT_LE_ADV_OPT_CONN, ADV_INTERVAL_UNITS, ADV_INTERVAL_UNITS, NULL);

static bool advertising;
static bool connected_flag;

static int64_t g_disc_uptime_ms;
static bool g_disc_uptime_valid;
static int64_t g_adv_due_ms;
static bool g_adv_due_valid;

static app_keys_t g_keys;
static ntl_wired_t g_wired;
static uint8_t g_registry_buf[NTL_REGISTRY_MAX]; /* the session's registry file */
static K_MUTEX_DEFINE(g_lock);

/* the connection of the open exchange and its identity (REQ-BC-9: the
 * connection's address octets) */
static struct bt_conn *g_conn;
static uint8_t g_peer[NTL_PEER_LEN];
static uint8_t g_peer_len;

static struct k_work_delayable adv_start_work;
static struct k_work_delayable setup_work;
static struct k_work_delayable idle_work;
static struct k_work_delayable notify_work;

/* the notification the core asked for (ACK 18, last ACK 16, refusal 1) and the
 * delivery that follows it (REQ-A-12, REQ-A-13) */
static uint8_t g_notify[NTL_ACK_LEN];
static size_t g_notify_len;
static bool g_deliver;
static uint32_t g_deliver_sender;
static uint16_t g_deliver_regver;
static size_t g_deliver_len;

/* ------------------------------------ the request work queue ------------ */

#define WIRED_WORK_PRIO 5 /* below main (0) and the system work queue (-1),
			   * above the Bluetooth RX thread (8) */

K_THREAD_STACK_DEFINE(wired_wq_stack, CONFIG_NTL_WIRED_WORK_STACK_SIZE);
static struct k_work_q wired_wq;
static const struct k_work_queue_config wired_wq_cfg = {
	.name = "ntl_wired_wq",
};

/* Serialises the bt_data entries the way the Bluetooth stack does. */
static size_t serialise_ad(const struct bt_data *ad, size_t ad_len, uint8_t *out,
			   size_t cap)
{
	size_t n = 0;

	for (size_t i = 0; i < ad_len; i++) {
		if (n + 2u + ad[i].data_len > cap) {
			return 0;
		}
		out[n++] = (uint8_t)(1u + ad[i].data_len);
		out[n++] = ad[i].type;
		memcpy(out + n, ad[i].data, ad[i].data_len);
		n += ad[i].data_len;
	}
	return n;
}

#define ADV_LINE_PREFIX "NTL WIRED ADV ad="

static void print_ad(void)
{
	static const char digits[] = "0123456789abcdef";
	uint8_t on_air[NTL_AD_LEN];
	char line[sizeof(ADV_LINE_PREFIX) - 1 + 2 * NTL_AD_LEN + 1];
	size_t n = serialise_ad(adv_ad, ARRAY_SIZE(adv_ad), on_air, sizeof(on_air));
	size_t o = sizeof(ADV_LINE_PREFIX) - 1;

	memcpy(line, ADV_LINE_PREFIX, o);
	for (size_t i = 0; i < n; i++) {
		line[o++] = digits[on_air[i] >> 4];
		line[o++] = digits[on_air[i] & 0x0fu];
	}
	line[o] = '\0';
	printk("%s\r\n", line);
}

/* REQ-A-1, DEF-4: the wired device's clock, the time of the broadcast record
 * at the moment the broadcast payload is built. */
static uint32_t wired_time_now(void *ctx)
{
	ARG_UNUSED(ctx);
	return app_epoch_now();
}

/* REQ-K-2, REQ-M-1: the core builds the 24-octet payload (own ID, clock,
 * position, code under the broadcast key). */
static int refresh_ad(void)
{
	uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN];
	int rc;

	rc = ntl_wired_broadcast_payload(&g_wired, payload);
	if (rc != NTL_OK) {
		printk("NTL WIRED: payload build failed (%d)\r\n", rc);
		return rc;
	}
	rc = ntl_ad_encode(payload, adv_bytes);
	if (rc != NTL_OK) {
		printk("NTL WIRED: AD build failed (%d)\r\n", rc);
		return rc;
	}
	print_ad();
	return 0;
}

/* ---------------------------------------------------------------- GATT -- */

static void on_ack_ccc_changed(const struct bt_gatt_attr *attr, uint16_t value)
{
	ARG_UNUSED(attr);
	printk("NTL WIRED: ack CCC %s (0x%04x)\r\n",
	       value == BT_GATT_CCC_NOTIFY ? "notifications enabled" : "disabled",
	       (unsigned int)value);
}

static struct bt_uuid_128 g_svc_uuid;
static struct bt_uuid_128 g_nonce_uuid;
static struct bt_uuid_128 g_data_uuid;
static struct bt_uuid_128 g_ack_uuid;
static struct bt_uuid_16 g_uuid_primary = BT_UUID_INIT_16(BT_UUID_GATT_PRIMARY_VAL);
static struct bt_uuid_16 g_uuid_chrc = BT_UUID_INIT_16(BT_UUID_GATT_CHRC_VAL);
static struct bt_gatt_chrc g_nonce_chrc;
static struct bt_gatt_chrc g_data_chrc;
static struct bt_gatt_chrc g_ack_chrc;
static struct bt_gatt_attr g_ccc_attr = BT_GATT_CCC(
	on_ack_ccc_changed, BT_GATT_PERM_READ | BT_GATT_PERM_WRITE);
static struct bt_gatt_attr g_attrs[8];
static struct bt_gatt_service g_svc;

static void uuid128_set(struct bt_uuid_128 *u, const uint8_t v[16])
{
	uint8_t wire[NTL_REGISTRY_UUID_LEN];

	ntl_ble_uuid128_wire_order(v, wire);
	u->uuid.type = BT_UUID_TYPE_128;
	memcpy(u->val, wire, sizeof(wire));
}

typedef ntl_ble_wired_reply_t wired_reply_t;

static void wired_exec(const ntl_wcommands_t *cmds);

static void wired_on_cmds(void *ctx, const ntl_wcommands_t *cmds)
{
	(void)ctx;
	wired_exec(cmds);
}

/* The peer identity of a connection (REQ-BC-9): the address octets. */
static void peer_of(struct bt_conn *conn, const uint8_t **peer, uint8_t *len)
{
	const bt_addr_le_t *a = bt_conn_get_dst(conn);

	if (a != NULL) {
		memcpy(g_peer, a, sizeof(bt_addr_le_t));
		g_peer_len = (uint8_t)sizeof(bt_addr_le_t);
	}
	*peer = g_peer;
	*len = g_peer_len;
}

/* One request on the wired work thread: the reply of the request is in `r`,
 * the other commands run through wired_on_cmds() on the same thread. */
static struct k_work sync_work;
static K_SEM_DEFINE(g_sync_sem, 0, 1);
static ntl_wevent_t g_sync_ev;
static uint16_t g_sync_mtu;
static uint8_t g_sync_data[NTL_BLE_MAX_PIECE];
static wired_reply_t g_sync_reply;

static void sync_work_fn(struct k_work *work)
{
	wired_reply_t r;
	uint16_t mtu = g_sync_mtu;

	ARG_UNUSED(work);
	k_mutex_lock(&g_lock, K_FOREVER);
	/* REQ-M-27: the largest piece of this request is maxPiece(MTU) */
	g_wired.cfg.binding = ntl_ble_binding(mtu);
	ntl_ble_wired_request(&g_wired, &g_sync_ev, mtu, &r, wired_on_cmds, NULL);
	k_mutex_unlock(&g_lock);
	g_sync_reply = r;
	k_sem_give(&g_sync_sem);
}

static void wired_sync_request(const ntl_wevent_t *ev, uint16_t mtu,
			       wired_reply_t *r)
{
	int wrc;

	g_sync_ev = *ev;
	g_sync_mtu = mtu;
	wrc = k_work_submit_to_queue(&wired_wq, &sync_work);
	if (wrc < 0) {
		printk("NTL WIRED: request work not submitted (%d)\r\n", wrc);
		memset(r, 0, sizeof(*r));
		r->att_error = (int)NTL_BLE_ATT_ERROR_APPLICATION;
		return;
	}
	k_sem_take(&g_sync_sem, K_FOREVER);
	*r = g_sync_reply;
}

/* The read of the nonce / fetch characteristic (REQ-G-12, REQ-G-23):
 * Requested(kind); the reply is the 21-octet nonce message or one piece of the
 * fetched-data message, or an ATT error code. */
static ssize_t on_nonce_read(struct bt_conn *conn, const struct bt_gatt_attr *attr,
			     void *buf, uint16_t len, uint16_t offset)
{
	wired_reply_t r;
	ntl_wevent_t ev;
	ssize_t rc;

	ARG_UNUSED(attr);
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_REQUESTED;
	ev.kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;
	peer_of(conn, &ev.peer, &ev.peer_len);
	wired_sync_request(&ev, bt_gatt_get_mtu(conn), &r);
	if (r.att_error != 0) {
		return BT_GATT_ERR(r.att_error);
	}
	if (!r.has_reply) {
		return BT_GATT_ERR(NTL_BLE_ATT_ERROR_APPLICATION);
	}
	rc = bt_gatt_attr_read(conn, attr, buf, len, offset, r.buf, r.len);
	return rc;
}

/* The write of the data characteristic: one piece of the data message
 * (REQ-G-22), or the 16-octet last ACK while the fetched data are out. The
 * core checks the MTU and the length (REQ-M-20, REQ-M-28) and answers. */
static ssize_t on_data_write(struct bt_conn *conn, const struct bt_gatt_attr *attr,
			     const void *buf, uint16_t len, uint16_t offset,
			     uint8_t flags)
{
	wired_reply_t r;
	ntl_wevent_t ev;

	ARG_UNUSED(attr);
	ARG_UNUSED(offset);
	/* REQ-M-22: a write command produces no ATT response and no
	 * notification; no state changes. */
	if ((flags & BT_GATT_WRITE_FLAG_CMD) != 0) {
		return len;
	}
	if (buf == NULL || len > sizeof(g_sync_data)) {
		return BT_GATT_ERR(NTL_BLE_ATT_ERROR_INVALID_LENGTH);
	}
	memcpy(g_sync_data, buf, len);
	/* gatt.md §5.1: the data characteristic carries the data message only.
	 * A write of 16 octets here in FETCHING is a data message after the
	 * first one: the core answers with the refusal byte 3 (REQ-G-12). */
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_DATA;
	ev.data = g_sync_data;
	ev.len = len;
	peer_of(conn, &ev.peer, &ev.peer_len);
#if defined(CONFIG_NTL_BENCH)
	app_bench_note_data_piece();
#endif
	wired_sync_request(&ev, bt_gatt_get_mtu(conn), &r);
	if (r.att_error != 0) {
		return BT_GATT_ERR(r.att_error);
	}
	return (ssize_t)len;
}

/* REQ-M-60, REQ-M-66, REQ-G-3, gatt.md §5.1 and the ATT rows of §5.4: the
 * battery device writes the last ACK (DEF-M-9, 16 octets) on the ack
 * characteristic in the state FETCHING, once all pieces of a fetched-data
 * message of length n >= 1 are sent, or the ACK without a download
 * (DEF-M-10, 28 octets) in the state ACK_SENT, after an ACK that carried a
 * number of 1 to 65 534 and before any fetched-data message was sent. The
 * length tells the two apart. Any other length: 0x0D. Sixteen or 28 octets in
 * any other state: 0x80. No notification follows. */
static ssize_t on_ack_write(struct bt_conn *conn, const struct bt_gatt_attr *attr,
			    const void *buf, uint16_t len, uint16_t offset,
			    uint8_t flags)
{
	wired_reply_t r;
	ntl_wevent_t ev;
	ntl_wired_state_t st;
	uint16_t number = 0;
	bool ok;

	ARG_UNUSED(attr);
	ARG_UNUSED(offset);
	if ((flags & BT_GATT_WRITE_FLAG_CMD) != 0) {
		return len;
	}
	if (buf == NULL ||
	    (len != NTL_ACK8_LEN && len != NTL_HELD_LEN)) {
		return BT_GATT_ERR(NTL_BLE_ATT_ERROR_INVALID_LENGTH);
	}
	memcpy(g_sync_data, buf, len);
	k_mutex_lock(&g_lock, K_FOREVER);
	st = ntl_wired_state(&g_wired);
	number = g_wired.ack_number;
	if (len == NTL_ACK8_LEN) {
		ok = st == NTL_WIRED_FETCHING && g_wired.fetch_built &&
		     g_wired.fetch_n >= 1u;
	} else {
		/* REQ-M-66: only in ACK_SENT, after a number of 1 to 65 534 */
		ok = st == NTL_WIRED_ACK_SENT && number >= 1u &&
		     number <= (uint16_t)NTL_MAX_APP_MESSAGE_NUMBER;
	}
	k_mutex_unlock(&g_lock);
	if (!ok) {
		return BT_GATT_ERR(NTL_BLE_ATT_ERROR_APPLICATION);
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_MESSAGE_RECEIVED;
	ev.kind = (uint8_t)NTL_KIND_ACK8;
	ev.data = g_sync_data;
	ev.len = len;
	peer_of(conn, &ev.peer, &ev.peer_len);
	wired_sync_request(&ev, bt_gatt_get_mtu(conn), &r);
	if (r.att_error != 0) {
		return BT_GATT_ERR(r.att_error);
	}
	return (ssize_t)len;
}

/* REQ-M-36: the notification goes out after the ATT write response; a 1 ms
 * delay puts it behind the response the stack queues on the return of the
 * write callback. The delivery follows the notification (REQ-A-13). */
static void notify_work_fn(struct k_work *work)
{
	struct bt_conn *conn;
	int rc;

	ARG_UNUSED(work);
	k_mutex_lock(&g_lock, K_FOREVER);
	conn = g_conn;
	if (conn != NULL && g_notify_len > 0) {
		rc = bt_gatt_notify(conn, &g_attrs[6], g_notify, g_notify_len);
		if (rc != 0) {
			printk("NTL WIRED: notification failed (%d)\r\n", rc);
		} else if (g_notify_len == NTL_ACK_LEN) {
			printk("NTL WIRED: ACK sent (%u octets)\r\n",
			       (unsigned int)g_notify_len);
		} else if (g_notify_len == NTL_ACK8_LEN) {
			printk("NTL WIRED: last ACK sent (%u octets)\r\n",
			       (unsigned int)g_notify_len);
		} else {
			printk("NTL WIRED: refusal sent (0x%02x)\r\n",
			       (unsigned int)g_notify[0]);
		}
	}
	if (g_deliver) {
		/* REQ-A-12: one delivery per accepted data message, after the
		 * ACK. The payload is not logged (REQ-A-19). */
		printk("NTL WIRED: DATA delivered: sender_id=%u payload_len=%u regver=%u\r\n",
		       (unsigned int)g_deliver_sender,
		       (unsigned int)g_deliver_len,
		       (unsigned int)g_deliver_regver);
		g_deliver = false;
	}
	g_notify_len = 0;
	k_mutex_unlock(&g_lock);
#if defined(CONFIG_INIT_STACKS) && defined(CONFIG_THREAD_STACK_INFO)
	app_stacks_print_self("NTL WIRED: ntl_wired_wq stack",
			      K_THREAD_STACK_SIZEOF(wired_wq_stack));
#endif
#if defined(CONFIG_THREAD_ANALYZER)
	app_stacks_print("NTL WIRED: thread stacks after the exchange (CONFIG_THREAD_ANALYZER=y)");
#endif
}

static void wired_exec(const ntl_wcommands_t *cmds)
{
	for (size_t i = 0; i < cmds->count; i++) {
		const ntl_wcommand_t *c = &cmds->cmd[i];

		switch (c->type) {
		case NTL_WCMD_STOP_BROADCAST:
			advertising = false;
			k_work_cancel_delayable(&adv_start_work);
			{
				int stop_rc = bt_le_adv_stop();

				if (stop_rc != 0 && stop_rc != -EALREADY) {
					printk("NTL WIRED: bt_le_adv_stop failed (%d)\r\n",
					       stop_rc);
				}
			}
			break;
		case NTL_WCMD_RESTART_BROADCAST_IN:
			g_adv_due_ms = k_uptime_get() + (int64_t)(uint32_t)c->arg;
			g_adv_due_valid = true;
			printk("NTL WIRED: advertising restart in %u ms (REQ-K-2) at uptime %lld ms\r\n",
			       (unsigned int)c->arg, (long long)g_adv_due_ms);
			k_work_reschedule(&adv_start_work, K_MSEC((uint32_t)c->arg));
			break;
		case NTL_WCMD_SEND_MESSAGE:
			/* the notification: the ACK (18), the last ACK (16) or
			 * the refusal byte (1) (REQ-M-36, §3.8). The reply of a
			 * read (nonce message, fetched-data piece) is picked out
			 * by ntl_ble_wired_request() and never comes here. */
			if (c->len > 0 && c->len <= sizeof(g_notify)) {
				memcpy(g_notify, c->data, c->len);
				g_notify_len = c->len;
				k_work_reschedule_for_queue(&wired_wq, &notify_work,
							    K_MSEC(1));
			}
			break;
		case NTL_WCMD_START_TIMER:
			if (c->code == NTL_WTIMER_SETUP || c->code == NTL_WTIMER_IDLE) {
				struct k_work_delayable *w = c->code == NTL_WTIMER_SETUP
								     ? &setup_work : &idle_work;

				printk("NTL WIRED: timer %s %s %u ms\r\n",
				       c->code == NTL_WTIMER_SETUP ? "SETUP" : "IDLE",
				       k_work_delayable_is_pending(w) ? "restart" : "start",
				       (unsigned int)c->arg);
				k_work_reschedule(w, K_MSEC((uint32_t)c->arg));
			}
			break;
		case NTL_WCMD_CANCEL_TIMER:
			if (c->code == NTL_WTIMER_SETUP) {
				printk("NTL WIRED: timer SETUP cancelled\r\n");
				k_work_cancel_delayable(&setup_work);
			} else if (c->code == NTL_WTIMER_IDLE) {
				k_work_cancel_delayable(&idle_work);
			}
			break;
		case NTL_WCMD_DELIVER_DATA:
			g_deliver = true;
			g_deliver_sender = c->sender_id;
			g_deliver_regver = c->registry_version;
			g_deliver_len = c->len;
#if defined(CONFIG_NTL_BENCH)
			if (app_bench_notready_armed(c->sender_id)) {
				/* answer the fetch with length 0
				 * (REQ-M-54): the offer is withdrawn now */
				app_bench_disarm();
				ntl_wired_withdraw_offer(&g_wired, c->sender_id);
				printk("NTL WIRED: offer withdrawn (%u): the fetch answers not ready\r\n",
				       (unsigned int)c->sender_id);
			}
#endif
			break;
		case NTL_WCMD_DELIVERY:
			printk("NTL WIRED: delivery battery_id=%u msgnum=%u delivered=%u\r\n",
			       (unsigned int)c->battery_id,
			       (unsigned int)c->message_number,
			       c->delivered ? 1u : 0u);
			break;
		case NTL_WCMD_CLOSE_EXCHANGE:
			printk("NTL WIRED: disconnecting (REQ-S-1)\r\n");
			if (g_conn != NULL) {
				(void)bt_conn_disconnect(
					g_conn, BT_HCI_ERR_REMOTE_USER_TERM_CONN);
			}
			break;
		default:
			break;
		}
	}
}

/* ------------------------------------------------------- connection ----- */

static void adv_start_work_fn(struct k_work *work)
{
	ntl_wevent_t ev;
	const ntl_wcommands_t *cmds;
	int rc;

	ARG_UNUSED(work);
	k_mutex_lock(&g_lock, K_FOREVER);
	if (g_wired.active || connected_flag) {
		k_mutex_unlock(&g_lock);
		return;
	}
	(void)refresh_ad();
	rc = bt_le_adv_start(&adv_param, adv_ad, ARRAY_SIZE(adv_ad), NULL, 0);
	if (rc == -EALREADY) {
		rc = 0;
	}
	advertising = (rc == 0);
	memset(&ev, 0, sizeof(ev));
	if (rc == 0) {
		int64_t now = k_uptime_get();

		printk("NTL WIRED: advertising started (interval %u x 0.625 ms) at uptime %lld ms\r\n",
		       (unsigned int)ADV_INTERVAL_UNITS, (long long)now);
		if (g_adv_due_valid) {
			printk("NTL WIRED: advertising restart %lld ms after it was due (%lld ms); %lld ms after the disconnect\r\n",
			       (long long)(now - g_adv_due_ms),
			       (long long)g_adv_due_ms,
			       g_disc_uptime_valid ? (long long)(now - g_disc_uptime_ms)
						   : -1LL);
		}
		ev.type = NTL_WEV_BROADCAST_STARTED;
	} else {
		printk("NTL WIRED: advertising start failed (%d)\r\n", rc);
		ev.type = NTL_WEV_BROADCAST_FAILED;
	}
	cmds = ntl_wired_handle(&g_wired, &ev);
	if (cmds != NULL) {
		wired_exec(cmds);
	}
	k_mutex_unlock(&g_lock);
}

static void on_connected(struct bt_conn *conn, uint8_t err)
{
	ntl_wevent_t ev;
	const ntl_wcommands_t *cmds;
	struct bt_conn_info info;

	if (err != 0) {
		printk("NTL WIRED: connection failed (HCI 0x%02x)\r\n", err);
		return;
	}
	k_mutex_lock(&g_lock, K_FOREVER);
	advertising = false;
	connected_flag = true;
	g_notify_len = 0;
	g_deliver = false;
	g_conn = conn;
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_EXCHANGE_OPENED;
	peer_of(conn, &ev.peer, &ev.peer_len);
	/* the MTU in force: 23 until the battery's ATT_EXCHANGE_MTU_REQ; the
	 * max piece follows the MTU at every request (REQ-M-27) */
	g_wired.cfg.binding = ntl_ble_binding(bt_gatt_get_mtu(conn));
	cmds = ntl_wired_handle(&g_wired, &ev);
	if (cmds != NULL) {
		wired_exec(cmds);
	}
	if (bt_conn_get_info(conn, &info) == 0) {
		printk("NTL WIRED: connected (interval %u.%u ms, latency %u, supervision timeout %u ms)\r\n",
		       (unsigned int)(info.le.interval_us / 1000u),
		       (unsigned int)((info.le.interval_us % 1000u) / 100u),
		       (unsigned int)info.le.latency,
		       (unsigned int)info.le.timeout * 10u);
	} else {
		printk("NTL WIRED: connected\r\n");
	}
	k_mutex_unlock(&g_lock);
}

static void on_le_param_updated(struct bt_conn *conn, uint16_t interval,
				uint16_t latency, uint16_t timeout)
{
	ARG_UNUSED(conn);
	printk("NTL WIRED: link updated (interval %u.%u ms, latency %u, supervision timeout %u ms)\r\n",
	       (unsigned int)((uint32_t)interval * 125u / 100u),
	       (unsigned int)(((uint32_t)interval * 1250u % 1000u) / 100u),
	       (unsigned int)latency, (unsigned int)timeout * 10u);
}

static void on_disconnected(struct bt_conn *conn, uint8_t reason)
{
	ntl_wevent_t ev;
	const ntl_wcommands_t *cmds;

	k_mutex_lock(&g_lock, K_FOREVER);
	connected_flag = false;
	k_work_cancel_delayable(&setup_work);
	k_work_cancel_delayable(&idle_work);
	k_work_cancel_delayable(&notify_work);
	g_notify_len = 0;
	g_deliver = false;
	if (g_conn == conn) {
		g_conn = NULL;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_EXCHANGE_CLOSED;
	ev.peer = g_peer;
	ev.peer_len = g_peer_len;
	if (g_wired.active) {
		g_disc_uptime_ms = k_uptime_get();
		g_disc_uptime_valid = true;
	}
	cmds = ntl_wired_handle(&g_wired, &ev);
	if (cmds != NULL) {
		wired_exec(cmds);
	}
	if (!g_wired.active && !k_work_delayable_is_pending(&adv_start_work)) {
		printk("NTL WIRED: no advertising restart pending after the disconnect; scheduling it\r\n");
		k_work_reschedule(&adv_start_work,
				  K_MSEC(CONFIG_NTL_ADV_RESTART_AFTER_DISCONNECT_MS));
	}
	printk("NTL WIRED: disconnected (HCI 0x%02x) at uptime %lld ms\r\n", reason,
	       (long long)k_uptime_get());
	k_mutex_unlock(&g_lock);
}

BT_CONN_CB_DEFINE(wired_conn_cb) = {
	.connected = on_connected,
	.disconnected = on_disconnected,
	.le_param_updated = on_le_param_updated,
};

/* REQ-S-3: the expiry of the setup timer or of the idle timer. */
static void wired_timer_work_fn(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);
	ntl_wevent_t ev;
	const ntl_wcommands_t *cmds;
	uint32_t timer = dwork == &setup_work ? NTL_WTIMER_SETUP : NTL_WTIMER_IDLE;

	ARG_UNUSED(work);
	k_mutex_lock(&g_lock, K_FOREVER);
	if (!g_wired.active) {
		k_mutex_unlock(&g_lock);
		return;
	}
	printk("NTL WIRED: timer %s expired (%u ms)\r\n",
	       timer == NTL_WTIMER_SETUP ? "SETUP" : "IDLE",
	       (unsigned int)(timer == NTL_WTIMER_SETUP
				      ? CONFIG_NTL_SETUP_TIMEOUT_MS
				      : CONFIG_NTL_IDLE_TIMEOUT_MS));
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_WEV_TIMER_FIRED;
	ev.timer = (uint8_t)timer;
	cmds = ntl_wired_handle(&g_wired, &ev);
	if (cmds != NULL) {
		wired_exec(cmds);
	}
	k_mutex_unlock(&g_lock);
}

/* ------------------------------------------- the attribute table on air -- */

typedef struct {
	uint16_t count;
	uint16_t svc;
	uint16_t nonce;
	uint16_t data;
	uint16_t ack;
	uint16_t ccc;
	bool have_svc;
	bool have_nonce;
	bool have_data;
	bool have_ack;
	bool have_ccc;
} gatt_table_t;

static uint8_t gatt_table_cb(const struct bt_gatt_attr *attr, uint16_t handle,
			     void *user_data)
{
	gatt_table_t *t = user_data;

	t->count = handle;
	{
		char uuid[40];

		bt_uuid_to_str(attr->uuid, uuid, sizeof(uuid));
		printk("NTL WIRED: attr %2u %s\r\n", handle, uuid);
	}
	if (!bt_uuid_cmp(attr->uuid, &g_uuid_primary.uuid) && attr->user_data != NULL &&
	    !bt_uuid_cmp((const struct bt_uuid *)attr->user_data, &g_svc_uuid.uuid)) {
		t->svc = handle;
		t->have_svc = true;
	} else if (!bt_uuid_cmp(attr->uuid, &g_nonce_uuid.uuid)) {
		t->nonce = handle;
		t->have_nonce = true;
	} else if (!bt_uuid_cmp(attr->uuid, &g_data_uuid.uuid)) {
		t->data = handle;
		t->have_data = true;
	} else if (!bt_uuid_cmp(attr->uuid, &g_ack_uuid.uuid)) {
		t->ack = handle;
		t->have_ack = true;
	} else if (t->have_ack && handle == (uint16_t)(t->ack + 1u) &&
		   !bt_uuid_cmp(attr->uuid, BT_UUID_GATT_CCC)) {
		t->ccc = handle;
		t->have_ccc = true;
	}
	return BT_GATT_ITER_CONTINUE;
}

static int gatt_table_report(void)
{
	gatt_table_t t;
	char svc_uuid[40];
	bool ok;

	memset(&t, 0, sizeof(t));
	bt_gatt_foreach_attr_type(0x0001u, 0xffffu, NULL, NULL, 0u, gatt_table_cb, &t);
	ok = t.have_svc && t.have_nonce && t.have_data && t.have_ack && t.have_ccc &&
	     t.nonce == (uint16_t)(t.svc + 2u) && t.data == (uint16_t)(t.svc + 4u) &&
	     t.ack == (uint16_t)(t.svc + 6u) && t.ccc == (uint16_t)(t.svc + 7u);
	if (!ok) {
		printk("NTL WIRED: GATT table check FAILED: %u attributes; svc %u (%d), nonce %u (%d), data %u (%d), ack %u (%d), ccc %u (%d)\r\n",
		       (unsigned int)t.count, (unsigned int)t.svc, (int)t.have_svc,
		       (unsigned int)t.nonce, (int)t.have_nonce,
		       (unsigned int)t.data, (int)t.have_data,
		       (unsigned int)t.ack, (int)t.have_ack,
		       (unsigned int)t.ccc, (int)t.have_ccc);
		return -1;
	}
	bt_uuid_to_str(&g_svc_uuid.uuid, svc_uuid, sizeof(svc_uuid));
	printk("NTL WIRED: GATT table OK: %u attributes; NTL service %s handles %u-%u (nonce %u, data %u, ack %u, ccc %u)\r\n",
	       (unsigned int)t.count, svc_uuid, (unsigned int)t.svc,
	       (unsigned int)(t.svc + 7u), (unsigned int)t.nonce,
	       (unsigned int)t.data, (unsigned int)t.ack, (unsigned int)t.ccc);
	return 0;
}

static int wired_gatt_register(void)
{
	uint8_t u[16];
	int rc;

	uuid128_set(&g_svc_uuid, g_keys.own.service_uuid);
	rc = ntl_ble_characteristic_uuid(g_keys.own.service_uuid,
					 NTL_REGISTRY_TAG_NONCE, u);
	if (rc != NTL_OK) {
		return rc;
	}
	uuid128_set(&g_nonce_uuid, u);
	rc = ntl_ble_characteristic_uuid(g_keys.own.service_uuid,
					 NTL_REGISTRY_TAG_DATA, u);
	if (rc != NTL_OK) {
		return rc;
	}
	uuid128_set(&g_data_uuid, u);
	rc = ntl_ble_characteristic_uuid(g_keys.own.service_uuid,
					 NTL_REGISTRY_TAG_ACK, u);
	if (rc != NTL_OK) {
		return rc;
	}
	uuid128_set(&g_ack_uuid, u);

	/* REQ-G-1, REQ-G-3: properties and permissions. The first
	 * characteristic is read-only. */
	g_nonce_chrc.uuid = &g_nonce_uuid.uuid;
	g_nonce_chrc.properties = BT_GATT_CHRC_READ;
	g_data_chrc.uuid = &g_data_uuid.uuid;
	g_data_chrc.properties = BT_GATT_CHRC_WRITE;
	g_ack_chrc.uuid = &g_ack_uuid.uuid;
	/* REQ-G-3: the battery device writes the last ACK (16 octets) or
	 * the ACK without a download (28 octets, REQ-M-65) here */
	g_ack_chrc.properties = BT_GATT_CHRC_NOTIFY | BT_GATT_CHRC_WRITE;

	memset(g_attrs, 0, sizeof(g_attrs));
	g_attrs[0] = (struct bt_gatt_attr)BT_GATT_ATTRIBUTE(
		&g_uuid_primary.uuid, BT_GATT_PERM_READ,
		bt_gatt_attr_read_service, NULL, &g_svc_uuid);
	g_attrs[1] = (struct bt_gatt_attr)BT_GATT_ATTRIBUTE(
		&g_uuid_chrc.uuid, BT_GATT_PERM_READ, bt_gatt_attr_read_chrc,
		NULL, &g_nonce_chrc);
	g_attrs[2] = (struct bt_gatt_attr)BT_GATT_ATTRIBUTE(
		&g_nonce_uuid.uuid, BT_GATT_PERM_READ, on_nonce_read, NULL, NULL);
	g_attrs[3] = (struct bt_gatt_attr)BT_GATT_ATTRIBUTE(
		&g_uuid_chrc.uuid, BT_GATT_PERM_READ, bt_gatt_attr_read_chrc,
		NULL, &g_data_chrc);
	g_attrs[4] = (struct bt_gatt_attr)BT_GATT_ATTRIBUTE(
		&g_data_uuid.uuid, BT_GATT_PERM_WRITE, NULL, on_data_write, NULL);
	g_attrs[5] = (struct bt_gatt_attr)BT_GATT_ATTRIBUTE(
		&g_uuid_chrc.uuid, BT_GATT_PERM_READ, bt_gatt_attr_read_chrc,
		NULL, &g_ack_chrc);
	g_attrs[6] = (struct bt_gatt_attr)BT_GATT_ATTRIBUTE(
		&g_ack_uuid.uuid, BT_GATT_PERM_WRITE, NULL, on_ack_write,
		NULL);
	g_attrs[7] = g_ccc_attr;

	g_svc.attrs = g_attrs;
	g_svc.attr_count = ARRAY_SIZE(g_attrs);
	rc = bt_gatt_service_register(&g_svc);
	if (rc == 0) {
		printk("NTL WIRED: GATT service registered (3 characteristics)\r\n");
	}
	return rc;
}

/* ------------------------------------------------------ the scheduler --- */

static void wired_thread(void *p1, void *p2, void *p3)
{
	uint8_t payload[NTL_BROADCAST_PAYLOAD_LEN];
	uint8_t last[NTL_BROADCAST_PAYLOAD_LEN];
	bool have_last = false;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	for (;;) {
		int64_t now = k_uptime_get();
		int64_t period = CONFIG_NTL_ADV_PERIOD_MS;
		int64_t next = (now / period + 1) * period;
		int rc;

		k_sleep(K_MSEC(next - now));

		k_mutex_lock(&g_lock, K_FOREVER);
		if (g_wired.active || connected_flag || !advertising) {
			k_mutex_unlock(&g_lock);
			continue;
		}
		/* REQ-K-2: rebuild at each boundary, update only when the
		 * payload changed. */
		rc = ntl_wired_broadcast_payload(&g_wired, payload);
		if (rc != NTL_OK) {
			k_mutex_unlock(&g_lock);
			continue;
		}
		if (!have_last || memcmp(payload, last, sizeof(payload)) != 0) {
			memcpy(last, payload, sizeof(payload));
			have_last = true;
			rc = ntl_ad_encode(payload, adv_bytes);
			if (rc != NTL_OK) {
				k_mutex_unlock(&g_lock);
				continue;
			}
			print_ad();
			rc = bt_le_adv_update_data(adv_ad, ARRAY_SIZE(adv_ad), NULL, 0);
			if (rc != 0) {
				printk("NTL WIRED: advertising data update failed (%d); restarting the advertiser\r\n",
				       rc);
				advertising = false;
				k_work_reschedule(&adv_start_work, K_NO_WAIT);
			}
		}
		k_mutex_unlock(&g_lock);
	}
}

K_THREAD_STACK_DEFINE(wired_stack, 2048);
static struct k_thread wired_thread_data;

int app_wired_prepare(void)
{
	ntl_wired_config_t cfg;
	int rc;

	rc = app_store_init();
	if (rc != 0) {
		return rc;
	}
	rc = app_keys_init(&g_keys, NTL_REGISTRY_ROLE_WIRED);
	if (rc != NTL_OK) {
		printk("NTL WIRED: no valid registry or no wired entry for %u (%d); no advertising\r\n",
		       (unsigned int)CONFIG_NTL_DEVICE_ID, rc);
		return rc;
	}
	(void)app_keys_cache_peers(&g_keys);

	memset(&cfg, 0, sizeof(cfg));
	cfg.own_id = g_keys.own_id;
	cfg.registry_buf = g_registry_buf;
	cfg.registry_cap = sizeof(g_registry_buf);
	cfg.keys = app_keys_provider;
	cfg.key_ctx = &g_keys;
	cfg.store = app_store();
	cfg.time_now = wired_time_now;
	/* REQ-A-21: the parameters the application supplies (doc/implementing.md §6);
	 * the two time limits with the defaults of REQ-S-3. */
	cfg.params.broadcast_period_ms = CONFIG_NTL_ADV_PERIOD_MS;
	cfg.params.broadcast_restart_after_exchange_ms =
		CONFIG_NTL_ADV_RESTART_AFTER_DISCONNECT_MS;
	cfg.params.setup_timeout_ms = CONFIG_NTL_SETUP_TIMEOUT_MS;
	cfg.params.idle_timeout_ms = CONFIG_NTL_IDLE_TIMEOUT_MS;
	/* REQ-BC-6, REQ-BC-10: the BLE binding is pulled; the max piece follows
	 * the negotiated MTU (set at every request). */
	cfg.binding = ntl_ble_binding(CONFIG_NTL_PREFERRED_MTU);
	ntl_wired_init(&g_wired, &cfg);
	/* the provider follows the registry the core
	 * uses now (a signed change applied by "changes" drops the old keys). */
	app_keys_follow(&g_keys, &g_wired.reg.view);
	if (!ntl_wired_set_position(&g_wired,
				    (int32_t)CONFIG_NTL_WIRED_LATITUDE_E4,
				    (int32_t)CONFIG_NTL_WIRED_LONGITUDE_E4)) {
		printk("NTL WIRED: the Kconfig position is outside the ranges of DEF-5; no position, no advertising\r\n");
	}
	rc = wired_gatt_register();
	if (rc != 0) {
		printk("NTL WIRED: GATT service registration failed (%d)\r\n", rc);
		return rc;
	}
	return 0;
}

int app_wired_start(void)
{
	uint8_t on_air[NTL_AD_LEN];
	size_t ad_len;
	int rc;

	printk("NTL WIRED: restart (spec 1.0.0)\r\n");
	k_work_init_delayable(&adv_start_work, adv_start_work_fn);
	k_work_init_delayable(&setup_work, wired_timer_work_fn);
	k_work_init_delayable(&idle_work, wired_timer_work_fn);
	k_work_init_delayable(&notify_work, notify_work_fn);
	k_work_init(&sync_work, sync_work_fn);
	k_work_queue_init(&wired_wq);
	k_work_queue_start(&wired_wq, wired_wq_stack,
			   K_THREAD_STACK_SIZEOF(wired_wq_stack), WIRED_WORK_PRIO,
			   &wired_wq_cfg);

	ad_len = bt_data_get_len(adv_ad, ARRAY_SIZE(adv_ad));
	if (ad_len != NTL_AD_LEN) {
		printk("NTL WIRED: advertising data is %u octets, expected %u (REQ-M-2)\r\n",
		       (unsigned int)ad_len, (unsigned int)NTL_AD_LEN);
		return -1;
	}
	if (gatt_table_report() != 0) {
		printk("NTL WIRED: advertising anyway: the table check is a diagnostic\r\n");
	}
	if (!ntl_wired_get_position(&g_wired, NULL, NULL)) {
		printk("NTL WIRED: no position supplied: no advertisement (REQ-A-20, REQ-M-6)\r\n");
		return 0;
	}
	rc = refresh_ad();
	if (rc != NTL_OK) {
		return rc;
	}
	ad_len = serialise_ad(adv_ad, ARRAY_SIZE(adv_ad), on_air, sizeof(on_air));
	if (ad_len != NTL_AD_LEN || memcmp(on_air, adv_bytes, NTL_AD_LEN) != 0) {
		printk("NTL WIRED: the bt_data serialisation differs from the AD bytes (REQ-M-2)\r\n");
		return -1;
	}
	printk("NTL WIRED: registry version %u, setup timeout %u ms, idle timeout %u ms, largest piece %u\r\n",
	       (unsigned int)ntl_wired_registry_version(&g_wired),
	       (unsigned int)CONFIG_NTL_SETUP_TIMEOUT_MS,
	       (unsigned int)CONFIG_NTL_IDLE_TIMEOUT_MS,
	       (unsigned int)g_wired.cfg.binding.max_piece);
	k_work_reschedule(&adv_start_work, K_NO_WAIT);
	(void)k_thread_create(&wired_thread_data, wired_stack,
			      K_THREAD_STACK_SIZEOF(wired_stack), wired_thread,
			      NULL, NULL, NULL, K_PRIO_PREEMPT(7), 0, K_NO_WAIT);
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
	int rc;

	k_mutex_lock(&g_lock, K_FOREVER);
	rc = ntl_wired_offer(&g_wired, battery_id, number, payload, n);
	k_mutex_unlock(&g_lock);
	return rc;
}

int app_bench_wired_notready(uint32_t battery_id, uint16_t number, size_t n)
{
	int rc = app_bench_wired_offer(battery_id, number, n /* payload of n */);

	if (rc == NTL_OK) {
		app_bench_arm(battery_id);
	}
	return rc;
}

int app_bench_wired_withdraw(uint32_t battery_id)
{
	int rc = NTL_ERR_NOT_FOUND;

	k_mutex_lock(&g_lock, K_FOREVER);
	for (size_t i = 0; i < NTL_WIRED_OFFERS; i++) {
		if (g_wired.offers[i].used &&
		    g_wired.offers[i].battery_id == battery_id) {
			rc = NTL_OK;
		}
	}
	ntl_wired_withdraw_offer(&g_wired, battery_id);
	k_mutex_unlock(&g_lock);
	return rc;
}

int app_bench_wired_changes(const uint8_t *list, size_t len)
{
	int rc;

	k_mutex_lock(&g_lock, K_FOREVER);
	rc = ntl_wired_give_registry_changes(&g_wired, list, len);
	k_mutex_unlock(&g_lock);
	return rc;
}

int app_bench_wired_position(int32_t lat_e4, int32_t lon_e4)
{
	int rc;

	k_mutex_lock(&g_lock, K_FOREVER);
	rc = ntl_wired_set_position(&g_wired, lat_e4, lon_e4) ? NTL_OK
							      : NTL_ERR_FORMAT;
	k_mutex_unlock(&g_lock);
	return rc;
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
