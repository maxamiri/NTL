/*
 * NTL firmware — the BLE battery's binding state machine and event queue
 * (spec 1.0.0, gatt.md §5.7.2, REQ-G-18, REQ-G-20). Pure C, no Zephyr and no
 * Bluetooth call (see ntl_ble_bat.h).
 */
#include "ntl_ble_bat.h"

#include <string.h>

#include "ntl_ble.h"

void ntl_ble_bat_init(ntl_ble_bat_t *v, const ntl_ble_bat_cfg_t *cfg)
{
	memset(v, 0, sizeof(*v));
	if (cfg != NULL) {
		v->cfg = *cfg;
	}
}

/* One slot of the queue. The whole slot is cleared first: the queue is a ring
 * of reused slots. */
static bool push_slot(ntl_ble_bat_t *v, const ntl_bevent_t *ev, bool link_lost,
		      uint8_t ble_type, bool ok, uint16_t mtu)
{
	uint8_t next = (uint8_t)((v->head + 1u) % NTL_BLE_BAT_EVQ);

	if (next == v->tail) {
		v->dropped++;
		return false; /* the queue is full: the event is dropped, counted */
	}
	memset(&v->q[v->head], 0, sizeof(v->q[v->head]));
	v->q[v->head].ev = *ev;
	v->q[v->head].link_lost = link_lost;
	v->q[v->head].ble_type = ble_type;
	v->q[v->head].ble_ok = ok;
	v->q[v->head].ble_mtu = mtu;
	v->head = next;
	return true;
}

bool ntl_ble_bat_push(ntl_ble_bat_t *v, const ntl_bevent_t *ev)
{
	return push_slot(v, ev, false, 0, false, 0);
}

bool ntl_ble_bat_push_ble(ntl_ble_bat_t *v, uint8_t ble_type, bool ok,
			  uint16_t mtu)
{
	ntl_bevent_t ev;

	memset(&ev, 0, sizeof(ev));
	return push_slot(v, &ev, false, ble_type, ok, mtu);
}

bool ntl_ble_bat_push_timer(ntl_ble_bat_t *v, uint8_t timer)
{
	ntl_bevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_TIMER_FIRED;
	ev.timer = timer;
	return push_slot(v, &ev, false, 0, false, 0);
}

bool ntl_ble_bat_push_link_lost(ntl_ble_bat_t *v)
{
	ntl_bevent_t ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_DELIVERY_FAILED;
	ev.kind = (uint8_t)NTL_KIND_READ;
	return push_slot(v, &ev, true, 0, false, 0);
}

uint32_t ntl_ble_bat_dropped(const ntl_ble_bat_t *v)
{
	return v->dropped;
}

uint8_t ntl_ble_bat_state(const ntl_ble_bat_t *v)
{
	return v->state;
}

bool ntl_ble_bat_pending(const ntl_ble_bat_t *v)
{
	return v->tail != v->head;
}

static void act(ntl_ble_bat_t *v, ntl_ble_bat_act_t what, uint32_t timer,
		uint32_t ms)
{
	if (v->cfg.on_act != NULL) {
		v->cfg.on_act(v->cfg.ctx, what, timer, ms);
	}
}

void ntl_ble_bat_opened(ntl_ble_bat_t *v)
{
	v->state = NTL_BLE_BAT_CONNECTING;
	act(v, NTL_BLE_BAT_ACT_TIMER_START, NTL_BLE_BAT_TIMER_CONNECT,
	    v->cfg.connect_timeout_ms);
}

void ntl_ble_bat_closed(ntl_ble_bat_t *v)
{
	v->state = NTL_BLE_BAT_IDLE;
	act(v, NTL_BLE_BAT_ACT_TIMER_CANCEL, NTL_BLE_BAT_TIMER_CONNECT, 0);
	act(v, NTL_BLE_BAT_ACT_TIMER_CANCEL, NTL_BLE_BAT_TIMER_DISCOVER, 0);
}

/* gatt.md §5.7.2: an exchange that could not be opened, reported to the core
 * as ExchangeFailed with the outcome the binding defines (REQ-S-4 CANDIDATE
 * row, REQ-S-6). */
void ntl_ble_bat_exchange_failed(ntl_ble_bat_t *v, uint32_t outcome)
{
	ntl_bevent_t ev;

	v->state = NTL_BLE_BAT_IDLE;
	act(v, NTL_BLE_BAT_ACT_TIMER_CANCEL, NTL_BLE_BAT_TIMER_CONNECT, 0);
	act(v, NTL_BLE_BAT_ACT_TIMER_CANCEL, NTL_BLE_BAT_TIMER_DISCOVER, 0);
	memset(&ev, 0, sizeof(ev));
	ev.type = NTL_BEV_EXCHANGE_FAILED;
	ev.outcome = outcome;
	(void)push_slot(v, &ev, false, 0, false, 0);
}

/* REQ-S-4: the kind of the message the exchange is waiting for when the link
 * is lost (DeliveryFailed(kind, issued), gatt.md §5.7.3). */
static uint8_t lost_kind(ntl_battery_state_t st)
{
	switch (st) {
	case NTL_BATTERY_CANDIDATE:
		return (uint8_t)NTL_KIND_READ;
	case NTL_BATTERY_READ_NONCE:
		return (uint8_t)NTL_KIND_NONCE_MESSAGE;
	case NTL_BATTERY_SENDING:
		return (uint8_t)NTL_KIND_DATA;
	case NTL_BATTERY_WAIT_ACK:
		return (uint8_t)NTL_KIND_ACK;
	case NTL_BATTERY_READ_FETCH:
		return (uint8_t)NTL_KIND_FETCHED_DATA;
	default:
		return (uint8_t)NTL_KIND_READ;
	}
}

/* The binding's state machine (gatt.md §5.7.2): the two states between the
 * core's CANDIDATE and READ_NONCE and their timers. */
static void bind_handle(ntl_ble_bat_t *v, const struct ntl_ble_bat_item *it)
{
	ntl_bevent_t ev;

	if (it->link_lost) {
		ntl_ble_bat_exchange_failed(v, NTL_OUTCOME_DISCONNECTED);
		return;
	}
	if (v->state == NTL_BLE_BAT_CONNECTING) {
		if (it->ble_type == NTL_BLE_BAT_BEV_CONNECTED) {
			if (!it->ble_ok) {
				ntl_ble_bat_exchange_failed(
					v, NTL_OUTCOME_DISCONNECTED);
				return;
			}
			/* REQ-G-8: the MTU exchange right after the connection */
			act(v, NTL_BLE_BAT_ACT_MTU_EXCHANGE, 0, 0);
		} else if (it->ble_type == NTL_BLE_BAT_BEV_ATT_RESPONSE) {
			act(v, NTL_BLE_BAT_ACT_TIMER_START,
			    NTL_BLE_BAT_TIMER_CONNECT,
			    v->cfg.connect_timeout_ms);
		} else if (it->ble_type == NTL_BLE_BAT_BEV_MTU) {
			/* REQ-M-28: MTU < 67 is PROTOCOL, no read, no write */
			if (it->ble_mtu < NTL_BLE_MIN_MTU) {
				ntl_ble_bat_exchange_failed(
					v, NTL_OUTCOME_PROTOCOL);
				return;
			}
			act(v, NTL_BLE_BAT_ACT_TIMER_CANCEL,
			    NTL_BLE_BAT_TIMER_CONNECT, 0);
			v->state = NTL_BLE_BAT_DISCOVERING;
			act(v, NTL_BLE_BAT_ACT_DISCOVER, 0, 0);
			act(v, NTL_BLE_BAT_ACT_TIMER_START,
			    NTL_BLE_BAT_TIMER_DISCOVER,
			    v->cfg.discover_timeout_ms);
		} else if (it->ev.type == NTL_BEV_TIMER_FIRED &&
			   it->ev.timer == NTL_BLE_BAT_TIMER_CONNECT) {
			/* REQ-S-6: before the data message — a retry is allowed */
			ntl_ble_bat_exchange_failed(v, NTL_OUTCOME_TIMEOUT);
		}
		return;
	}
	if (v->state == NTL_BLE_BAT_DISCOVERING) {
		if (it->ble_type == NTL_BLE_BAT_BEV_SERVICES) {
			act(v, NTL_BLE_BAT_ACT_TIMER_CANCEL,
			    NTL_BLE_BAT_TIMER_DISCOVER, 0);
			if (!it->ble_ok) {
				ntl_ble_bat_exchange_failed(
					v, NTL_OUTCOME_PROTOCOL);
				return;
			}
			v->state = NTL_BLE_BAT_IDLE;
			/* REQ-G-20: ExchangeOpened(peer) — the peer is the
			 * wired device's address of the broadcast. */
			memset(&ev, 0, sizeof(ev));
			ev.type = NTL_BEV_EXCHANGE_OPENED;
			if (v->cfg.core != NULL) {
				memcpy(ev.addr, v->cfg.core->peer,
				       sizeof(ev.addr));
				ev.addr_len = v->cfg.core->peer_len;
			}
			(void)push_slot(v, &ev, false, 0, false, 0);
		} else if (it->ble_type == NTL_BLE_BAT_BEV_ATT_RESPONSE) {
			act(v, NTL_BLE_BAT_ACT_TIMER_START,
			    NTL_BLE_BAT_TIMER_DISCOVER,
			    v->cfg.discover_timeout_ms);
		} else if (it->ev.type == NTL_BEV_TIMER_FIRED &&
			   it->ev.timer == NTL_BLE_BAT_TIMER_DISCOVER) {
			ntl_ble_bat_exchange_failed(v, NTL_OUTCOME_TIMEOUT);
		}
	}
}

void ntl_ble_bat_pump(ntl_ble_bat_t *v)
{
	for (int guard = 0; guard < 64 && v->tail != v->head; guard++) {
		struct ntl_ble_bat_item item = v->q[v->tail];
		ntl_bevent_t ev = item.ev;
		const ntl_bcommands_t *cmds;

		v->tail = (uint8_t)((v->tail + 1u) % NTL_BLE_BAT_EVQ);
		if (item.ble_type != 0u ||
		    (item.ev.type == NTL_BEV_TIMER_FIRED &&
		     (item.ev.timer == NTL_BLE_BAT_TIMER_CONNECT ||
		      item.ev.timer == NTL_BLE_BAT_TIMER_DISCOVER)) ||
		    (item.link_lost && v->state != NTL_BLE_BAT_IDLE)) {
			bind_handle(v, &item);
			continue;
		}
		if (item.link_lost) {
			if (v->cfg.core != NULL &&
			    ntl_battery_state(v->cfg.core) ==
				    NTL_BATTERY_END_EXCHANGE) {
				ev.type = NTL_BEV_EXCHANGE_CLOSED;
			} else {
				ntl_battery_state_t st =
					v->cfg.core != NULL
						? ntl_battery_state(v->cfg.core)
						: NTL_BATTERY_LISTENING;

				ev.type = NTL_BEV_DELIVERY_FAILED;
				ev.kind = lost_kind(st);
				/* REQ-S-6: after a piece of the data
				 * message was issued a loss is not retried. */
				ev.issued = st == NTL_BATTERY_SENDING ||
					    st == NTL_BATTERY_WAIT_ACK;
			}
		}
		if (v->cfg.core == NULL) {
			continue;
		}
		cmds = ntl_battery_handle(v->cfg.core, &ev);
		if (v->cfg.on_cmds != NULL) {
			v->cfg.on_cmds(v->cfg.ctx, cmds);
		}
	}
}
