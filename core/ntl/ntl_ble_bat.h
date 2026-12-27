/*
 * NTL firmware — the BLE battery's binding state machine and event queue
 * (gatt.md §5.7.2, REQ-G-18, REQ-G-20).
 *
 * Pure C: no Zephyr type, no Bluetooth call. app_battery.c supplies the
 * Bluetooth calls and the core (through the two hooks of ntl_ble_bat_cfg_t);
 * the host test tests/ble_bat/ supplies fakes.
 */
#ifndef NTL_BLE_BAT_H
#define NTL_BLE_BAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_binding.h"
#include "ntl_session.h"

/* The events of the BLE binding itself (gatt.md §5.7.2): handled by the
 * state machine of this file and never handed to the core. */
enum ntl_ble_bat_bevent {
	NTL_BLE_BAT_BEV_CONNECTED = 1, /* the connection is established */
	NTL_BLE_BAT_BEV_MTU,           /* the MTU exchange answered: mtu */
	NTL_BLE_BAT_BEV_SERVICES,      /* discovery done: ok */
	NTL_BLE_BAT_BEV_ATT_RESPONSE,  /* an ATT response in DISCOVERING */
};

/* The two timers of the binding (gatt.md §5.7.2). The core's four are
 * ntl_battery_timer_t (0..3); these follow them in the adapter's array. */
#define NTL_BLE_BAT_TIMER_CONNECT  4u
#define NTL_BLE_BAT_TIMER_DISCOVER 5u

#define NTL_BLE_BAT_EVQ 8

/* What the adapter (or the test) has to do for the binding. */
typedef enum {
	NTL_BLE_BAT_ACT_MTU_EXCHANGE = 1, /* send ATT_EXCHANGE_MTU_REQ (REQ-G-8) */
	NTL_BLE_BAT_ACT_DISCOVER,         /* find the service (REQ-G-2 … REQ-G-4) */
	NTL_BLE_BAT_ACT_TIMER_START,
	NTL_BLE_BAT_ACT_TIMER_CANCEL,
} ntl_ble_bat_act_t;

typedef void (*ntl_ble_bat_cmds_fn)(void *ctx, const ntl_bcommands_t *cmds);
typedef void (*ntl_ble_bat_act_fn)(void *ctx, ntl_ble_bat_act_t act,
				   uint32_t timer, uint32_t ms);

typedef struct {
	ntl_battery_t *core;
	uint32_t connect_timeout_ms;
	uint32_t discover_timeout_ms;
	ntl_ble_bat_cmds_fn on_cmds;
	ntl_ble_bat_act_fn on_act;
	void *ctx;
} ntl_ble_bat_cfg_t;

struct ntl_ble_bat_item {
	ntl_bevent_t ev;
	bool link_lost;
	uint8_t ble_type; /* nonzero: a binding-level event */
	bool ble_ok;
	uint16_t ble_mtu;
};

typedef struct {
	ntl_ble_bat_cfg_t cfg;
	struct ntl_ble_bat_item q[NTL_BLE_BAT_EVQ];
	uint8_t head;
	uint8_t tail;
	uint32_t dropped;
	uint8_t state; /* 0 idle, 1 connecting, 2 discovering */
} ntl_ble_bat_t;

/* The binding states (REQ-G-18): not states of the core. */
#define NTL_BLE_BAT_IDLE        0u
#define NTL_BLE_BAT_CONNECTING  1u
#define NTL_BLE_BAT_DISCOVERING 2u

void ntl_ble_bat_init(ntl_ble_bat_t *v, const ntl_ble_bat_cfg_t *cfg);

bool ntl_ble_bat_push(ntl_ble_bat_t *v, const ntl_bevent_t *ev);
bool ntl_ble_bat_push_ble(ntl_ble_bat_t *v, uint8_t ble_type, bool ok,
			  uint16_t mtu);
bool ntl_ble_bat_push_timer(ntl_ble_bat_t *v, uint8_t timer);
bool ntl_ble_bat_push_link_lost(ntl_ble_bat_t *v);

void ntl_ble_bat_pump(ntl_ble_bat_t *v);

void ntl_ble_bat_opened(ntl_ble_bat_t *v);
void ntl_ble_bat_closed(ntl_ble_bat_t *v);
void ntl_ble_bat_exchange_failed(ntl_ble_bat_t *v, uint32_t outcome);

uint32_t ntl_ble_bat_dropped(const ntl_ble_bat_t *v);
bool ntl_ble_bat_pending(const ntl_ble_bat_t *v);
uint8_t ntl_ble_bat_state(const ntl_ble_bat_t *v);

#endif /* NTL_BLE_BAT_H */
