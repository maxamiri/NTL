/*
 * NTL firmware — the battery role over IEEE 802.15.4 (spec 1.0.0,
 * ieee802154.md §9.5, §9.7; CONFIG_NTL_ROLE_BATTERY with
 * CONFIG_NTL_RADIO_802154).
 *
 * The radio work is in app_radio154.c; the binding's own logic (the checks of
 * §9.7, the exchange record of REQ-I-14, the sequence numbers) is in
 * src/ntl/ntl_154_battery.c (pure C, host test tests/radio154/). This file is
 * the thread that runs the protocol core, the parameters of §9.4, the
 * listening policy (REQ-K-3: while a payload is pending the receiver is on
 * scanWindowMs in every scanPeriodMs; it is on during an exchange and off
 * otherwise) and the console of the bench (the lines
 *).
 */
#ifndef APP_BATTERY154_H
#define APP_BATTERY154_H

/* Starts the battery role on IEEE 802.15.4: the registry and the keys, the
 * radio, the core, the worker thread, the listening window, the submit loop
 * and the counters thread. Returns 0 on success, a negative code otherwise
 * (the reason is printed). */
int app_battery154_start(void);

#endif /* APP_BATTERY154_H */
