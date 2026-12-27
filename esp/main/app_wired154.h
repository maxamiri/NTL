/*
 * NTL firmware, ESP32-C6 (ESP-IDF v6.1.1) — the wired role over IEEE
 * 802.15.4 (spec 1.0.0, ieee802154.md §9.5, §9.6; CONFIG_NTL_ROLE_WIRED).
 * the counterpart of nordic/src/app_wired154.h.
 *
 * The radio work is in app_radio154.c; the binding's own logic (the checks of
 * §9.6, the record, the sequence numbers) is in the shared
 * core/ntl/ntl_154_wired.c (pure C, host tests). This file is the task
 * that runs the protocol core, the parameters of §9.4, the broadcast period
 * and the console of the bench (the lines).
 */
#ifndef APP_WIRED154_H
#define APP_WIRED154_H

/* Starts the wired role on IEEE 802.15.4: the registry and the keys, the
 * radio, the core, the worker task, the broadcast task and the counters task.
 * Returns 0 on success, a negative code otherwise (the reason is printed). */
int app_wired154_start(void);

#endif /* APP_WIRED154_H */
