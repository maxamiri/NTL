/*
 * NTL firmware — the wired role over IEEE 802.15.4 (spec 1.0.0,
 * ieee802154.md §9.5, §9.6; CONFIG_NTL_ROLE_WIRED with CONFIG_NTL_RADIO_802154).
 *
 * The radio work is in app_radio154.c; the binding's own logic (the checks of
 * §9.6, the record, the sequence numbers) is in src/ntl/ntl_154_wired.c (pure
 * C, host test tests/radio154/). This file is the thread that runs the
 * protocol core, the parameters of §9.4, the broadcast period and the console
 * of the bench (the lines).
 */
#ifndef APP_WIRED154_H
#define APP_WIRED154_H

/* Starts the wired role on IEEE 802.15.4: the registry and the keys, the
 * radio, the core, the worker thread, the broadcast thread and the counters
 * thread. Returns 0 on success, a negative code otherwise (the reason is
 * printed). */
int app_wired154_start(void);

#endif /* APP_WIRED154_H */
