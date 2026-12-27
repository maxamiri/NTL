/*
 * NTL firmware — the wired role of the connectable advertiser of
 * messages.md §3.1 (DEF-M-1, REQ-M-1, REQ-M-2, REQ-M-4, REQ-M-6, REQ-K-2) and
 * the GATT server of gatt.md §5 with the session state machine of state.md
 * §6.1 (REQ-S-1 … REQ-S-3, REQ-G-1 … REQ-G-14, REQ-N-10).
 *
 * The 24-octet payload (16-octet record || MAC8) goes into one
 * Manufacturer Specific Data AD structure with company ID 0xFFFF; with the
 * 3-octet Flags AD that is the 31-octet legacy advertising limit. The
 * advertisement is connectable, no scan response data is used (REQ-M-2).
 *
 * The payload is rebuilt at each boundary of ADV_PERIOD_MS (the second
 * boundary of the epoch for the 1 s default) and the advertising data is
 * updated only when the payload changed (REQ-K-2). While a session is open
 * the device does not advertise (REQ-G-7); advertising resumes
 * ADV_RESTART_AFTER_DISCONNECT_MS after the disconnect.
 */
#ifndef APP_WIRED_H
#define APP_WIRED_H

/* Decode the provisioned registry, find this device's wired entry and
 * register the GATT service. Must be called before bt_enable(): the service
 * is then in the attribute table from the start (bt_gatt_service_register is
 * documented for "before bt_init() has been called" or after settings_load()).
 * Returns 0 on success, a negative code otherwise (the reason is printed). */
int app_wired_prepare(void);

/* Finish the start of the wired role (after bt_enable()): print the attribute
 * table the ATT server serves (a diagnostic only, it never blocks advertising),
 * build the first advertisement and start advertising. Returns 0 on success, a
 * negative code otherwise. */
int app_wired_start(void);

#endif /* APP_WIRED_H */
