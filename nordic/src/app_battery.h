/*
 * NTL firmware — the battery role over Bluetooth LE (spec 1.0.0, gatt.md §5,
 * state.md §6.2, REQ-S-4 … REQ-S-10).
 *
 * REQ-K-3: passive scanning, scan window SCAN_WINDOW_MS in every period
 * SCAN_PERIOD_MS (1 s in 10 s, 10 % duty, by default). The controller repeats
 * the window; the scan parameters are passed to it (bt_le_scan_param).
 *
 * REQ-M-7 in order: length (24), known wired device of role wired, the code
 * under the broadcast key. There is no test of the time and nothing is stored:
 * the time and the position of an accepted broadcast are passed to the
 * application (REQ-A-22). REQ-M-8: a verdict other than ACCEPT is only counted,
 * one counter per reason, no field values in the log.
 */
#ifndef APP_BATTERY_H
#define APP_BATTERY_H

/* Decode the provisioned registry, start the scan and the submit loop.
 * Returns 0 on success. */
int app_battery_start(void);

#endif /* APP_BATTERY_H */
