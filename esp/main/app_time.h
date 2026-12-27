/*
 * The local time source of the bench firmware, ESP32-C6.
 *
 * The counterpart of nordic/src/app_time.h: the board has no
 * battery-backed clock, so the time of DEF-4 is a configurable fixed start
 * epoch (CONFIG_NTL_EPOCH_START_S) plus the uptime in seconds. The protocol asks nothing else of the time.
 * This is the "time source" the spec asks the platform to provide (API
 * REQ-A-1); it is not a wall-clock date.
 */
#ifndef APP_TIME_H
#define APP_TIME_H

#include <stdint.h>

/* time = CONFIG_NTL_EPOCH_START_S + uptime seconds (u32, DEF-4). */
uint32_t app_epoch_now(void);

/* Milliseconds since boot (esp_timer_get_time() / 1000). */
uint32_t app_uptime_ms(void);

#endif /* APP_TIME_H */
