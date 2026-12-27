/*
 * The local time source of the bench firmware.
 *
 * The nRF DKs and the dongle have no battery-backed clock, so the time of
 * DEF-4 (seconds since 1970, u32) is a configurable fixed start epoch
 * (CONFIG_NTL_EPOCH_START_S) plus the uptime in seconds. This is the "time
 * source" the spec asks the platform to provide (API REQ-A-1); it is not a
 * wall-clock date. The protocol asks nothing else of the time.
 */
#ifndef APP_TIME_H
#define APP_TIME_H

#include <stdint.h>

/* time = CONFIG_NTL_EPOCH_START_S + uptime seconds (u32, DEF-4). */
uint32_t app_epoch_now(void);

#endif /* APP_TIME_H */
