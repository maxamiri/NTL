/*
 * NTL firmware, ESP32-C6 (ESP-IDF v6.1.1) — the bench commands of the
 * serial console (CONFIG_NTL_BENCH, spec 1.0.0). The list of commands and of
 * the result lines is doc/bench-commands.md (written first);
 * nordic/tests/bench/check_bench_list.py matches the list against this
 * module and the adapters.
 *
 * The plain images (CONFIG_NTL_BENCH=n) do not compile app_bench.c and call
 * none of this.
 */
#ifndef APP_BENCH_H
#define APP_BENCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl/ntl_types.h"

/* Starts the console thread of the bench build (the role is already started). */
void app_bench_start(void);

/* The pattern payload: payload[i] = 0xA5 ^ (i & 0xFF). */
const uint8_t *app_bench_payload(size_t *len);
/* push <n>: sets the length; NTL_ERR_PARAM when n > NTL_MAX_PAYLOAD. */
int app_bench_set_len(size_t n);

/* ---- what the adapters report (bench build only) ------------------------ */
void app_bench_note_outcome(uint32_t outcome);
void app_bench_note_data_piece(void);
void app_bench_note_fetch_piece(void);
void app_bench_note_notready(void);
void app_bench_note_retry(void);
uint32_t app_bench_pieces(void);
uint32_t app_bench_notready_count(void);
bool app_bench_take_outcome(uint32_t *outcome);
/* The SHA-256 of a received payload in hex; "-" when there is none. */
void app_bench_sha_hex(const uint8_t *p, size_t len, char out[65]);

/* The wired device: "notready <battery> <number> <n>" arms the battery device
 * whose offer is withdrawn as soon as its data message is accepted. */
bool app_bench_notready_armed(uint32_t battery_id);
void app_bench_arm(uint32_t battery_id);
void app_bench_disarm(void);

/* ---- the battery role (app_battery.c, app_battery154.c) ----------------- */
/* Submits the payload of app_bench_payload() and waits for the one outcome of
 * REQ-S-10. Returns NTL_OK and the outcome, the duration, the number of pieces
 * of the data message and the ACK's message number; a negative code when the
 * submit itself failed. */
int app_bench_battery_start(uint32_t *outcome, uint32_t *ms, uint32_t *pieces,
			    int32_t *msgnum);
void app_bench_battery_info(uint16_t *regver, uint32_t *notready_max,
			    uint32_t *notready_wait_ms);
uint16_t app_bench_battery_registry_version(void);

/* ---- the wired role (app_wired.c, app_wired154.c) ----------------------- */
int app_bench_wired_offer(uint32_t battery_id, uint16_t number, size_t n);
int app_bench_wired_notready(uint32_t battery_id, uint16_t number, size_t n);
int app_bench_wired_withdraw(uint32_t battery_id);
int app_bench_wired_changes(const uint8_t *list, size_t len);
int app_bench_wired_position(int32_t lat_e4, int32_t lon_e4);
void app_bench_wired_info(uint16_t *regver, uint32_t *entries, int32_t *lat_e4,
			  int32_t *lon_e4);

#endif /* APP_BENCH_H */
