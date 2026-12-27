/*
 * the RAM partition of the fault injection harness: the real NVS
 * sources of ESP-IDF v6.1.1 (components/nvs_flash/src) and the real
 * esp/main/app_store.c run on it.
 *
 * Geometry: SIM_SECTORS pages of 4096 octets (the "nvs" partition of the
 * project: offset 0x9000, size 0x6000 = 6 pages, default partition table of
 * ESP-IDF with 4 MB flash). Erase value 0xff; a write can only clear bits
 * (flash semantics: flash[i] &= data[i]).
 *
 * The power model: sim_cut_at(k) - the k-th flash operation (every
 * esp_partition_write / esp_partition_write_raw / esp_partition_erase_range,
 * in order) does not happen and returns ESP_FAIL; every later operation of
 * that boot fails too, until sim_cut_none() clears the latch (the supply is
 * back at the next boot). With g_sim_torn = n > 0 a cut write keeps its first
 * n octets in the flash (a torn write) before the power dies.
 */
#ifndef STORE_NVS_SIM_H
#define STORE_NVS_SIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SIM_SECTOR 4096u
#ifndef SIM_SECTORS
#define SIM_SECTORS 6u
#endif
#define SIM_SIZE (SIM_SECTORS * SIM_SECTOR)

void *sim_flash(void);
size_t sim_size(void);
void sim_erase_all(void);

/* counters since the reset */
extern uint32_t g_sim_writes;  /* esp_partition_write / _write_raw calls */
extern uint32_t g_sim_bytes;   /* octets written by them */
extern uint32_t g_sim_erases;  /* esp_partition_erase_range calls */
extern uint32_t g_sim_ops;     /* writes + erases: the cut position counts both */
extern bool g_sim_cut_hit;     /* the cut of sim_cut_at() happened */
extern uint32_t g_sim_torn;    /* octets of the cut write that still land */

void sim_writes_reset(void);
/* the power dies before operation k (1-based, write or erase); -1 = on */
void sim_cut_at(int k);
/* the power is back and stays on: the cut is disarmed and its latch cleared */
void sim_cut_none(void);

const char *sim_console(void);
void sim_console_clear(void);

#endif /* STORE_NVS_SIM_H */
