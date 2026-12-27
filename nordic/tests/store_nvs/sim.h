/* The RAM flash of the fault injection harness.
 * The real nvs.c, settings_nvs.c, settings.c, settings_store.c and
 * settings_init.c (from the Zephyr sources of the toolchain) run on it,
 * with the real nordic/src/app_store.c on top.
 *
 * Geometry (compile time):
 *   SIM_SECTORS      4 = nRF52840dongle (storage_partition 0x4000)
 *                    8 = nRF5340dk (0x8000)
 *   SIM_WRITE_BLOCK  4 = nRF52840 / nRF5340
 *                   16 = nRF54L15
 */
#ifndef STORE_NVS_SIM_H
#define STORE_NVS_SIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SIM_SECTOR 4096u
#ifndef SIM_SECTORS
#define SIM_SECTORS 4u
#endif
#ifndef SIM_WRITE_BLOCK
#define SIM_WRITE_BLOCK 4u
#endif
#define SIM_SIZE (SIM_SECTORS * SIM_SECTOR)

void *sim_flash(void);
size_t sim_size(void);
void sim_erase_all(void);

/* flash_write(), flash_flatten() and flash_erase() calls since the reset */
extern uint32_t g_sim_writes;
extern uint32_t g_sim_erases;   /* of them: sector flattens / erases */
extern bool g_sim_cut_hit;      /* the cut of sim_cut_at() happened */
extern uint32_t g_sim_torn;     /* octets of the cut flash_write() that still land */

void sim_writes_reset(void);
/* the power dies before operation k (1-based: a flash_write, flash_flatten or
 * flash_erase, whichever comes next); -1 = the power is on */
void sim_cut_at(int k);
/* the power is back and stays on: the cut is disarmed and its latch cleared */
void sim_cut_none(void);

const char *sim_console(void);
void sim_console_clear(void);

#endif /* STORE_NVS_SIM_H */
