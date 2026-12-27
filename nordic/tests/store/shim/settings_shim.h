/*
 * The table behind the stand-in of the Zephyr settings subsystem
 * (shim/zephyr/settings/settings.h, settings_shim.c) and the console buffer
 * that printk writes to.
 *
 * The table is what the NVS settings backend of Zephyr would hand over to the
 * handler of the "ntl" subtree: one entry per settings item (a name and a
 * value of any length), with the knobs to damage an entry the way the
 * scenarios need it (a length the handler is told, a short read, a read that
 * fails) and to make the save fail.
 */
#ifndef SETTINGS_SHIM_H
#define SETTINGS_SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SHIM_STORE_MAX 128
#define SHIM_NAME_MAX 48
#define SHIM_VALUE_MAX 1200

/* An entry as the load sees it: `len` is the length the settings layer reports
 * to the handler (rc2 of settings_nvs_load), the read_cb either returns
 * `read_rc` (non-zero: a failed read, e.g. -EIO) or copies `nbytes` octets. */
void shim_settings_clear(void);
bool shim_settings_add(const char *name, uint64_t value);
bool shim_settings_add_value(const char *name, const uint8_t *value,
			     size_t len);
bool shim_settings_add_damaged(const char *name, size_t len, size_t nbytes,
			       int read_rc, const uint8_t *value);

/* The 8-octet big-endian value the store saved under `name`. */
bool shim_settings_has(const char *name, uint64_t *value);
/* The value the store saved under `name`, of any length (false: absent, or
 * longer than cap). */
bool shim_settings_get(const char *name, uint8_t *buf, size_t cap, size_t *len);
int shim_settings_stored(void); /* entries in the table */

/* settings_save_one() returns this (0: succeeds and stores the value). */
void shim_settings_save_error(int rc);
int shim_settings_save_calls(void);

/* how often settings_delete() was called (0: succeeds and removes the
 * entry; the error set by shim_settings_save_error() applies to it too, as
 * settings_delete() is settings_save_one(name, NULL, 0)). */
int shim_settings_delete_calls(void);

/* settings_subsys_init() returns this (0: ok; e.g. -EDEADLK: the NVS mount
 * failed because every sector is closed, nvs.c:1046-1061 → settings_nvs.c:
 * 368-371 → 427-430 → settings_init.c:35,44). */
void shim_settings_init_error(int rc);

/* how often the handler of the load was called, and how often it returned a
 * non-zero value (the load reports no error all the same: the error is
 * thrown away, as the real subsystem does) */
int shim_handler_calls(void);
int shim_handler_refused(void);

/* the console of printk() */
const char *shim_console(void);
void shim_console_clear(void);

/* The settings partition of the stand-in (a buffer of SHIM_PARTITION_SIZE
 * octets, erased value 0xff): the blank check of the store reads it.
 * shim_settings_clear() erases it; a stored entry or a saved value marks it
 * written; shim_flash_touch() marks it written without an entry. */
#define SHIM_PARTITION_SIZE 8192
void shim_flash_touch(void);
bool shim_flash_blank(void);

#endif /* SETTINGS_SHIM_H */
