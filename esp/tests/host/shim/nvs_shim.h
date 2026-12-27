/*
 * The NVS stand-in of the host tests: its partition file, the fault switches
 * and what the test may look at (nvs_shim.c): the values are
 * blobs of any length (nvs_set_blob / nvs_get_blob), as the store of 1.0.0
 * writes them.
 *
 * The partition is the file named by the environment variable SHIM_NVS_FILE:
 * one line per key, "<name> <length> <2*length hex digits>", and "!ns" once
 * the namespace "ntl" exists. Every process of the test that names the same
 * file sees the same partition — a restart.
 *
 * Fault switches (environment, all optional):
 *   SHIM_NVS_INIT_ERR    nofree | newver | fail   nvs_flash_init() result
 *   SHIM_NVS_GET_ERR     <err code>               nvs_get_blob() result
 *   SHIM_NVS_SET_ERR     <err code>               nvs_set_blob() result
 *   SHIM_NVS_COMMIT_ERR  <err code>               nvs_commit() result
 *   SHIM_NVS_ERASE_ERR   <err code>               nvs_erase_key() result
 */
#ifndef SHIM_NVS_SHIM_H
#define SHIM_NVS_SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* how many times nvs_flash_erase() was called */
int shim_nvs_erases(void);

/* the 64-bit value of a key of the partition file (false: absent, or not
 * 8 octets long) */
bool shim_nvs_has(const char *key, uint64_t *value);

/* the value of a key of the partition file, of any length (false: absent, or
 * longer than cap) */
bool shim_nvs_get(const char *key, uint8_t *buf, size_t cap, size_t *len);

/* how many keys the partition holds */
int shim_nvs_count(void);

/* put a key of 8 octets into the partition file (the device's state before the
 * start): the namespace exists from then on */
void shim_nvs_seed(const char *key, uint64_t value);

/* put a value of any length into the partition file */
void shim_nvs_seed_blob(const char *key, const uint8_t *val, size_t len);

#endif /* SHIM_NVS_SHIM_H */
