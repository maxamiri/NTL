/*
 * NTL firmware, ESP32-C6 (ESP-IDF v6.1.1) — the persistent store of the
 * protocol core (spec 1.0.0, ntl_store.h, doc/implementing.md §2.4, REQ-R-14,
 * REQ-R-18, REQ-R-19) in NVS, the non-volatile storage of ESP-IDF (nvs_flash /
 * nvs.h). The counterpart of nordic/src/app_store.h; the rules are the same
 * on both platforms.
 *
 * Namespace "ntl"; an NVS key is at most 15 characters. The values of 1.0.0
 * and nothing else:
 *   rg0, rg1     the registry file (registry.md §4), two slots: 8 octets of
 *                header (length u16be, registry version u16be, CRC-32 u32be)
 *                and the file. A commit writes the slot that is NOT served: a
 *                loss of power at any moment leaves the file of version n or
 *                of version n + 1 (REQ-R-18); the valid slot with the newer
 *                version (REQ-R-8) is served after the load. No valid slot =
 *                "no valid file" (registry_get false).
 *   pk0, pk1     the platform's public key (REQ-R-14), 33-octet compressed
 *                point, two copies: 4 octets sequence number u32be, CRC-32
 *                u32be, the key; a put writes the copy that is not read.
 *   h0, h1       the header of the kept signed changes (REQ-R-19): 4 octets
 *                sequence number u32be, length u32be, CRC-32 u32be; h0 belongs
 *                to the region a0 …, h1 to the region b0 …
 *   a<j>, b<j>   the kept signed changes (a list of changes, DEF-R-6, REQ-R-20)
 *                cut into chunks of APP_STORE_CHUNK octets, at most
 *                APP_STORE_CHUNKS per region: a<j> holds the octets
 *                [j*APP_STORE_CHUNK, (j+1)*APP_STORE_CHUNK) of the list. An
 *                append writes the whole new list into the region that is NOT
 *                served, the chunks first and the header last. A change the
 *                kept list already holds (the same from-version) is not kept
 *                again.
 *
 * RULES OF THIS STORE:
 *
 * 1. It never erases the NVS partition. When nvs_flash_init() reports
 *    ESP_ERR_NVS_NO_FREE_PAGES or ESP_ERR_NVS_NEW_VERSION_FOUND,
 *    app_store_init() prints a line and returns an error: the role does not
 *    start. Erasing is an act of the operator, together with new keys (README).
 *
 * 2. Before nvs_flash_init() the store reads the partition itself
 *    (partition_scan): a page header that is damaged, a live entry that fails
 *    the header check the NVS load makes, a live entry after a free slot of
 *    its page, or a page in the FREEING state whose move would lose the last
 *    page: the role does not start — nvs_flash_init() would lose (or erase)
 *    the entries of such a page with no error, and then a registry that was
 *    provisioned would look like one that never was.
 *
 * 3. Every value is written as a blob (nvs_set_blob) in one call and
 *    committed (nvs_commit); a write returns after that. Every value carries
 *    a CRC-32; a value that does not read back with its length or with its
 *    CRC is not a value.
 *
 * 4. A full store (the lists of app_store.h) answers false and leaves what was
 *    there readable.
 *
 * 5. The store is the same for both roles: the wired device commits the
 *    registry and keeps the signed changes, the battery device commits the
 *    registry and verifies with the platform key.
 */
#ifndef APP_STORE_H
#define APP_STORE_H

#include <stdbool.h>

#include "ntl/ntl_store.h"

/* Read the NVS partition, initialise it, load the namespace "ntl" and return
 * the store. 0 on success. Non-zero when the partition cannot be used or a
 * page of it is damaged (it is NOT erased: see rule 1): the role does not
 * start. What the store finds in the namespace never stops the device: a
 * damaged registry is "no valid file" (rule 5 of the task). */
int app_store_init(void);

/* The store; never NULL. */
const ntl_store_t *app_store(void);

/* True once a store operation or the load has failed (a write that could not
 * be made, a partition that cannot be read). */
bool app_store_failed(void);

#endif /* APP_STORE_H */
