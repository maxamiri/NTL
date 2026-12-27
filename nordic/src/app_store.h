/*
 * NTL firmware — the persistent store of the protocol core (spec 1.0.0,
 * ntl_store.h, doc/implementing.md §2.4, REQ-R-14, REQ-R-18, REQ-R-19) on the
 * Zephyr settings subsystem with the NVS backend (CONFIG_SETTINGS,
 * CONFIG_SETTINGS_NVS, the storage_partition of the board).
 *
 * The values of 1.0.0 are the three of ntl_store.h and nothing else:
 *   rg0, rg1     the registry file (registry.md §4), two slots: 8 octets of
 *                header (length u16be, registry version u16be, CRC-32 u32be)
 *                and the file (at most APP_STORE_REGISTRY_MAX octets). A
 *                commit writes the slot that is NOT the one served, so the
 *                file of version n survives a loss of power at any moment of
 *                the commit; after a loss the store holds the file of version
 *                n or the file of version n + 1, never a mixture (REQ-R-18).
 *                At the load the valid slot with the newer version (REQ-R-8)
 *                is taken. No valid slot = "no valid file" (registry_get
 *                false): an empty store is a normal start, and a damaged file
 *                is never used.
 *   pk0, pk1     the platform's public key (REQ-R-14), 33-octet compressed
 *                point, two copies: 4 octets sequence number u32be, CRC-32
 *                u32be, the key. A put writes the copy that is NOT the one
 *                read, with the next sequence number; at the load the valid
 *                copy with the higher sequence number is taken.
 *   h0, h1       the header of the kept signed changes (REQ-R-19): 4 octets
 *                sequence number u32be, total length u32be, CRC-32 u32be;
 *                h0 describes the region of chunks a0 … and h1 the region b0 …
 *   a<j>, b<j>   the kept signed changes, a list of changes (DEF-R-6, REQ-R-20)
 *                cut into chunks of APP_STORE_CHUNK octets, at most
 *                APP_STORE_CHUNKS of them per region: a<j> holds the octets
 *                [j*APP_STORE_CHUNK, (j+1)*APP_STORE_CHUNK) of the list. An
 *                append writes the whole new list into the region that is NOT
 *                the one served and then its header with the next sequence
 *                number: a loss of power at any moment leaves the old list or
 *                the new one. A change the kept list already holds (the same
 *                from-version, §4.6) is not kept a second time.
 *
 * Nothing is stored of an exchange: no time, no counter, no nonce. The store
 * never refuses to start because of what it finds (SEC-13): a device whose storage was erased or damaged starts
 * normally and has no registry until it is provisioned again. app_store_init()
 * fails only when the settings subsystem itself cannot start or load — the
 * store then answers every operation with false.
 */
#ifndef APP_STORE_H
#define APP_STORE_H

#include "ntl/ntl_store.h"

/* Initialise the settings subsystem, read the subtree "ntl" and build the
 * store. 0 on success; non-zero only when the settings subsystem cannot
 * start (settings_subsys_init) or the load fails (settings_load_subtree). The
 * store of 1.0.0 is the same for both roles (the wired device commits the
 * registry and keeps the signed changes, the battery device commits the
 * registry and verifies with the platform key). */
int app_store_init(void);

/* The store; never NULL. */
const ntl_store_t *app_store(void);

#endif /* APP_STORE_H */
