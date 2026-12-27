/*
 * NTL protocol core — the acceptance rule of a broadcast (spec 1.0.0,
 * messages.md §3.2, REQ-M-7, REQ-M-8, REQ-M-10).
 *
 * REQ-M-7, the first failing test is the verdict:
 *   1. payload length = 24 octets                         -> BAD_LENGTH
 *   2. device ID in the registry, role wired              -> UNKNOWN_DEVICE
 *   3. code verifies under the broadcastKey               -> BAD_MAC
 *   4. all passed                                          -> ACCEPT
 * There is no test of the time and no test of the position, and nothing is
 * stored: the time of an accepted
 * broadcast is passed to the application (REQ-A-22) and the protocol keeps
 * nothing of it.
 */
#ifndef NTL_ACCEPT_H
#define NTL_ACCEPT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_registry.h"
#include "ntl_types.h"

/* REQ-M-7 for a received payload of `len` octets. On ACCEPT the 16-octet
 * record is written to *out_record when it is not NULL. The caller counts the
 * verdict (REQ-M-8). */
ntl_verdict_t ntl_accept_broadcast(const ntl_registry_t *reg,
				   const uint8_t *payload, size_t len,
				   ntl_record_t *out_record);

/* The console name of a verdict (counts only in a log, REQ-M-8). */
const char *ntl_verdict_name(ntl_verdict_t v);

#endif /* NTL_ACCEPT_H */
