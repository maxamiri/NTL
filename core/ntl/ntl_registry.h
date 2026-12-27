/*
 * NTL protocol core — the v2 binary registry, its version, and the signed
 * registry changes (spec 1.0.0, registry.md §4).
 *
 * File (DEF-R-1): 10-octet header, `entryCount` entries in strictly ascending
 * device-ID order, all multi-byte fields big-endian.
 *   header: magic "NTLR" | format version 0x02 | reserved 0x00 |
 *           registryVersion u16be | entryCount u16be
 * Entry (DEF-R-2): device ID u32be | role u8 | public key 33 | gattServiceUUID 16 |
 *           broadcastKey 16 (wired entries only).
 * A wired entry is 70 octets, a battery entry 54 octets.
 *
 * decode() validates the whole file: REQ-R-1, REQ-R-2, REQ-R-3, REQ-R-4,
 * REQ-R-6. A registry that fails any check is refused as a whole (REQ-R-1).
 *
 * No I/O: the decoded registry is a view on the caller's buffer, which must
 * stay unchanged while the registry is in use (the sessions own a mutable
 * buffer, ntl_registry_holder_t, for the signed changes).
 */
#ifndef NTL_REGISTRY_H
#define NTL_REGISTRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_p256.h"
#include "ntl_types.h"

#define NTL_REGISTRY_MAGIC          0x4E544C52u /* "NTLR" (DEF-R-1) */
#define NTL_REGISTRY_FORMAT_VERSION 0x02u
#define NTL_REGISTRY_HEADER_LEN     10u
#define NTL_REGISTRY_ROLE_WIRED     0u /* DEF-R-2 */
#define NTL_REGISTRY_ROLE_BATTERY   1u
#define NTL_REGISTRY_KEY_LEN        33u
#define NTL_REGISTRY_UUID_LEN       16u
#define NTL_REGISTRY_BROADCAST_KEY_LEN 16u
#define NTL_REGISTRY_ENTRY_WIRED_LEN   70u
#define NTL_REGISTRY_ENTRY_BATTERY_LEN 54u
#define NTL_REGISTRY_TAG_NONCE      0xF1u /* REQ-R-5 (gatt.md §5.1) */
#define NTL_REGISTRY_TAG_DATA       0xF2u
#define NTL_REGISTRY_TAG_ACK        0xF3u

/* The largest registry the core holds itself where a change is applied. Not a
 * protocol value: a build option. A signed change holds one or more entries
 * (DEF-R-5), so the buffer must also have room for the entries a change adds:
 * the growth of one change, its adds less its removes. */
#ifndef NTL_REGISTRY_MAX
#define NTL_REGISTRY_MAX            1024u
#endif

typedef struct {
	uint32_t device_id;
	uint8_t role;                 /* 0 wired, 1 battery */
	uint8_t public_key[NTL_REGISTRY_KEY_LEN];   /* compressed P-256 point */
	uint8_t service_uuid[NTL_REGISTRY_UUID_LEN]; /* RFC 4122 byte order */
	uint8_t broadcast_key[NTL_REGISTRY_BROADCAST_KEY_LEN]; /* wired only */
} ntl_registry_entry_t;

typedef struct {
	const uint8_t *file;   /* the caller's buffer (header + entries) */
	size_t len;
	uint16_t version;      /* registryVersion, DEF-R-3 */
	uint16_t entry_count;
} ntl_registry_t;

/* Length of an entry of this role: 54 battery, 70 wired, 0 for any other role. */
size_t ntl_registry_entry_len(uint8_t role);

/* Decode and validate a registry file. NTL_OK, NTL_ERR_PARAM, or
 * NTL_ERR_FORMAT for any violation of REQ-R-1 … REQ-R-6. On failure no output
 * is written. */
int ntl_registry_decode(const uint8_t *buf, size_t len, ntl_registry_t *out);

/* Encode a registry file (the inverse of decode). entries must be in strictly
 * ascending device-ID order. out_size is checked first (NTL_ERR_NO_SPACE). */
int ntl_registry_encode(const ntl_registry_entry_t *entries, uint16_t count,
			uint16_t version, uint8_t *out, size_t out_size);

/* The entry at `index` (0-based, in file order). */
int ntl_registry_entry_at(const ntl_registry_t *reg, uint16_t index,
			  ntl_registry_entry_t *out);

/* Decode one entry from the start of buf (DEF-R-2, the body of a signed
 * change, REQ-R-15): *used receives 54 or 70. Validation of REQ-R-15 as for a
 * file's entries (REQ-R-2 is the caller's: order). */
int ntl_registry_entry_decode(const uint8_t *buf, size_t len, size_t *used,
			      ntl_registry_entry_t *out);
/* Encode one entry: out_size >= 54 or 70. *used receives the length. */
int ntl_registry_entry_encode(const ntl_registry_entry_t *entry, uint8_t *out,
			      size_t out_size, size_t *used);

/* REQ-R-7: lookup by device ID and the role the caller needs. NTL_OK, or
 * NTL_ERR_NOT_FOUND when the ID is absent or has the other role. */
int ntl_registry_lookup(const ntl_registry_t *reg, uint32_t device_id,
			uint8_t role, ntl_registry_entry_t *out);

/* REQ-R-6: the validated public key of an entry as the 65-octet uncompressed
 * point 0x04 || X || Y (the form ntl_ecdh_shared_secret takes). */
int ntl_registry_public_key(const ntl_registry_entry_t *entry,
			    uint8_t out[NTL_P256_UNCOMPRESSED_LEN]);

/* REQ-R-8: serial-number comparison over 16 bits (RFC 1982 §3.2); true iff a
 * is strictly newer than b. The difference 2^15 is "not newer", and equality
 * is not newer. */
bool ntl_registry_is_newer(uint16_t a, uint16_t b);

/* ======================================================================== */
/* Signed registry changes (registry.md §4.6, DEF-R-5, DEF-R-6, REQ-R-15 …    */
/* REQ-R-22)                                                                 */
/* ======================================================================== */

/* One signed change of a list (DEF-R-5; spec 1.0.0, one version holds several
 * devices):
 *   u16le(from) || u16le(to) || u16le(k) || entry(1) || ... || entry(k) ||
 *   signature(64)
 * An entry is u8(operation) || body: the 54 or 70 octets of a registry entry
 * for an add or a replace, u32be(deviceId) (4 octets) for a remove. k is at
 * least 1 and the entries are in strictly ascending device-ID order
 * (REQ-R-15). The `change` of DEF-R-5 — the octets the signature covers with
 * the two versions — is u16le(k) || entry(1) || ... || entry(k). */
typedef struct {
	uint16_t from_version;
	uint16_t to_version;
	uint16_t count;            /* k: the number of entries, at least 1 */
	const uint8_t *change;     /* the count and the entries (offset 4) */
	size_t change_len;         /* 2 + S */
	const uint8_t *entries;    /* entry(1) ... entry(k) (offset 6) */
	size_t entries_len;        /* S */
	const uint8_t *signature;  /* 64 octets r || s */
	const uint8_t *raw;        /* the first octet of the change in the list */
	size_t raw_len;            /* 6 + S + 64 */
} ntl_change_t;

/* Walks the k entries of a change (REQ-R-15). */
typedef struct {
	const uint8_t *p;  /* the next entry */
	size_t left;       /* the octets left of the entries */
	uint16_t index;    /* the entry the next call returns */
} ntl_change_iter_t;

void ntl_change_iter_init(const ntl_change_t *ch, ntl_change_iter_t *it);

/* The next entry of the change: its operation (0x01 add, 0x02 replace, 0x03
 * remove), its body (a registry entry of 54 or 70 octets, or the 4 octets
 * u32be(device ID) of a remove), the body length and the device ID the entry
 * names. NTL_ERR_NOT_FOUND after the last entry. */
int ntl_change_iter_next(ntl_change_iter_t *it, uint8_t *operation,
			 const uint8_t **body, size_t *body_len,
			 uint32_t *device_id);

/* Parse one signed change at the start of buf: the structure of DEF-R-5 — the
 * count k at least 1, each operation with the body length its operation and
 * role octet give, the entries in strictly ascending device-ID order, then 64
 * octets of signature. NTL_OK, NTL_ERR_LENGTH when fewer octets are present
 * than the change needs, NTL_ERR_FORMAT for an unknown operation, an unknown
 * role octet, a count of 0 or entries that are not in strictly ascending
 * device-ID order. The change's own length is *out.raw_len: 6 + S + 64. */
int ntl_change_parse(const uint8_t *buf, size_t len, ntl_change_t *out);

/* The signed input of REQ-C-13 / REQ-R-16 as octets:
 *   "NTL-v1 registry" || u16le(from) || u16le(to) || u16le(k) || entry(1) || ...
 * `21 + S` octets (76, 92 and 26 for a change of one entry that adds a battery
 * device, one that adds a wired device and a remove). Returns the length,
 * NTL_ERR_NO_SPACE when cap is too small. The signed input can be as long as a
 * whole payload: ntl_change_verify() does not use this function, it hashes the
 * input in parts. */
int ntl_change_sig_input(const ntl_change_t *ch, uint8_t *out, size_t cap);

/* REQ-R-16: to = from + 1, and the ECDSA P-256 / SHA-256 signature over the
 * signed input verified with the platform's public key (33-octet compressed
 * point). The signed input is hashed in parts — the label, the two versions,
 * the count and the entries — and no buffer holds it (the entries can be as
 * long as a whole payload). NTL_OK, NTL_OUTCOME_BAD_STATE (versions not n,
 * n + 1) or NTL_OUTCOME_BAD_TAG (the signature does not verify). */
int ntl_change_verify(const uint8_t platform_pub33[NTL_REGISTRY_KEY_LEN],
		      const ntl_change_t *ch);

/* The commit of a registry file in one atomic write (REQ-R-18): `file` is a
 * valid registry file, `version` the version in its header. True when the file
 * is durable on return. The store of ntl_store.h carries the same operation.
 *
 * `change` / `change_len` are the signed change that has just been applied
 * (DEF-R-5, its raw octets, REQ-R-19): a wired device keeps it before it
 * commits the file, so that the registry is never at version n + 1 without
 * the kept change n to n + 1. The callback may ignore
 * them (the battery device keeps nothing). */
typedef bool (*ntl_registry_commit_fn)(void *ctx, const uint8_t *file,
				       size_t len, uint16_t version,
				       const uint8_t *change, size_t change_len);

/* The file the store holds, read back into buf (the store's registry_get).
 * It is how a change the store refuses is undone: the store still
 * holds the registry of version n — REQ-R-18 makes it the old file or the new
 * one, never a mixture — and the holder copies it back octet for octet, so
 * that no second copy of the registry is kept in RAM or in flash. NULL: the
 * holder has no way to undo a refused commit (see ntl_registry_holder_apply). */
typedef bool (*ntl_registry_reload_fn)(void *ctx, uint8_t *buf, size_t cap,
				       size_t *len);

/* A registry held in the caller's mutable buffer: the file, its capacity and
 * its decoded view. The buffer must have room for the entries a change adds:
 * the registry file plus the growth of the largest change applied (a
 * change holds one or more entries, DEF-R-5). */
typedef struct {
	uint8_t *buf;
	size_t cap;
	size_t len;
	ntl_registry_t view;
} ntl_registry_holder_t;

/* Copy `file` into buf, decode it. NTL_ERR_NO_SPACE when cap < len. */
int ntl_registry_holder_init(ntl_registry_holder_t *h, uint8_t *buf, size_t cap,
			     const uint8_t *file, size_t len);

/* The checks 1, 2 and 3 of REQ-R-17 on the holder's own version, for every
 * entry of the change before anything is changed (all or nothing): the from
 * version equals the holder's version; to = from + 1; the signature verifies
 * (REQ-R-16); every entry is a valid registry entry (REQ-R-15: device ID not
 * 0, role 0 or 1, a key that decompresses, the 16-octet record of a battery
 * entry all zero) and the operation is possible on the registry of version n
 * (add: no entry of that device ID; replace, remove: an entry of it).
 *
 * The keys of the entries the registry already holds are not checked again
 * (about 10 ms per entry): only the key of an entry the change adds or
 * replaces. NTL_OK, NTL_OUTCOME_BAD_STATE (the version, to != from + 1, an
 * operation that is not possible), NTL_OUTCOME_BAD_TAG (the signature),
 * NTL_ERR_FORMAT (an entry of the change is not a valid registry entry). */
int ntl_registry_check_change(const ntl_registry_holder_t *h,
			      const uint8_t platform_pub33[NTL_REGISTRY_KEY_LEN],
			      const ntl_change_t *ch);

/* REQ-R-17 step 4 and REQ-R-18: apply the change to the holder's buffer, its
 * file's version becomes n + 1, and commit the new file in one atomic write
 * through `commit`. When the commit is refused the registry is octet for octet
 * the old one: the holder reads the file the store still holds back through
 * `reload` (REQ-R-18: the store holds the old file or the new one, never a
 * mixture) and decodes it, so nothing of the change stays. A refused commit is
 * NTL_OUTCOME_BAD_STATE; a `reload` that is NULL or fails leaves no registry to
 * serve and the holder unusable (REQ-R-1). The checks of
 * ntl_registry_check_change() MUST have returned NTL_OK. NTL_OK on success. */
int ntl_registry_holder_apply(ntl_registry_holder_t *h,
			      const ntl_change_t *ch,
			      ntl_registry_commit_fn commit,
			      ntl_registry_reload_fn reload, void *ctx);

/* REQ-R-17: apply a list of signed changes (DEF-R-6) one after the other from
 * the holder's own version, stopping at the first failure and keeping the
 * changes already applied. NTL_OK when the whole list was applied; otherwise
 * the outcome of the first change that failed (NTL_OUTCOME_BAD_TAG: a
 * signature; NTL_OUTCOME_BAD_STATE: the versions, a count or entries that are
 * not a change, an operation that is not possible, the store). A list whose
 * first change fails changes nothing. *applied (may be NULL) receives the
 * number of changes applied, *list_used the octets of the list consumed. */
int ntl_registry_apply_list(ntl_registry_holder_t *h,
			    const uint8_t platform_pub33[NTL_REGISTRY_KEY_LEN],
			    const uint8_t *list, size_t list_len,
			    ntl_registry_commit_fn commit,
			    ntl_registry_reload_fn reload, void *ctx,
			    size_t *applied, size_t *list_used);

/* REQ-R-20, REQ-R-21: the list of the changes `list` that follow
 * from_version, oldest first, as many whole changes as fit in max_octets, and
 * no later than to_version. The list is scanned for the change whose from
 * version is from_version and followed by its to = from + 1 chain; *out points
 * into `list` and *out_len is the octets of the whole changes selected (0 when
 * no change follows from_version or the first would not fit). A change is
 * never split across two payloads. */
int ntl_changes_select(const uint8_t *list, size_t list_len,
		       uint16_t from_version, uint16_t to_version,
		       size_t max_octets, const uint8_t **out, size_t *out_len);

#endif /* NTL_REGISTRY_H */
