/* NTL firmware — the persistent store of the protocol core on the Zephyr
 * settings subsystem with the NVS backend (app_store.h; spec 1.0.0).
 *
 * The values and the keys are those of app_store.h. The rules are the same on
 * both platforms (main/app_store.c of esp):
 *
 *  - every value the store writes carries a CRC-32 over its own octets; a
 *    value that does not read back with its length, or whose CRC does not
 *    match, is not a value: the store reports "no valid file" / "no key" /
 *    "no changes" and never uses it;
 *  - every value has two places (two slots, two copies, two regions) and a
 *    write goes to the place that is NOT the one being served, so the old
 *    value survives a loss of power at any moment of the write (REQ-R-18).
 *    After the load the newer of the two places is served (the registry
 *    version by REQ-R-8; the sequence number of a key or of the changes); a
 *    place without a valid value is skipped;
 *  - the registry file is never split: a slot is the 8-octet header and the
 *    whole file in one settings value, written with one settings_save_one(),
 *    which returns after the NVS write ("durable when it returns");
 *  - the kept signed changes (a list of changes, DEF-R-6, REQ-R-20) may be
 *    longer than one settings value: the list is cut into chunks of
 *    APP_STORE_CHUNK octets, one value each, written BEFORE the header that
 *    makes them the list. A header whose chunks do not match its CRC is not
 *    used; when no header is usable the store has no changes;
 *  - a change is kept once: a change whose from-version is already in the
 *    kept list (or earlier in the list being appended) is not kept again;
 *  - a full store answers false and leaves what was there readable; nothing
 *    is deleted to make room.
 */

#include "app_store.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>

#include "ntl/ntl_bytes.h"
#include "ntl/ntl_registry.h"

/* The largest registry file the store takes: the capacity of the buffer the
 * core holds the registry in (ntl_registry.h, NTL_REGISTRY_MAX), which is the
 * file plus the room the entries a signed change adds (a change holds
 * one or more entries, so the old "plus one entry" is not the room of a
 * change). A build option. */
#ifndef APP_STORE_REGISTRY_MAX
#define APP_STORE_REGISTRY_MAX NTL_REGISTRY_MAX
#endif
/* The kept signed changes: octets of one chunk and octets of the whole list.
 * Build options; the list is cut into APP_STORE_CHUNKS chunks per region. */
#ifndef APP_STORE_CHUNK
#define APP_STORE_CHUNK 256u
#endif
#ifndef APP_STORE_CHANGES_MAX
#define APP_STORE_CHANGES_MAX 2048u
#endif
#define APP_STORE_CHUNKS (APP_STORE_CHANGES_MAX / APP_STORE_CHUNK)

#define APP_STORE_KEY_MAX 40u /* "ntl/" + the longest name of the tree */
#define APP_STORE_RG_HDR 8u   /* length u16be, version u16be, CRC-32 u32be */
#define APP_STORE_PK_LEN 41u  /* sequence number u32be, CRC-32 u32be, key 33 */
#define APP_STORE_HD_LEN 12u  /* sequence number u32be, length, CRC-32 u32be */
#define APP_STORE_KEY_LEN 33u /* REQ-R-14: the compressed P-256 point */
/* changes accepted by one append: at least APP_STORE_CHANGES_MAX / 75 (the
 * smallest signed change, REQ-R-22: 2 + 2 + 2 + 1 + 4 + 64) = 27; 64 leaves
 * room. a change holds one or more entries (DEF-R-5); one change is
 * 6 + S + 64 octets and can be larger than APP_STORE_CHANGES_MAX, in which
 * case the store refuses it (a failed change, REQ-R-18). */
#define APP_STORE_NEW_MAX 64u

/* ---- CRC-32 (IEEE 802.3) -------------------------------------------------- */
static uint32_t crc32(uint32_t crc, const uint8_t *p, size_t n)
{
	crc = ~crc;
	while (n-- > 0u) {
		crc ^= *p++;
		for (int i = 0; i < 8; i++) {
			crc = (crc >> 1) ^
			      (0xedb88320u & (uint32_t)(-(int32_t)(crc & 1u)));
		}
	}
	return ~crc;
}

/* REQ-R-8: a is newer than b (serial-number arithmetic over 16 bits; equality
 * and the difference 2^15 are "not newer"). */
static bool ver_newer(uint16_t a, uint16_t b)
{
	uint16_t d = (uint16_t)(a - b);

	return d != 0u && d < 0x8000u;
}

/* The same for the 32-bit sequence numbers of the key and of the changes. */
static bool seq_newer(uint32_t a, uint32_t b)
{
	return (int32_t)(a - b) > 0;
}

/* ---- the state of the store (RAM) ----------------------------------------- */

/* the registry: two slots; rg[s] = the 8-octet header and the file */
static uint8_t rg[2][APP_STORE_RG_HDR + APP_STORE_REGISTRY_MAX];
static uint16_t rg_flen[2];
static uint16_t rg_ver[2];
static bool rg_ok[2];
static int rg_cur = -1; /* the slot served; -1: no valid file */

/* the platform key: two copies */
static uint8_t pk[2][APP_STORE_PK_LEN];
static uint32_t pk_seq[2];
static bool pk_ok[2];
static int pk_cur = -1;

/* the kept signed changes: two regions of chunks, two headers */
static uint8_t chg[2][APP_STORE_CHANGES_MAX];
static uint16_t chg_clen[2][APP_STORE_CHUNKS];
static uint32_t hd_seq[2];
static uint32_t hd_len[2];
static uint32_t hd_crc[2];
static bool hd_ok[2];
static int hd_region = -1; /* the region whose header has the higher sequence */
static int chg_cur = -1;   /* the region of the list served; -1: no list */
static size_t chg_len;     /* octets of the list served */
static uint32_t chg_crc;   /* its CRC-32 */

/* true once the settings subsystem started and the subtree was read */
static bool g_ready;

/* ---- the names of the values ---------------------------------------------- */

static int parse_id(const char *s, uint32_t *id)
{
	uint64_t v = 0;

	if (s == NULL || *s == '\0') {
		return -1;
	}
	for (; *s != '\0'; s++) {
		if (*s < '0' || *s > '9') {
			return -1;
		}
		v = v * 10u + (uint64_t)(*s - '0');
		if (v > UINT32_MAX) {
			return -1;
		}
	}
	*id = (uint32_t)v;
	return 0;
}

enum {
	APP_STORE_KIND_OTHER = 0,
	APP_STORE_KIND_RG,    /* rg0, rg1: a registry slot */
	APP_STORE_KIND_PK,    /* pk0, pk1: a copy of the platform key */
	APP_STORE_KIND_HD,    /* h0, h1: a header of the kept changes */
	APP_STORE_KIND_CHUNK, /* a<j>, b<j>: a chunk of the kept changes */
};

/* The kind of a name of the subtree "ntl" (relative): `a` is the slot/copy of
 * rg, pk and h, the region (0 = a, 1 = b) of a chunk; `b` the chunk index. */
static uint8_t entry_kind(const char *name, uint32_t *a, uint32_t *b)
{
	uint32_t id;

	*a = 0u;
	*b = 0u;
	if (name == NULL) {
		return APP_STORE_KIND_OTHER;
	}
	if (strncmp(name, "rg", 2) == 0 && parse_id(name + 2, &id) == 0 &&
	    id <= 1u) {
		*a = id;
		return APP_STORE_KIND_RG;
	}
	if (strncmp(name, "pk", 2) == 0 && parse_id(name + 2, &id) == 0 &&
	    id <= 1u) {
		*a = id;
		return APP_STORE_KIND_PK;
	}
	if (name[0] == 'h' && parse_id(name + 1, &id) == 0 && id <= 1u &&
	    name[2] == '\0') {
		*a = id;
		return APP_STORE_KIND_HD;
	}
	if ((name[0] == 'a' || name[0] == 'b') && parse_id(name + 1, &id) == 0 &&
	    id < APP_STORE_CHUNKS) {
		*a = (uint32_t)(name[0] == 'b');
		*b = id;
		return APP_STORE_KIND_CHUNK;
	}
	return APP_STORE_KIND_OTHER;
}

static int slot_name(uint8_t kind, uint32_t slot, char *name, size_t cap)
{
	const char *pre = (kind == APP_STORE_KIND_RG) ? "rg" :
			  (kind == APP_STORE_KIND_PK) ? "pk" : "h";
	int n = snprintf(name, cap, "ntl/%s%u", pre, (unsigned int)slot);

	return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

static int chunk_name(uint32_t region, uint32_t idx, char *name, size_t cap)
{
	int n = snprintf(name, cap, "ntl/%c%u", region != 0u ? 'b' : 'a',
			 (unsigned int)idx);

	return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* ---- the load: one entry of the subtree ----------------------------------- */

static void load_rg(uint32_t slot, size_t len, settings_read_cb read_cb,
		    void *cb_arg)
{
	uint16_t flen, ver;
	uint32_t crc;
	ssize_t rc;

	if (len < APP_STORE_RG_HDR + NTL_REGISTRY_HEADER_LEN ||
	    len > sizeof(rg[slot])) {
		return; /* not a registry slot of this store */
	}
	rc = read_cb(cb_arg, rg[slot], len);
	if (rc != (ssize_t)len) {
		return; /* unreadable: not a valid slot */
	}
	flen = ntl_get_u16be(rg[slot]);
	ver = ntl_get_u16be(rg[slot] + 2);
	crc = ntl_get_u32be(rg[slot] + 4);
	if ((size_t)flen != len - APP_STORE_RG_HDR ||
	    flen > APP_STORE_REGISTRY_MAX ||
	    crc32(0u, rg[slot] + APP_STORE_RG_HDR, flen) != crc ||
	    memcmp(rg[slot] + APP_STORE_RG_HDR, "NTLR", 4) != 0 ||
	    rg[slot][APP_STORE_RG_HDR + 4] != NTL_REGISTRY_FORMAT_VERSION ||
	    ntl_get_u16be(rg[slot] + APP_STORE_RG_HDR + 6) != ver) {
		return;
	}
	rg_flen[slot] = flen;
	rg_ver[slot] = ver;
	rg_ok[slot] = true;
}

static void load_pk(uint32_t copy, size_t len, settings_read_cb read_cb,
		    void *cb_arg)
{
	ssize_t rc;

	if (len != APP_STORE_PK_LEN) {
		return;
	}
	rc = read_cb(cb_arg, pk[copy], len);
	if (rc != (ssize_t)len) {
		return;
	}
	if (crc32(0u, pk[copy] + 8, APP_STORE_KEY_LEN) !=
	    ntl_get_u32be(pk[copy] + 4)) {
		return;
	}
	pk_seq[copy] = ntl_get_u32be(pk[copy]);
	pk_ok[copy] = true;
}

static void load_hd(uint32_t region, size_t len, settings_read_cb read_cb,
		    void *cb_arg)
{
	uint8_t buf[APP_STORE_HD_LEN];
	uint32_t l;
	ssize_t rc;

	if (len != APP_STORE_HD_LEN) {
		return;
	}
	rc = read_cb(cb_arg, buf, sizeof(buf));
	if (rc != (ssize_t)sizeof(buf)) {
		return;
	}
	l = ntl_get_u32be(buf + 4);
	if (l > APP_STORE_CHANGES_MAX) {
		return;
	}
	hd_seq[region] = ntl_get_u32be(buf);
	hd_len[region] = l;
	hd_crc[region] = ntl_get_u32be(buf + 8);
	hd_ok[region] = true;
}

static void load_chunk(uint32_t region, uint32_t idx, size_t len,
		       settings_read_cb read_cb, void *cb_arg)
{
	ssize_t rc;

	if (len == 0u || len > APP_STORE_CHUNK) {
		return;
	}
	rc = read_cb(cb_arg, chg[region] + (size_t)idx * APP_STORE_CHUNK, len);
	if (rc != (ssize_t)len) {
		return;
	}
	chg_clen[region][idx] = (uint16_t)len;
}

/* The settings handler of the subtree "ntl" (the name is relative to "ntl").
 * Nothing is refused with an error: the settings subsystem throws the error
 * away (settings.c:226-233 in NCS v3.4.3) and this store uses only what reads
 * back sound. */
static int ntl_settings_set(const char *name, size_t len,
			    settings_read_cb read_cb, void *cb_arg)
{
	uint32_t a = 0, b = 0;

	switch (entry_kind(name, &a, &b)) {
	case APP_STORE_KIND_RG:
		load_rg(a, len, read_cb, cb_arg);
		break;
	case APP_STORE_KIND_PK:
		load_pk(a, len, read_cb, cb_arg);
		break;
	case APP_STORE_KIND_HD:
		load_hd(a, len, read_cb, cb_arg);
		break;
	case APP_STORE_KIND_CHUNK:
		load_chunk(a, b, len, read_cb, cb_arg);
		break;
	default:
		break; /* not ours: left alone */
	}
	return 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(ntl_app, "ntl", NULL, ntl_settings_set, NULL,
			       NULL);

/* ---- the resolution after the load ---------------------------------------- */

static void resolve_registry(void)
{
	rg_cur = -1;
	if (rg_ok[0] && rg_ok[1]) {
		/* REQ-R-8: the newer version. An equal version or the
		 * difference 2^15 (which this store cannot produce: the slots
		 * differ by one version) take slot 0. */
		rg_cur = ver_newer(rg_ver[1], rg_ver[0]) ? 1 : 0;
	} else if (rg_ok[0]) {
		rg_cur = 0;
	} else if (rg_ok[1]) {
		rg_cur = 1;
	}
}

static void resolve_key(void)
{
	pk_cur = -1;
	if (pk_ok[0] && pk_ok[1]) {
		pk_cur = seq_newer(pk_seq[1], pk_seq[0]) ? 1 : 0;
	} else if (pk_ok[0]) {
		pk_cur = 0;
	} else if (pk_ok[1]) {
		pk_cur = 1;
	}
}

/* True when the chunks of a region read back as the list its header describes:
 * the first chunks of APP_STORE_CHUNK octets, the last one the rest, and the
 * CRC-32 over the whole list. */
static bool list_ok(uint32_t region)
{
	uint32_t len = hd_len[region];
	uint32_t n, j;

	if (len == 0u) {
		return true;
	}
	n = (len + APP_STORE_CHUNK - 1u) / APP_STORE_CHUNK;
	if (n > APP_STORE_CHUNKS) {
		return false;
	}
	for (j = 0; j < n; j++) {
		uint32_t want = (j + 1u < n) ? APP_STORE_CHUNK
					     : len - j * APP_STORE_CHUNK;

		if (chg_clen[region][j] != want) {
			return false;
		}
	}
	return crc32(0u, chg[region], len) == hd_crc[region];
}

static void resolve_changes(void)
{
	int r;

	hd_region = -1;
	for (r = 0; r < 2; r++) {
		if (!hd_ok[r]) {
			continue;
		}
		if (hd_region < 0 || seq_newer(hd_seq[r], hd_seq[hd_region])) {
			hd_region = r;
		}
	}
	chg_cur = -1;
	chg_len = 0;
	chg_crc = 0;
	if (hd_region < 0) {
		return;
	}
	/* the header with the higher sequence first: the last append that wrote
	 * its header completely; the other region is the list before it */
	for (int i = 0; i < 2; i++) {
		r = (i == 0) ? hd_region : 1 - hd_region;
		if (hd_ok[r] && list_ok((uint32_t)r)) {
			chg_cur = r;
			chg_len = hd_len[r];
			chg_crc = hd_crc[r];
			return;
		}
	}
}

/* ---- the operations of ntl_store.h ---------------------------------------- */

static bool store_registry_get(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
	(void)ctx;
	if (buf == NULL || len == NULL) {
		return false;
	}
	*len = 0u;
	if (!g_ready || rg_cur < 0) {
		return false; /* no valid file: an empty or a damaged store */
	}
	if (rg_flen[rg_cur] > cap) {
		printk("NTL STORE: the stored registry file (%u octets) does not fit the buffer (%u octets)\r\n",
		       (unsigned int)rg_flen[rg_cur], (unsigned int)cap);
		return false;
	}
	memcpy(buf, rg[rg_cur] + APP_STORE_RG_HDR, rg_flen[rg_cur]);
	*len = rg_flen[rg_cur];
	return true;
}

static bool store_registry_commit(void *ctx, const uint8_t *file, size_t len,
				  uint16_t version)
{
	char name[APP_STORE_KEY_MAX];
	uint32_t target;
	int rc;

	(void)ctx;
	if (!g_ready || file == NULL || len < NTL_REGISTRY_HEADER_LEN ||
	    len > APP_STORE_REGISTRY_MAX) {
		return false; /* too large for the store: a full store */
	}
	if (memcmp(file, "NTLR", 4) != 0 ||
	    file[4] != NTL_REGISTRY_FORMAT_VERSION ||
	    ntl_get_u16be(file + 6) != version) {
		printk("NTL STORE: a registry commit refused: the file is not a registry file of that version\r\n");
		return false;
	}
	/* the slot that is not served: the file of version n stays readable
	 * through a loss of power at any moment of the write (REQ-R-18) */
	target = (rg_cur == 0) ? 1u : 0u;
	ntl_put_u16be(rg[target], (uint16_t)len);
	ntl_put_u16be(rg[target] + 2, version);
	ntl_put_u32be(rg[target] + 4, crc32(0u, file, len));
	memcpy(rg[target] + APP_STORE_RG_HDR, file, len);
	if (slot_name(APP_STORE_KIND_RG, target, name, sizeof(name)) != 0) {
		return false;
	}
	rc = settings_save_one(name, rg[target], APP_STORE_RG_HDR + len);
	if (rc != 0) {
		printk("NTL STORE: %s could not be saved (%d)\r\n", name, rc);
		return false;
	}
	rg_flen[target] = (uint16_t)len;
	rg_ver[target] = version;
	rg_ok[target] = true;
	resolve_registry();
	return true;
}

static const uint8_t *store_changes_get(void *ctx, size_t *len)
{
	(void)ctx;
	if (len == NULL) {
		return NULL;
	}
	if (!g_ready || chg_cur < 0) {
		*len = 0u;
		return NULL;
	}
	*len = chg_len;
	return chg[chg_cur];
}

/* The octets of one signed change (DEF-R-5; u16le(from) || u16le(to)
 * || u16le(k) || entry(1) || ... || entry(k) || signature(64)) at p, or 0 when
 * the octets are not a change: the count k at least 1, each entry one
 * operation with the body its operation and role octet give (4 for a remove,
 * 54 or 70 for an add or a replace, REQ-R-15), then the 64-octet signature
 * (REQ-R-22: 6 + S + 64 octets). */
static size_t change_len(const uint8_t *p, size_t avail)
{
	size_t off = 6u;
	uint16_t k;

	if (avail < 6u + NTL_SIG_LEN) {
		return 0u;
	}
	k = ntl_get_u16le(p + 4);
	if (k == 0u) {
		return 0u;
	}
	for (uint16_t i = 0; i < k; i++) {
		size_t body;
		size_t l;

		if (off >= avail) {
			return 0u;
		}
		if (p[off] == 0x03u) { /* remove: u32be(device ID) */
			body = 4u;
		} else if (p[off] == 0x01u || p[off] == 0x02u) {
			if (avail - off < 6u) {
				return 0u;
			}
			if (p[off + 5] == NTL_REGISTRY_ROLE_WIRED) {
				body = NTL_REGISTRY_ENTRY_WIRED_LEN;
			} else if (p[off + 5] == NTL_REGISTRY_ROLE_BATTERY) {
				body = NTL_REGISTRY_ENTRY_BATTERY_LEN;
			} else {
				return 0u;
			}
		} else {
			return 0u;
		}
		l = 1u + body;
		if (avail - off < l) {
			return 0u;
		}
		off += l;
	}
	if (avail - off < NTL_SIG_LEN) {
		return 0u;
	}
	return off + NTL_SIG_LEN;
}

/* True when the kept list already holds a change from `from` (DEF-R-5: the
 * from-version is octet 0 and 1 of the change, little-endian). */
static bool kept_has_from(uint16_t from)
{
	size_t p = 0u;

	if (chg_cur < 0) {
		return false;
	}
	while (p < chg_len) {
		size_t clen = change_len(chg[chg_cur] + p, chg_len - p);

		if (clen == 0u) {
			return false; /* cannot happen: the list read sound */
		}
		if (ntl_get_u16le(chg[chg_cur] + p) == from) {
			return true;
		}
		p += clen;
	}
	return false;
}

static bool store_changes_append(void *ctx, const uint8_t *list, size_t len)
{
	uint16_t fresh[APP_STORE_NEW_MAX];
	uint16_t acc[APP_STORE_NEW_MAX];
	size_t nfresh = 0u, nacc = 0u;
	size_t total, at, q;
	uint32_t crc, seq, target, nch;
	char name[APP_STORE_KEY_MAX];
	int rc;

	(void)ctx;
	if (!g_ready || list == NULL) {
		return false;
	}
	if (len == 0u) {
		return true;
	}
	/* pass 1: the changes the kept list does not hold, their total octets
	 * and the CRC of the new list */
	total = chg_len;
	crc = (chg_cur < 0) ? 0u : chg_crc;
	q = 0u;
	while (q < len) {
		size_t clen = change_len(list + q, len - q);
		uint16_t from;
		bool seen = false;

		if (clen == 0u) {
			printk("NTL STORE: an append refused: not a list of signed changes\r\n");
			return false;
		}
		from = ntl_get_u16le(list + q);
		if (kept_has_from(from)) {
			seen = true;
		}
		for (size_t i = 0u; i < nfresh && !seen; i++) {
			seen = fresh[i] == from;
		}
		if (!seen) {
			if (nfresh >= APP_STORE_NEW_MAX) {
				return false;
			}
			fresh[nfresh++] = from;
			total += clen;
			if (total > APP_STORE_CHANGES_MAX) {
				return false; /* a full store */
			}
			crc = crc32(crc, list + q, clen);
		}
		q += clen;
	}
	if (nfresh == 0u) {
		return true; /* every change is kept already */
	}
	nch = ((uint32_t)total + APP_STORE_CHUNK - 1u) / APP_STORE_CHUNK;
	if (nch > APP_STORE_CHUNKS) {
		return false;
	}

	/* the region that is not served (and, when no list is served, not the
	 * one with the newest header) */
	if (chg_cur == 0) {
		target = 1u;
	} else if (chg_cur == 1) {
		target = 0u;
	} else {
		target = (hd_region == 0) ? 1u : 0u;
	}
	if (chg_cur >= 0 && chg_len > 0u) {
		memcpy(chg[target], chg[chg_cur], chg_len);
	}
	/* pass 2: the new list = the kept one and the fresh changes */
	at = chg_len;
	q = 0u;
	while (q < len) {
		size_t clen = change_len(list + q, len - q);
		uint16_t from = ntl_get_u16le(list + q);
		bool seen = kept_has_from(from);

		for (size_t i = 0u; i < nacc && !seen; i++) {
			seen = acc[i] == from;
		}
		if (!seen) {
			acc[nacc++] = from;
			memcpy(chg[target] + at, list + q, clen);
			at += clen;
		}
		q += clen;
	}

	/* the chunks first, the header last (REQ-R-18): a loss of power before
	 * the header leaves the old list */
	for (uint32_t j = 0; j < nch; j++) {
		size_t off = (size_t)j * APP_STORE_CHUNK;
		size_t n = total - off;

		if (n > APP_STORE_CHUNK) {
			n = APP_STORE_CHUNK;
		}
		if (chunk_name(target, j, name, sizeof(name)) != 0) {
			return false;
		}
		rc = settings_save_one(name, chg[target] + off, n);
		if (rc != 0) {
			printk("NTL STORE: %s could not be saved (%d)\r\n", name,
			       rc);
			return false;
		}
	}
	seq = (hd_region < 0) ? 1u : hd_seq[hd_region] + 1u;
	{
		uint8_t hdr[APP_STORE_HD_LEN];

		ntl_put_u32be(hdr, seq);
		ntl_put_u32be(hdr + 4, (uint32_t)total);
		ntl_put_u32be(hdr + 8, crc);
		if (slot_name(APP_STORE_KIND_HD, target, name, sizeof(name)) !=
		    0) {
			return false;
		}
		rc = settings_save_one(name, hdr, sizeof(hdr));
		if (rc != 0) {
			printk("NTL STORE: %s could not be saved (%d)\r\n", name,
			       rc);
			return false;
		}
	}
	hd_seq[target] = seq;
	hd_len[target] = (uint32_t)total;
	hd_crc[target] = crc;
	hd_ok[target] = true;
	hd_region = (int)target;
	chg_cur = (int)target;
	chg_len = total;
	chg_crc = crc;
	return true;
}

static bool store_platform_key_get(void *ctx, uint8_t out[33])
{
	(void)ctx;
	if (out == NULL || !g_ready || pk_cur < 0) {
		return false;
	}
	memcpy(out, pk[pk_cur] + 8, APP_STORE_KEY_LEN);
	return true;
}

static bool store_platform_key_put(void *ctx, const uint8_t key[33])
{
	char name[APP_STORE_KEY_MAX];
	uint32_t target, seq;
	int rc;

	(void)ctx;
	if (key == NULL || !g_ready) {
		return false;
	}
	/* the copy that is not read: the key of before stays readable through
	 * a loss of power at any moment of the write */
	target = (pk_cur == 0) ? 1u : 0u;
	seq = (pk_cur < 0) ? 1u : pk_seq[pk_cur] + 1u;
	ntl_put_u32be(pk[target], seq);
	ntl_put_u32be(pk[target] + 4, crc32(0u, key, APP_STORE_KEY_LEN));
	memcpy(pk[target] + 8, key, APP_STORE_KEY_LEN);
	if (slot_name(APP_STORE_KIND_PK, target, name, sizeof(name)) != 0) {
		return false;
	}
	rc = settings_save_one(name, pk[target], APP_STORE_PK_LEN);
	if (rc != 0) {
		printk("NTL STORE: %s could not be saved (%d)\r\n", name, rc);
		return false;
	}
	pk_seq[target] = seq;
	pk_ok[target] = true;
	resolve_key();
	return true;
}

static const ntl_store_t g_store = {
	.registry_get = store_registry_get,
	.registry_commit = store_registry_commit,
	.changes_get = store_changes_get,
	.changes_append = store_changes_append,
	.platform_key_get = store_platform_key_get,
	.platform_key_put = store_platform_key_put,
	.ctx = NULL,
};

const ntl_store_t *app_store(void)
{
	return &g_store;
}

int app_store_init(void)
{
	int rc;

	memset(rg, 0, sizeof(rg));
	memset(rg_flen, 0, sizeof(rg_flen));
	memset(rg_ver, 0, sizeof(rg_ver));
	memset(rg_ok, 0, sizeof(rg_ok));
	rg_cur = -1;
	memset(pk, 0, sizeof(pk));
	memset(pk_seq, 0, sizeof(pk_seq));
	memset(pk_ok, 0, sizeof(pk_ok));
	pk_cur = -1;
	memset(chg, 0, sizeof(chg));
	memset(chg_clen, 0, sizeof(chg_clen));
	memset(hd_seq, 0, sizeof(hd_seq));
	memset(hd_len, 0, sizeof(hd_len));
	memset(hd_crc, 0, sizeof(hd_crc));
	memset(hd_ok, 0, sizeof(hd_ok));
	hd_region = -1;
	chg_cur = -1;
	chg_len = 0;
	chg_crc = 0;
	g_ready = false;

	rc = settings_subsys_init();
	if (rc != 0) {
		printk("NTL STORE: settings init failed (%d); there is no store\r\n",
		       rc);
		return rc;
	}
	rc = settings_load_subtree("ntl");
	if (rc != 0) {
		printk("NTL STORE: settings load failed (%d); there is no store\r\n",
		       rc);
		return rc;
	}
	resolve_registry();
	resolve_key();
	resolve_changes();
	g_ready = true;
	return 0;
}
