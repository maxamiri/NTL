/* NTL firmware, ESP32-C6 — the persistent store in NVS (app_store.h).
 *
 * The values and the keys are those of app_store.h. The rules are the same as
 * on the Nordic board (nordic/src/app_store.c):
 *
 *  - every value the store writes carries a CRC-32 over its own octets; a
 *    value that does not read back with its length, or whose CRC does not
 *    match, is not a value: the store reports "no valid file" / "no key" /
 *    "no changes" and never uses it;
 *  - every value has two places (two slots, two copies, two regions) and a
 *    write goes to the place that is NOT the one being served, so the old
 *    value survives a loss of power at any moment of the write (REQ-R-18);
 *    after the load the newer of the two is served (the registry version by
 *    REQ-R-8, the sequence number of a key or of the changes);
 *  - the kept signed changes may be longer than one NVS value: the list is cut
 *    into chunks of APP_STORE_CHUNK octets, one value each, written BEFORE the
 *    header that makes them the list;
 *  - a signed change is kept once: a change whose from-version is already in
 *    the kept list (or earlier in the list being appended) is not kept again;
 *  - a full store answers false and leaves what was there readable.
 *
 * The partition scan before nvs_flash_init() stays: a partition that
 * NVS would "repair" by erasing a page it cannot read is a partition the store
 * cannot show was never written. Nothing found in the namespace "ntl" stops
 * the device (a damaged registry is "no valid file"). A state that a loss of
 * power leaves is accepted: an item whose header is sound but one of whose
 * data entries is not WRITTEN (NVS erases that item alone at the load), and a
 * FREEING page that is a move in progress. Only a damaged page header, a
 * damaged item header (no loss of power leaves one: the entry is written
 * before its state bits, nvs_page.cpp:104-114) or a FREEING page whose move
 * would lose the last page stops the device.
 */
#include "app_store.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "esp_err.h"
#include "esp_partition.h"
#include "esp_rom_crc.h"
#include "nvs.h"
#include "nvs_flash.h"

#include "ntl/ntl_bytes.h"
#include "ntl/ntl_registry.h"

/* The largest registry file the store takes (ntl_registry.h; a build option). */
#ifndef APP_STORE_REGISTRY_MAX
#define APP_STORE_REGISTRY_MAX NTL_REGISTRY_MAX
#endif
/* The kept signed changes: octets of one chunk and octets of the whole list. */
#ifndef APP_STORE_CHUNK
#define APP_STORE_CHUNK 256u
#endif
#ifndef APP_STORE_CHANGES_MAX
#define APP_STORE_CHANGES_MAX 2048u
#endif
#define APP_STORE_CHUNKS (APP_STORE_CHANGES_MAX / APP_STORE_CHUNK)

#define APP_STORE_KEY_MAX 16u /* an NVS key is at most 15 characters */
#define APP_STORE_NAMESPACE "ntl"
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

/* The NVS page layout (components/nvs_flash/src/nvs_page.cpp, nvs_constants.h):
 * a 32-octet header, the entry table (32 octets, 2 bits an entry, 126
 * entries), then the entries of 32 octets. */
#define APP_STORE_PAGE_SIZE 4096u
#define APP_STORE_PAGE_HDR 32u
#define APP_STORE_ENTRY_TABLE 32u
#define APP_STORE_ENTRY_DATA 64u
#define APP_STORE_ENTRY_SIZE 32u
#define APP_STORE_ENTRIES 126u
#define APP_STORE_ENTRY_WRITTEN 2u /* NVS_CONST_ENTRY_STATE_WRITTEN 0b10 */
#define APP_STORE_ENTRY_EMPTY 3u   /* NVS_CONST_ENTRY_STATE_EMPTY 0b11 */
#define APP_STORE_PAGE_STATE_ACTIVE 0xfffffffeu
#define APP_STORE_PAGE_STATE_FULL 0xfffffffcu
#define APP_STORE_PAGE_STATE_FREEING 0xfffffff8u

/* ---- CRC-32 (IEEE 802.3, as esp_rom_crc32_le) ----------------------------- */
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

/* REQ-R-8: a is newer than b */
static bool ver_newer(uint16_t a, uint16_t b)
{
	uint16_t d = (uint16_t)(a - b);

	return d != 0u && d < 0x8000u;
}

/* the 32-bit sequence number of a key or of the changes */
static bool seq_newer(uint32_t a, uint32_t b)
{
	return (int32_t)(a - b) > 0;
}

/* ---- the state of the store (RAM) ----------------------------------------- */

static uint8_t rg[2][APP_STORE_RG_HDR + APP_STORE_REGISTRY_MAX];
static uint16_t rg_flen[2];
static uint16_t rg_ver[2];
static bool rg_ok[2];
static int rg_cur = -1;

static uint8_t pk[2][APP_STORE_PK_LEN];
static uint32_t pk_seq[2];
static bool pk_ok[2];
static int pk_cur = -1;

static uint8_t chg[2][APP_STORE_CHANGES_MAX];
static uint16_t chg_clen[2][APP_STORE_CHUNKS];
static uint32_t hd_seq[2];
static uint32_t hd_len[2];
static uint32_t hd_crc[2];
static bool hd_ok[2];
static int hd_region = -1;
static int chg_cur = -1;
static size_t chg_len;
static uint32_t chg_crc;


static nvs_handle_t g_nvs;
static bool g_failed;
static bool g_ready;

/* ---- the names ------------------------------------------------------------ */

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
	APP_STORE_KIND_RG,
	APP_STORE_KIND_PK,
	APP_STORE_KIND_HD,
	APP_STORE_KIND_CHUNK,
};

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

static const char *slot_key(uint8_t kind, uint32_t slot, char *name, size_t cap)
{
	const char *pre = (kind == APP_STORE_KIND_RG) ? "rg" :
			  (kind == APP_STORE_KIND_PK) ? "pk" : "h";

	snprintf(name, cap, "%s%u", pre, (unsigned int)slot);
	return name;
}

/* ---- the NVS partition before nvs_flash_init() ----------------------------- */

static uint32_t rd32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* 1 = every octet of the range is 0xff (the erase value), 0 = not, -1 = read
 * error. */
static int range_blank(const esp_partition_t *part, size_t off, size_t len)
{
	uint8_t buf[64];

	while (len > 0u) {
		size_t n = len < sizeof(buf) ? len : sizeof(buf);

		if (esp_partition_read_raw(part, off, buf, n) != ESP_OK) {
			return -1;
		}
		for (size_t i = 0; i < n; i++) {
			if (buf[i] != 0xffu) {
				return 0;
			}
		}
		off += n;
		len -= n;
	}
	return 1;
}

/*
 * The header check NVS makes of an item (nvs_types.cpp:46-155): the CRC-32
 * over namespace index, datatype, span, chunk index, key and data, the
 * datatype known and the span right for it. A live (WRITTEN) entry whose
 * header fails this check is a damaged entry: NVS would erase it at the load
 * (nvs_page.cpp:767-774) and, if its damaged key equals another live key,
 * erase that one too as a "duplicate" (nvs_page.cpp:814-827) — the pair of
 * copies would be gone with no error. The store stops instead.
 */
static bool item_header_ok(const uint8_t *e, uint32_t idx)
{
	uint32_t crc = 0xffffffffu;
	uint8_t dt = e[1];
	uint8_t span = e[2];
	uint8_t chunk = e[3];

	crc = esp_rom_crc32_le(crc, e, 4u);
	crc = esp_rom_crc32_le(crc, e + 8, 16u);
	crc = esp_rom_crc32_le(crc, e + 24, 8u);
	if (crc != rd32(e + 4)) {
		return false;
	}
	switch (dt) {
	case 0x01: /* U8 */
	case 0x11: /* I8 */
	case 0x02: /* U16 */
	case 0x12: /* I16 */
	case 0x04: /* U32 */
	case 0x14: /* I32 */
	case 0x08: /* U64 */
	case 0x18: /* I64 */
	case 0x24: /* FLOAT */
	case 0x28: /* DOUBLE */
		return span == 1u;
	case 0x48: /* BLOB_IDX */
	{
		/* chunkIndex must be CHUNK_ANY and the length within the
		 * maximum (nvs_types.cpp:79-104) */
		uint32_t dsize = rd32(e + 24);
		uint32_t maxsize = (uint32_t)((255u / 2u) * (126u - 1u) * 32u);

		return span == 1u && chunk == 0xffu && dsize <= maxsize;
	}
	case 0x21: /* SZ */
	case 0x41: /* BLOB */
	case 0x42: /* BLOB_DATA */
	{
		uint16_t dsize = (uint16_t)e[24] | ((uint16_t)e[25] << 8);
		uint32_t maxv = ((126u - idx) - 1u) * 32u;
		uint8_t maxspan = (uint8_t)(126u - idx);
		uint8_t need = (uint8_t)(((size_t)dsize + 31u) / 32u + 1u);

		if (dt == 0x42 && chunk == 0xffu) {
			return false;
		}
		if (dsize > maxv || span > maxspan) {
			return false;
		}
		return span == need;
	}
	default:
		return false;
	}
}

/*
 * The NVS partition itself, read before nvs_flash_init():
 *  - APP_STORE_SCAN_OK: every page is either erased from the first octet to
 *    the last, or has a valid header (state ACTIVE, FULL or FREEING and the
 *    CRC-32 NVS computes, nvs_page.cpp:18-23) and a sound body: no live entry
 *    after a free slot of its page (the page would be purged from the first
 *    free slot on, nvs_page.cpp:690-728) and every live item passes the
 *    check the NVS load makes (item_header_ok), walked by its span as the
 *    load does: an item of span > 1 is one header and span - 1 entries of
 *    data and every entry of the span must be WRITTEN (the radio driver
 *    keeps its calibration, namespace "phy", in the same partition).
 *    *blank = the whole partition is erased. A page in the FREEING state
 *    (a move interrupted by
 *    a power cut) is left to nvs_flash_init(), which completes the move
 *    (nvs_pagemanager.cpp:95-128), but only if it is a move that can be
 *    finished without losing a page: it is the last page of the store, or
 *    every live entry of the last page is a copy of an entry of it (the
 *    state word is not part of the header CRC, nvs_page.cpp:18-23, so one
 *    bit flip turns a FULL page into FREEING and the move would erase the
 *    last page, nvs_pagemanager.cpp:98-106).
 *  - APP_STORE_SCAN_HDR: a page header is damaged (wrong CRC, unknown
 *    state) and the page is not empty. nvs_flash_init() would mark it CORRUPT
 *    and lose its entries with no error (nvs_page.cpp:60-68).
 *  - APP_STORE_SCAN_ITEM: a live item whose header fails the check the load
 *    makes (CRC-32, datatype, span). NVS would erase it at the load
 *    (nvs_page.cpp:760-798, 850-877) and, if its damaged name equals another
 *    live name, erase that one too as a duplicate (nvs_page.cpp:809-820). An
 *    item whose header is sound but whose span has an entry that is not
 *    WRITTEN is accepted: that is a loss of power between the header and the
 *    data of an item, which NVS resolves by erasing the item alone.
 *  - APP_STORE_SCAN_ORDER: a live entry after a free slot.
 *  - APP_STORE_SCAN_MOVE: a FREEING page whose move would lose the last page.
 *  - APP_STORE_SCAN_IO: the partition could not be read.
 * The store stops on all of them: it cannot show that a value was never
 * written. A page that has no valid header and no data at all (a header torn
 * while a new page was set up, initialize(), nvs_page.cpp:887-910) holds
 * nothing and is left to NVS, which marks it CORRUPT and erases it when it
 * needs a page (nvs_pagemanager.cpp:211-216). The partition not found is left
 * to nvs_flash_init() (its error line).
 */
enum {
	APP_STORE_SCAN_OK = 0,
	APP_STORE_SCAN_HDR,
	APP_STORE_SCAN_ITEM,
	APP_STORE_SCAN_ORDER,
	APP_STORE_SCAN_MOVE,
	APP_STORE_SCAN_IO,
};

/* The state (2 bits, nvs_page.hpp:217) of entry i of a page's entry table. */
static uint8_t entry_state(const uint8_t *tbl, uint32_t i)
{
	return (uint8_t)((tbl[i / 4u] >> ((i % 4u) * 2u)) & 0x3u);
}

/* The 32-octet header (or data entry) at index i of the page at base. */
static int read_entry(const esp_partition_t *part, size_t base, uint32_t i,
		      uint8_t *ent)
{
	if (esp_partition_read_raw(part, base + APP_STORE_ENTRY_DATA +
					     (size_t)i * APP_STORE_ENTRY_SIZE,
				   ent, APP_STORE_ENTRY_SIZE) != ESP_OK) {
		return -1;
	}
	return 0;
}

/* True when every live item of the page at dst_base is byte-identical to a
 * live item of the page at src_base — the 32-octet header and the span - 1
 * entries of its data (an interrupted move copies each item with
 * writeEntry(), the header and then the entries of its span,
 * nvs_page.cpp:576-640). An item is walked by its span, as the load does: an
 * item with span > 1 is one header and span - 1 entries of raw data, not
 * span items. Both pages were checked by partition_scan(): every header is
 * sound and every entry of its span is WRITTEN. */
static int page_items_contained(const esp_partition_t *part, size_t src_base,
				size_t dst_base)
{
	uint8_t ts[32];
	uint8_t td[32];
	uint8_t hd[APP_STORE_ENTRY_SIZE];
	uint8_t hs[APP_STORE_ENTRY_SIZE];
	uint8_t a[APP_STORE_ENTRY_SIZE];
	uint8_t b[APP_STORE_ENTRY_SIZE];

	if (esp_partition_read_raw(part, src_base + APP_STORE_ENTRY_TABLE, ts,
				   sizeof(ts)) != ESP_OK ||
	    esp_partition_read_raw(part, dst_base + APP_STORE_ENTRY_TABLE, td,
				   sizeof(td)) != ESP_OK) {
		return -1;
	}
	for (uint32_t i = 0; i < APP_STORE_ENTRIES; ) {
		uint8_t span;
		bool found = false;

		if (entry_state(td, i) != APP_STORE_ENTRY_WRITTEN) {
			i++;
			continue;
		}
		if (read_entry(part, dst_base, i, hd) != 0) {
			return -1;
		}
		span = hd[2];
		for (uint32_t j = 0; j < APP_STORE_ENTRIES && !found; ) {
			if (entry_state(ts, j) != APP_STORE_ENTRY_WRITTEN) {
				j++;
				continue;
			}
			if (read_entry(part, src_base, j, hs) != 0) {
				return -1;
			}
			if (memcmp(hs, hd, sizeof(hs)) == 0) {
				bool same = true;

				for (uint32_t k = 1u; k < span && same; k++) {
					if (read_entry(part, src_base, j + k, a) != 0 ||
					    read_entry(part, dst_base, i + k, b) != 0) {
						return -1;
					}
					same = memcmp(a, b, sizeof(a)) == 0;
				}
				if (same) {
					found = true;
					break;
				}
			}
			j += hs[2];
		}
		if (!found) {
			return 0;
		}
		i += span;
	}
	return 1;
}

static int partition_scan(bool *blank)
{
	const esp_partition_t *part;
	uint8_t hdr[APP_STORE_PAGE_HDR];
	uint8_t tbl[32];
	uint8_t ent[APP_STORE_ENTRY_SIZE];
	uint32_t npages;
	bool all_erased = true;
	bool seen_empty;
	int rb;
	uint32_t n_freeing = 0u;
	uint32_t free_idx = 0u;
	uint32_t max_idx = 0u;
	uint32_t max_seq = 0u;
	bool max_valid = false;
	uint32_t max_state = 0u;

	*blank = false;
	part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
					ESP_PARTITION_SUBTYPE_DATA_NVS,
					NVS_DEFAULT_PART_NAME);
	if (part == NULL || part->size < APP_STORE_PAGE_SIZE ||
	    (part->size % APP_STORE_PAGE_SIZE) != 0) {
		return APP_STORE_SCAN_OK; /* nvs_flash_init() reports it */
	}
	npages = part->size / APP_STORE_PAGE_SIZE;
	for (uint32_t pg = 0; pg < npages; pg++) {
		size_t base = (size_t)pg * APP_STORE_PAGE_SIZE;
		uint32_t state;
		uint32_t seq;
		bool state_ok;
		bool crc_ok;

		if (esp_partition_read_raw(part, base, hdr, sizeof(hdr)) !=
		    ESP_OK) {
			return APP_STORE_SCAN_IO;
		}
		rb = range_blank(part, base, sizeof(hdr));
		if (rb < 0) {
			return APP_STORE_SCAN_IO;
		}
		if (rb == 1) {
			/* An erased page: every octet of it should be 0xff. A
			 * damaged octet in one is harmless — NVS marks the
			 * page CORRUPT because it is not empty (nvs_page.cpp:
			 * 60-63) and erases it when it needs a page; a page
			 * that held anything has a header that is not all
			 * 0xff. */
			continue;
		}
		all_erased = false;
		state = rd32(hdr);
		seq = rd32(hdr + 4);
		state_ok = (state == APP_STORE_PAGE_STATE_ACTIVE ||
			    state == APP_STORE_PAGE_STATE_FULL ||
			    state == APP_STORE_PAGE_STATE_FREEING);
		/* the CRC-32 of everything except the state field
		 * (nvs_page.cpp:18-23: mSeqNumber .. mCrc32 - 1, 24 octets) */
		crc_ok = (rd32(hdr + 28) ==
			  esp_rom_crc32_le(0xffffffffu, hdr + 4, 24u));
		if (!state_ok || !crc_ok) {
			rb = range_blank(part, base + sizeof(hdr),
					 APP_STORE_PAGE_SIZE - sizeof(hdr));
			if (rb < 0) {
				return APP_STORE_SCAN_IO;
			}
			if (rb == 0) {
				return APP_STORE_SCAN_HDR;
			}
			continue; /* an empty page with a torn header */
		}
		if (!max_valid || seq > max_seq) {
			max_valid = true;
			max_seq = seq;
			max_idx = pg;
			max_state = state;
		}
		if (state == APP_STORE_PAGE_STATE_FREEING) {
			n_freeing++;
			free_idx = pg;
		}
		/* the entry table (2 bits an entry, 32 octets at offset 32) and
		 * every live item of the page, walked by its span as the load
		 * does (mLoadEntryTable(): nvs_page.cpp:738-811 for an ACTIVE
		 * page, 828-881 for a FULL or FREEING one) */
		if (esp_partition_read_raw(part,
					   base + APP_STORE_ENTRY_TABLE,
					   tbl, sizeof(tbl)) != ESP_OK) {
			return APP_STORE_SCAN_IO;
		}
		seen_empty = false;
		for (uint32_t i = 0; i < APP_STORE_ENTRIES; ) {
			uint8_t st = entry_state(tbl, i);
			uint8_t span;

			if (st == APP_STORE_ENTRY_EMPTY) {
				seen_empty = true;
				i++;
				continue;
			}
			if (st != APP_STORE_ENTRY_WRITTEN) {
				i++;
				continue;
			}
			if (seen_empty) {
				return APP_STORE_SCAN_ORDER;
			}
			if (read_entry(part, base, i, ent) != 0) {
				return APP_STORE_SCAN_IO;
			}
			if (!item_header_ok(ent, i)) {
				return APP_STORE_SCAN_ITEM;
			}
			/* An item of span > 1 is its header and span - 1
			 * entries of data (the radio driver's calibrations,
			 * a blob). mLoadEntryTable() requires every entry
			 * of the span to be WRITTEN and erases the whole
			 * item otherwise (nvs_page.cpp:785-798, 866-877);
			 * the entries of the span are not headers and are
			 * not read here. An entry of the span that is not
			 * WRITTEN is what a loss of power between the
			 * write of the header of an item and the entries
			 * of its data leaves: NVS erases that item at the
			 * load and keeps the rest of the page, so the
			 * store accepts it (a loss of power must never keep the device from starting). A header that fails
			 * item_header_ok() above is not a state a cut
			 * leaves — the entry is written before its state
			 * bits (nvs_page.cpp:104-114) — and still stops. */
			span = ent[2];
			for (uint32_t j = i + 1u; j < i + span; j++) {
				if (entry_state(tbl, j) !=
				    APP_STORE_ENTRY_WRITTEN) {
					break;
				}
			}
			i += span;
		}
	}
	if (n_freeing > 1u) {
		return APP_STORE_SCAN_MOVE;
	}
	if (n_freeing == 1u && free_idx != max_idx) {
		/* NVS will finish the move (nvs_pagemanager.cpp:95-128): the
		 * last page is erased when it is ACTIVE (98-106), and the
		 * entries of the FREEING page are copied into a new page. The
		 * move is safe when the last page is the FULL page that just
		 * filled (nothing is erased, the FREEING page's entries are
		 * copied), or when the last page is ACTIVE and holds only
		 * copies of the FREEING page's entries (a move interrupted
		 * after some copies were written — the partial copies are
		 * discarded and the entries copied again). Anything else
		 * means the state was damaged: the state word is not part of
		 * the header CRC (nvs_page.cpp:18-23) and one bit turns FULL
		 * into FREEING, whose repair would erase the last page. */
		if (max_state == APP_STORE_PAGE_STATE_FULL) {
			/* the move had not written the new page yet */
		} else if (max_state == APP_STORE_PAGE_STATE_ACTIVE) {
			rb = page_items_contained(
				part, (size_t)free_idx * APP_STORE_PAGE_SIZE,
				(size_t)max_idx * APP_STORE_PAGE_SIZE);
			if (rb != 1) {
				return rb < 0 ? APP_STORE_SCAN_IO
					      : APP_STORE_SCAN_MOVE;
			}
		} else {
			return APP_STORE_SCAN_MOVE;
		}
	}
	*blank = all_erased;
	return APP_STORE_SCAN_OK;
}

/* ---- reading a value from NVS ---------------------------------------------- */

/* 0 = read, -1 = not there or not readable (never a fault: "no valid file") */
static int medium_get(const char *key, void *buf, size_t cap, size_t *out)
{
	size_t n = 0u;
	esp_err_t err = nvs_get_blob(g_nvs, key, NULL, &n);

	if (err != ESP_OK || n > cap) {
		return -1;
	}
	if (n > 0u) {
		err = nvs_get_blob(g_nvs, key, buf, &n);
		if (err != ESP_OK) {
			return -1;
		}
	}
	*out = n;
	return 0;
}

/* 0 = durable, -1 = not written (the caller answers false) */
static int medium_save(const char *key, const void *val, size_t len)
{
	esp_err_t err = nvs_set_blob(g_nvs, key, val, len);

	if (err == ESP_OK) {
		err = nvs_commit(g_nvs);
	}
	if (err != ESP_OK) {
		printf("NTL STORE: %s could not be saved (%d)\n", key,
		       (int)err);
		g_failed = true;
		return -1;
	}
	return 0;
}

/* ---- the load: one entry of the namespace --------------------------------- */

static void load_rg(uint32_t slot, size_t len)
{
	char name[APP_STORE_KEY_MAX];
	uint16_t flen, ver;
	uint32_t crc;
	size_t got = 0u;

	if (len < APP_STORE_RG_HDR + NTL_REGISTRY_HEADER_LEN ||
	    len > sizeof(rg[slot])) {
		return;
	}
	slot_key(APP_STORE_KIND_RG, slot, name, sizeof(name));
	if (medium_get(name, rg[slot], sizeof(rg[slot]), &got) != 0 ||
	    got != len) {
		return;
	}
	flen = ntl_get_u16be(rg[slot]);
	ver = ntl_get_u16be(rg[slot] + 2);
	crc = ntl_get_u32be(rg[slot] + 4);
	if ((size_t)flen != got - APP_STORE_RG_HDR ||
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

static void load_pk(uint32_t copy, size_t len)
{
	char name[APP_STORE_KEY_MAX];
	size_t got = 0u;

	if (len != APP_STORE_PK_LEN) {
		return;
	}
	slot_key(APP_STORE_KIND_PK, copy, name, sizeof(name));
	if (medium_get(name, pk[copy], sizeof(pk[copy]), &got) != 0 ||
	    got != APP_STORE_PK_LEN) {
		return;
	}
	if (crc32(0u, pk[copy] + 8, APP_STORE_KEY_LEN) !=
	    ntl_get_u32be(pk[copy] + 4)) {
		return;
	}
	pk_seq[copy] = ntl_get_u32be(pk[copy]);
	pk_ok[copy] = true;
}

static void load_hd(uint32_t region, size_t len)
{
	char name[APP_STORE_KEY_MAX];
	uint8_t buf[APP_STORE_HD_LEN];
	size_t got = 0u;
	uint32_t l;

	if (len != APP_STORE_HD_LEN) {
		return;
	}
	slot_key(APP_STORE_KIND_HD, region, name, sizeof(name));
	if (medium_get(name, buf, sizeof(buf), &got) != 0 ||
	    got != APP_STORE_HD_LEN) {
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

static void load_chunk(uint32_t region, uint32_t idx, size_t len)
{
	char key[APP_STORE_KEY_MAX];
	size_t got = 0u;

	if (len == 0u || len > APP_STORE_CHUNK) {
		return;
	}
	snprintf(key, sizeof(key), "%c%u", region != 0u ? 'b' : 'a',
		 (unsigned int)idx);
	if (medium_get(key, chg[region] + (size_t)idx * APP_STORE_CHUNK,
		       APP_STORE_CHUNK, &got) != 0 || got != len) {
		return;
	}
	chg_clen[region][idx] = (uint16_t)len;
}

static void entry_load(const nvs_entry_info_t *info)
{
	uint32_t a = 0u, b = 0u;
	uint8_t kind = entry_kind(info->key, &a, &b);
	size_t len = 0u;
	esp_err_t err;
	size_t n = 0u;

	switch (kind) {
	case APP_STORE_KIND_OTHER:
		return; /* not ours: left alone */
	default:
		break;
	}
	err = nvs_get_blob(g_nvs, info->key, NULL, &n);
	if (err != ESP_OK) {
		return; /* not a blob or not readable: not a value */
	}
	len = n;
	switch (kind) {
	case APP_STORE_KIND_RG:
		load_rg(a, len);
		break;
	case APP_STORE_KIND_PK:
		load_pk(a, len);
		break;
	case APP_STORE_KIND_HD:
		load_hd(a, len);
		break;
	case APP_STORE_KIND_CHUNK:
		load_chunk(a, b, len);
		break;
	default:
		break;
	}
}

/* ---- the resolution after the load ---------------------------------------- */

static void resolve_registry(void)
{
	rg_cur = -1;
	if (rg_ok[0] && rg_ok[1]) {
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
		return false;
	}
	if (rg_flen[rg_cur] > cap) {
		printf("NTL STORE: the stored registry file (%u octets) does not fit the buffer (%u octets)\n",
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

	(void)ctx;
	if (!g_ready || file == NULL || len < NTL_REGISTRY_HEADER_LEN ||
	    len > APP_STORE_REGISTRY_MAX) {
		return false;
	}
	if (memcmp(file, "NTLR", 4) != 0 ||
	    file[4] != NTL_REGISTRY_FORMAT_VERSION ||
	    ntl_get_u16be(file + 6) != version) {
		printf("NTL STORE: a registry commit refused: the file is not a registry file of that version\n");
		return false;
	}
	target = (rg_cur == 0) ? 1u : 0u;
	ntl_put_u16be(rg[target], (uint16_t)len);
	ntl_put_u16be(rg[target] + 2, version);
	ntl_put_u32be(rg[target] + 4, crc32(0u, file, len));
	memcpy(rg[target] + APP_STORE_RG_HDR, file, len);
	slot_key(APP_STORE_KIND_RG, target, name, sizeof(name));
	if (medium_save(name, rg[target], APP_STORE_RG_HDR + len) != 0) {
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

static bool kept_has_from(uint16_t from)
{
	size_t p = 0u;

	if (chg_cur < 0) {
		return false;
	}
	while (p < chg_len) {
		size_t clen = change_len(chg[chg_cur] + p, chg_len - p);

		if (clen == 0u) {
			return false;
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

	(void)ctx;
	if (!g_ready || list == NULL) {
		return false;
	}
	if (len == 0u) {
		return true;
	}
	total = chg_len;
	crc = (chg_cur < 0) ? 0u : chg_crc;
	q = 0u;
	while (q < len) {
		size_t clen = change_len(list + q, len - q);
		uint16_t from;
		bool seen = false;

		if (clen == 0u) {
			printf("NTL STORE: an append refused: not a list of signed changes\n");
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
				return false;
			}
			crc = crc32(crc, list + q, clen);
		}
		q += clen;
	}
	if (nfresh == 0u) {
		return true;
	}
	nch = ((uint32_t)total + APP_STORE_CHUNK - 1u) / APP_STORE_CHUNK;
	if (nch > APP_STORE_CHUNKS) {
		return false;
	}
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
	for (uint32_t j = 0; j < nch; j++) {
		size_t off = (size_t)j * APP_STORE_CHUNK;
		size_t n = total - off;

		if (n > APP_STORE_CHUNK) {
			n = APP_STORE_CHUNK;
		}
		snprintf(name, sizeof(name), "%c%u",
			 target != 0u ? 'b' : 'a', (unsigned int)j);
		if (medium_save(name, chg[target] + off, n) != 0) {
			return false;
		}
	}
	seq = (hd_region < 0) ? 1u : hd_seq[hd_region] + 1u;
	{
		uint8_t hdr[APP_STORE_HD_LEN];

		ntl_put_u32be(hdr, seq);
		ntl_put_u32be(hdr + 4, (uint32_t)total);
		ntl_put_u32be(hdr + 8, crc);
		slot_key(APP_STORE_KIND_HD, target, name, sizeof(name));
		if (medium_save(name, hdr, sizeof(hdr)) != 0) {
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

	(void)ctx;
	if (key == NULL || !g_ready) {
		return false;
	}
	target = (pk_cur == 0) ? 1u : 0u;
	seq = (pk_cur < 0) ? 1u : pk_seq[pk_cur] + 1u;
	ntl_put_u32be(pk[target], seq);
	ntl_put_u32be(pk[target] + 4, crc32(0u, key, APP_STORE_KEY_LEN));
	memcpy(pk[target] + 8, key, APP_STORE_KEY_LEN);
	slot_key(APP_STORE_KIND_PK, target, name, sizeof(name));
	if (medium_save(name, pk[target], APP_STORE_PK_LEN) != 0) {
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

bool app_store_failed(void)
{
	return g_failed;
}

static void load_entries(void)
{
	nvs_iterator_t it = NULL;
	esp_err_t err;

	err = nvs_entry_find(NVS_DEFAULT_PART_NAME, APP_STORE_NAMESPACE,
			     NVS_TYPE_ANY, &it);
	while (err == ESP_OK && it != NULL) {
		nvs_entry_info_t info;

		if (nvs_entry_info(it, &info) == ESP_OK) {
			entry_load(&info);
		}
		err = nvs_entry_next(&it);
	}
	nvs_release_iterator(it);
}

int app_store_init(void)
{
	esp_err_t err;
	bool blank = false;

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
	g_failed = false;
	g_ready = false;

	/* the partition itself, before NVS can "repair" (erase) a page it cannot
	 * read */
	switch (partition_scan(&blank)) {
	case APP_STORE_SCAN_OK:
		break;
	case APP_STORE_SCAN_HDR:
		printf("NTL STORE: the NVS partition is damaged (a page header); the store cannot tell what the page held and the role does not start (README: new keys and an erase, never erase alone)\n");
		g_failed = true;
		return -1;
	case APP_STORE_SCAN_ITEM:
		printf("NTL STORE: the NVS partition is damaged (a live entry fails the header check: its CRC-32, its type or its span); the store cannot tell what the entry was and the role does not start (README: new keys and an erase, never erase alone)\n");
		g_failed = true;
		return -1;
	case APP_STORE_SCAN_ORDER:
		printf("NTL STORE: the NVS partition is damaged (a live entry after a free slot of its page); the store cannot tell what the page held and the role does not start (README: new keys and an erase, never erase alone)\n");
		g_failed = true;
		return -1;
	case APP_STORE_SCAN_MOVE:
		printf("NTL STORE: the NVS partition has a page in the FREEING state that is not the page of a move in progress; finishing the move would lose the last page and the role does not start (README: new keys and an erase, never erase alone)\n");
		g_failed = true;
		return -1;
	default:
		printf("NTL STORE: the NVS partition could not be read; the role does not start\n");
		g_failed = true;
		return -1;
	}
	err = nvs_flash_init();
	if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
	    err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
		printf("NTL STORE: NVS unusable (%d), %s; it is NOT erased and the role does not start (erase it by hand and provision new keys: README)\n",
		       (int)err,
		       err == ESP_ERR_NVS_NO_FREE_PAGES
			       ? "no free pages"
			       : "a newer NVS version");
		g_failed = true;
		return -1;
	}
	if (err != ESP_OK) {
		printf("NTL STORE: nvs init failed (%d); the role does not start\n",
		       (int)err);
		g_failed = true;
		return -1;
	}
	err = nvs_open(APP_STORE_NAMESPACE, NVS_READWRITE, &g_nvs);
	if (err != ESP_OK) {
		printf("NTL STORE: nvs open failed (%d); the role does not start\n",
		       (int)err);
		g_failed = true;
		return -1;
	}
	load_entries();
	resolve_registry();
	resolve_key();
	resolve_changes();
	g_ready = true;
	return 0;
}
