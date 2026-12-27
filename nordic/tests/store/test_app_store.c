/*
 * Host test of the persistent store of the Nordic firmware
 * (nordic/src/app_store.c, the real file) on the stand-in of the Zephyr
 * settings subsystem (tests/store/shim/). NTL 1.0.0: the store holds the
 * registry file in two slots with its version (REQ-R-18), the platform's
 * public key in two copies (REQ-R-14) and, on a wired device, the signed
 * changes it keeps (REQ-R-19). Nothing of an exchange is stored.
 *
 * The store is driven directly through the helpers of ntl_store.h (no core, no
 * radio). The storage it uses is written by this test to seed and to damage:
 *   ntl/rg0, ntl/rg1   a registry slot: 8 octets (length u16be, version u16be,
 *                      CRC-32 u32be) and the file
 *   ntl/pk0, ntl/pk1   a copy of the platform key: 4 octets sequence number
 *                      u32be, CRC-32 u32be, the 33-octet key
 *   ntl/h0, ntl/h1     a header of the kept changes: 4 octets sequence number
 *                      u32be, length u32be, CRC-32 u32be (h0 = region a, h1 =
 *                      region b)
 *   ntl/a<j>, ntl/b<j> a chunk of the kept changes, 256 octets at most
 *
 *   sh tests/store/run.sh
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shim/settings_shim.h"

#include "app_store.h"
#include "ntl/ntl_bytes.h"
#include "ntl/ntl_store.h"

static int g_fail;

#define CHECK(cond, what)                                                     \
	do {                                                                  \
		if (!(cond)) {                                                \
			printf("FAIL: %s\n", (what));                         \
			g_fail++;                                             \
		} else {                                                      \
			printf("ok: %s\n", (what));                           \
		}                                                             \
	} while (0)

/* the sizes app_store.c is built with */
#define RG_MAX 1024u    /* NTL_REGISTRY_MAX (1024): the core's buffer (a change holds several entries) */
#define CHUNK 256u
#define CHANGES_MAX 2048u
#define RG_HDR 8u
#define KEY_LEN 33u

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

/* a registry file: 10-octet header and nb entries of 54, nw entries of 70 */
static size_t mk_registry(uint8_t *buf, uint16_t version, unsigned nb,
			  unsigned nw)
{
	size_t at;
	unsigned i;

	memset(buf, 0, 10u + 54u * nb + 70u * nw);
	buf[0] = 'N';
	buf[1] = 'T';
	buf[2] = 'L';
	buf[3] = 'R';
	buf[4] = 0x02u;
	buf[5] = 0x00u;
	ntl_put_u16be(buf + 6, version);
	ntl_put_u16be(buf + 8, (uint16_t)(nb + nw));
	at = 10u;
	for (i = 0; i < nb; i++) {
		ntl_put_u32be(buf + at, 100u + i);
		buf[at + 4] = 1u; /* role battery */
		at += 54u;
	}
	for (i = 0; i < nw; i++) {
		ntl_put_u32be(buf + at, 200u + i);
		buf[at + 4] = 0u; /* role wired */
		at += 70u;
	}
	return at;
}

/* one signed change (DEF-R-5; spec 1.0.0, one version holds several devices
 *): from, from + 1, the count k = 1, the operation, the body and
 * the 64-octet signature; 75 octets for a remove, 125 (battery) or 141 (wired)
 * for an add or a replace (REQ-R-22). */
static size_t mk_change(uint8_t *buf, uint16_t from, uint8_t op, uint8_t role)
{
	size_t body = (op == 0x03u) ? 4u : (role == 0u ? 70u : 54u);

	/* u16le(from) || u16le(to) || u16le(k = 1) || operation || body ||
	 * signature(64): 75, 125 or 141 octets (DEF-R-5, REQ-R-22) */
	memset(buf, 0x5a, 6u + 1u + body + 64u);
	ntl_put_u16le(buf, from);
	ntl_put_u16le(buf + 2, (uint16_t)(from + 1u));
	ntl_put_u16le(buf + 4, 1u); /* the count k = 1 (REQ-R-15) */
	buf[6] = op;
	ntl_put_u32be(buf + 7, 0x1000u + from);
	if (op != 0x03u) {
		buf[11] = role;
	}
	return 6u + 1u + body + 64u;
}

static bool get_registry(uint8_t *buf, size_t cap, size_t *len)
{
	return ntl_store_registry_get(app_store(), buf, cap, len);
}

static bool get_key(uint8_t *key)
{
	return ntl_store_platform_key_get(app_store(), key);
}

static const uint8_t *get_changes(size_t *len)
{
	return ntl_store_changes_get(app_store(), len);
}

/* ntl_store.h has no put helper for the key: the field of the store */
static bool put_key(const uint8_t key[KEY_LEN])
{
	const ntl_store_t *s = app_store();

	return s != NULL && s->platform_key_put != NULL &&
	       s->platform_key_put(s->ctx, key);
}

/* ---- scenarios ------------------------------------------------------------ */

static void test_empty(void)
{
	uint8_t buf[16];
	size_t len = 7u;
	uint8_t key[KEY_LEN];

	shim_settings_clear();
	shim_console_clear();
	CHECK(app_store_init() == 0, "an empty partition: the store starts");
	CHECK(strstr(shim_console(), "NTL STORE") == NULL,
	      "no NTL STORE line on a clean start");
	CHECK(shim_settings_stored() == 0 && shim_flash_blank(),
	      "the store writes nothing at an empty start");
	CHECK(!get_registry(buf, sizeof(buf), &len) && len == 0u,
	      "registry_get is false (no valid file) and *len is 0");
	CHECK(!get_key(key), "platform_key_get is false (no key)");
	CHECK(get_changes(&len) == NULL && len == 0u,
	      "changes_get is NULL with length 0 (no changes)");
	CHECK(app_store() != NULL, "app_store() is never NULL");
}

static void test_registry_commit(void)
{
	uint8_t file[RG_MAX], back[RG_MAX], file2[RG_MAX], file3[RG_MAX];
	size_t n, n2, n3, got;
	uint8_t val[RG_HDR + RG_MAX];

	shim_settings_clear();
	shim_console_clear();
	CHECK(app_store_init() == 0, "the store starts on an empty partition");
	n = mk_registry(file, 5u, 2u, 1u); /* 10 + 108 + 70 = 188 octets */
	CHECK(n == 188u, "a registry file of 2 batteries and 1 wired device");
	CHECK(ntl_store_registry_commit(app_store(), file, n, 5u),
	      "commit of version 5");
	CHECK(shim_settings_get("ntl/rg0", val, sizeof(val), &got) &&
		      got == RG_HDR + n,
	      "ntl/rg0 holds the 8-octet header and the file (one settings value)");
	CHECK(ntl_get_u16be(val) == n && ntl_get_u16be(val + 2) == 5u &&
		      ntl_get_u32be(val + 4) == crc32(0u, file, n) &&
		      memcmp(val + RG_HDR, file, n) == 0,
	      "the header: length, version 5, CRC-32 of the file, the file");
	CHECK(get_registry(back, sizeof(back), &got) && got == n &&
		      memcmp(back, file, n) == 0,
	      "registry_get gives the file of version 5");

	/* the next commit goes to the other slot: the one served stays */
	n2 = mk_registry(file2, 6u, 3u, 1u);
	CHECK(ntl_store_registry_commit(app_store(), file2, n2, 6u),
	      "commit of version 6");
	CHECK(shim_settings_get("ntl/rg0", val, sizeof(val), &got) &&
		      got == RG_HDR + n,
	      "ntl/rg0 still holds version 5 (the served slot was not touched)");
	CHECK(shim_settings_get("ntl/rg1", val, sizeof(val), &got) &&
		      got == RG_HDR + n2,
	      "ntl/rg1 holds version 6");
	CHECK(get_registry(back, sizeof(back), &got) && got == n2 &&
		      memcmp(back, file2, n2) == 0,
	      "registry_get gives the file of version 6");

	/* a restart: a fresh RAM state reads the newer slot */
	CHECK(app_store_init() == 0, "restart on the same partition");
	CHECK(shim_settings_stored() == 2, "the restart writes nothing");
	CHECK(get_registry(back, sizeof(back), &got) && got == n2 &&
		      memcmp(back, file2, n2) == 0,
	      "after the restart the registry is version 6");
	CHECK(strstr(shim_console(), "NTL STORE") == NULL,
	      "no NTL STORE line on the restart");

	/* the third commit overwrites the slot of version 5 */
	n3 = mk_registry(file3, 7u, 4u, 1u);
	CHECK(ntl_store_registry_commit(app_store(), file3, n3, 7u),
	      "commit of version 7");
	CHECK(shim_settings_get("ntl/rg0", val, sizeof(val), &got) &&
		      got == RG_HDR + n3 &&
		      memcmp(val + RG_HDR, file3, n3) == 0,
	      "ntl/rg0 now holds version 7");
	CHECK(shim_settings_get("ntl/rg1", val, sizeof(val), &got) &&
		      got == RG_HDR + n2 &&
		      memcmp(val + RG_HDR, file2, n2) == 0,
	      "ntl/rg1 still holds version 6");
}

/* REQ-R-8: the version wraps; 0 is newer than 65535 */
static void test_registry_version_wrap(void)
{
	uint8_t fa[RG_MAX], fb[RG_MAX], back[RG_MAX];
	size_t na, nb, got;

	shim_settings_clear();
	shim_console_clear();
	CHECK(app_store_init() == 0, "the store starts");
	na = mk_registry(fa, 65535u, 1u, 0u);
	nb = mk_registry(fb, 0u, 2u, 0u);
	CHECK(ntl_store_registry_commit(app_store(), fa, na, 65535u),
	      "commit of version 65535");
	CHECK(ntl_store_registry_commit(app_store(), fb, nb, 0u),
	      "commit of version 0 (n + 1 mod 2^16)");
	CHECK(app_store_init() == 0, "restart");
	CHECK(get_registry(back, sizeof(back), &got) && got == nb &&
		      memcmp(back, fb, nb) == 0,
	      "version 0 is newer than 65535 (REQ-R-8): the file of version 0");
}

/* A slot whose octets are damaged is not a value: the other slot is used. */
static void test_registry_damaged_slot(void)
{
	uint8_t fa[RG_MAX], fb[RG_MAX], back[RG_MAX];
	size_t na, nb, got;

	shim_settings_clear();
	shim_console_clear();
	CHECK(app_store_init() == 0, "the store starts");
	na = mk_registry(fa, 5u, 1u, 0u);
	nb = mk_registry(fb, 6u, 2u, 0u);
	CHECK(ntl_store_registry_commit(app_store(), fa, na, 5u) &&
		      ntl_store_registry_commit(app_store(), fb, nb, 6u),
	      "commits of version 5 and 6 (slots rg0 and rg1)");

	/* one bit in the file of the served slot (rg1) */
	{
		uint8_t val[RG_HDR + RG_MAX];
		size_t len = 0;

		CHECK(shim_settings_get("ntl/rg1", val, sizeof(val), &len),
		      "read the served slot rg1");
		val[RG_HDR + 20] ^= 0x01u;
		CHECK(shim_settings_add_value("ntl/rg1", val, len),
		      "one bit of the file of rg1 flipped");
	}
	CHECK(app_store_init() == 0, "the store starts on the damaged slot");
	CHECK(get_registry(back, sizeof(back), &got) && got == na &&
		      memcmp(back, fa, na) == 0,
	      "the damaged slot is not used: the other slot, version 5");
	CHECK(strstr(shim_console(), "NTL STORE") == NULL,
	      "no NTL STORE line: a damaged slot is 'no valid file', not a fault");

	/* damage both: no valid file */
	{
		uint8_t val[RG_HDR + RG_MAX];
		size_t len = 0;

		CHECK(shim_settings_get("ntl/rg0", val, sizeof(val), &len),
		      "read rg0");
		val[RG_HDR + 20] ^= 0x01u;
		CHECK(shim_settings_add_value("ntl/rg0", val, len),
		      "a bit of rg0 flipped too");
	}
	CHECK(app_store_init() == 0, "the store starts with both slots damaged");
	CHECK(!get_registry(back, sizeof(back), &got) && got == 0u,
	      "no valid file when both slots are damaged");
	/* a commit repairs the store */
	CHECK(ntl_store_registry_commit(app_store(), fa, na, 5u),
	      "a commit on a damaged store works");
	CHECK(get_registry(back, sizeof(back), &got) && got == na,
	      "the registry is back");
}

static void test_registry_limits(void)
{
	uint8_t file[RG_MAX + 1u], back[RG_MAX];
	uint8_t val[RG_HDR + RG_MAX];
	size_t n, got;

	shim_settings_clear();
	shim_console_clear();
	CHECK(app_store_init() == 0, "the store starts");
	n = mk_registry(file, 9u, 11u, 6u); /* 10 + 594 + 420 = 1024 */
	CHECK(n == RG_MAX, "a registry file of the store's maximum (1024 octets)");
	CHECK(ntl_store_registry_commit(app_store(), file, n, 9u),
	      "the largest file the store takes is committed");
	CHECK(get_registry(back, RG_MAX, &got) && got == n &&
		      memcmp(back, file, n) == 0,
	      "and read back");
	CHECK(ntl_store_registry_commit(app_store(), file, n + 1u, 9u) == false,
	      "one octet more is refused (a full store)");
	CHECK(get_registry(back, RG_MAX, &got) && got == n &&
		      memcmp(back, file, n) == 0,
	      "what was there stays readable");
	CHECK(ntl_store_registry_commit(app_store(), file, n, 10u) == false,
	      "a commit whose version is not the version of the file is refused");
	{
		uint8_t small[200];
		size_t n2 = mk_registry(small, 9u, 1u, 0u);

		CHECK(ntl_store_registry_commit(app_store(), small, n2, 10u) ==
			      false,
		      "a file whose header version is not the version argument is refused");
	}
	CHECK(!get_registry(back, 16u, &got),
	      "a buffer smaller than the file: false (no valid file)");
	CHECK(shim_settings_get("ntl/rg0", val, sizeof(val), &got) &&
		      got == RG_HDR + n,
	      "ntl/rg0 still holds the file of the maximum (nothing was overwritten)");
}

static void test_platform_key(void)
{
	uint8_t key[KEY_LEN], key2[KEY_LEN], back[KEY_LEN];
	uint8_t val[41];
	size_t got, len = 0;

	shim_settings_clear();
	shim_console_clear();
	for (size_t i = 0; i < KEY_LEN; i++) {
		key[i] = (uint8_t)(0x40u + i);
		key2[i] = (uint8_t)(0x80u + i);
	}
	key[0] = 0x02u;
	key2[0] = 0x03u;
	CHECK(app_store_init() == 0, "the store starts");
	CHECK(!get_key(back), "no key before the first put");
	CHECK(put_key(key), "put of the key");
	CHECK(shim_settings_get("ntl/pk0", val, sizeof(val), &got) && got == 41u,
	      "ntl/pk0 holds 41 octets: sequence number, CRC-32, the key");
	CHECK(ntl_get_u32be(val) == 1u &&
		      ntl_get_u32be(val + 4) == crc32(0u, key, KEY_LEN) &&
		      memcmp(val + 8, key, KEY_LEN) == 0,
	      "the record: sequence number 1, the CRC and the key");
	CHECK(get_key(back) && memcmp(back, key, KEY_LEN) == 0,
	      "platform_key_get gives the key");
	CHECK(put_key(key2),
	      "a second put writes the other copy");
	CHECK(shim_settings_get("ntl/pk1", val, sizeof(val), &got) &&
		      got == 41u && ntl_get_u32be(val) == 2u &&
		      memcmp(val + 8, key2, KEY_LEN) == 0,
	      "ntl/pk1 has sequence number 2 and the second key");
	CHECK(shim_settings_get("ntl/pk0", val, sizeof(val), &got) &&
		      got == 41u && ntl_get_u32be(val) == 1u,
	      "ntl/pk0 is unchanged (sequence number 1)");

	/* restart: the higher sequence number wins */
	CHECK(app_store_init() == 0, "restart");
	CHECK(get_key(back) && memcmp(back, key2, KEY_LEN) == 0,
	      "after the restart the key of copy 1 (sequence number 2)");

	/* a damaged copy is skipped: the other one is used */
	CHECK(shim_settings_get("ntl/pk1", val, sizeof(val), &len),
	      "read pk1");
	val[10] ^= 0x01u;
	CHECK(shim_settings_add_value("ntl/pk1", val, len),
	      "one bit of the key of pk1 flipped");
	CHECK(app_store_init() == 0, "restart on the damaged copy");
	CHECK(get_key(back) && memcmp(back, key, KEY_LEN) == 0,
	      "the damaged copy is skipped: the key of pk0");

	/* a failed write leaves the key readable */
	shim_settings_clear();
	shim_console_clear();
	CHECK(app_store_init() == 0, "the store starts");
	CHECK(put_key(key), "put of the key");
	shim_settings_save_error(-ENOSPC);
	CHECK(put_key(key2) == false,
	      "a put that cannot be written is refused");
	CHECK(strstr(shim_console(), "NTL STORE: ntl/pk") != NULL,
	      "the failed save is on the console");
	CHECK(get_key(back) && memcmp(back, key, KEY_LEN) == 0,
	      "the key of before is still served");
	shim_settings_save_error(0);
}

static void test_changes(void)
{
	uint8_t l2[141u], l3[141u], list[2 * 141u];
	size_t n2, n3, len = 0;
	const uint8_t *got;
	uint8_t h[12], c[CHUNK];
	size_t hlen = 0, clen = 0;

	shim_settings_clear();
	shim_console_clear();
	CHECK(app_store_init() == 0, "the store starts");
	CHECK(ntl_store_changes_append(app_store(), NULL, 0u) == false,
	      "an append of a NULL list is refused");

	n2 = mk_change(l2, 10u, 0x01u, 1u); /* add, battery: 125 octets */
	CHECK(n2 == 125u, "a signed change of 125 octets");
	CHECK(ntl_store_changes_append(app_store(), l2, n2),
	      "append of the change from version 10");
	got = get_changes(&len);
	CHECK(got != NULL && len == n2 && memcmp(got, l2, n2) == 0,
	      "changes_get gives the change of 125 octets");
	CHECK(shim_settings_get("ntl/h0", h, sizeof(h), &hlen) &&
		      hlen == 12u,
	      "ntl/h0: the header of the region a (12 octets)");
	CHECK(ntl_get_u32be(h) == 1u && ntl_get_u32be(h + 4) == n2 &&
		      ntl_get_u32be(h + 8) == crc32(0u, l2, n2),
	      "the header: sequence number 1, the length, the CRC-32");
	CHECK(shim_settings_get("ntl/a0", c, sizeof(c), &clen) &&
		      clen == n2 && memcmp(c, l2, n2) == 0,
	      "ntl/a0 holds the change as one chunk (125 octets)");

	/* the next append goes to the other region and keeps the list */
	n3 = mk_change(l3, 11u, 0x01u, 0u); /* add, wired: 141 octets */
	CHECK(n3 == 141u, "a signed change of 141 octets (wired device)");
	CHECK(ntl_store_changes_append(app_store(), l3, n3),
	      "append of the change from version 11");
	got = get_changes(&len);
	CHECK(got != NULL && len == n2 + n3 &&
		      memcmp(got, l2, n2) == 0 &&
		      memcmp(got + n2, l3, n3) == 0,
	      "changes_get gives the list of the two changes");
	{
		uint32_t c1 = crc32(crc32(0u, l2, n2), l3, n3);

		CHECK(shim_settings_get("ntl/h1", h, sizeof(h), &hlen) &&
			      ntl_get_u32be(h) == 2u &&
			      ntl_get_u32be(h + 4) == n2 + n3 &&
			      ntl_get_u32be(h + 8) == c1,
		      "the second append went to the other region (h1, sequence 2)");
	}
	CHECK(shim_settings_get("ntl/h0", h, sizeof(h), &hlen) &&
		      ntl_get_u32be(h) == 1u,
	      "h0 still describes the list of one change");
	CHECK(shim_settings_get("ntl/b0", c, sizeof(c), &clen) &&
		      clen == CHUNK && memcmp(c, l2, n2) == 0 &&
		      memcmp(c + n2, l3, CHUNK - n2) == 0,
	      "ntl/b0 is the first 256 octets of the new list");

	/* restart */
	CHECK(app_store_init() == 0, "restart");
	got = get_changes(&len);
	CHECK(got != NULL && len == n2 + n3 &&
		      memcmp(got, l2, n2) == 0 &&
		      memcmp(got + n2, l3, n3) == 0,
	      "after the restart the list of the two changes");

	/* the same change again: kept once */
	CHECK(ntl_store_changes_append(app_store(), l3, n3),
	      "append of the change from version 11 again");
	got = get_changes(&len);
	CHECK(got != NULL && len == n2 + n3,
	      "a change that is kept twice is given back once");

	/* [the change of 11 again, a new change of 12] in one list */
	{
		uint8_t l4[141u];
		size_t n4 = mk_change(l4, 12u, 0x03u, 0u); /* remove: 75 octets */

		CHECK(n4 == 75u, "a signed change of 75 octets (remove)");
		memcpy(list, l3, n3);
		memcpy(list + n3, l4, n4);
		CHECK(ntl_store_changes_append(app_store(), list, n3 + n4),
		      "append of [the change of 11 again, a new change of 12]");
		got = get_changes(&len);
		CHECK(got != NULL && len == n2 + n3 + n4 &&
			      memcmp(got + n2 + n3, l4, n4) == 0,
		      "only the new change is added");
	}
	/* an empty list: accepted, nothing changes */
	CHECK(ntl_store_changes_append(app_store(), list, 0u) == true,
	      "an append of 0 octets is accepted and changes nothing");
	got = get_changes(&len);
	CHECK(len == n2 + n3 + 75u, "the list is unchanged");
}

static void test_changes_chain(void)
{
	uint8_t l[141u];
	size_t n, len = 0, total = 0;
	const uint8_t *got;
	unsigned count = 0, more = 0;

	shim_settings_clear();
	shim_console_clear();
	CHECK(app_store_init() == 0, "the store starts");
	/* wired changes of 141 octets (6 + 71 + 64): 14 are 1974 octets
	 * (8 chunks of 256); the 15th would be 2115, over the 2048 octets of
	 * the store */
	for (unsigned i = 0; i < 14u; i++) {
		n = mk_change(l, (uint16_t)(100u + i), 0x01u, 0u);
		if (!ntl_store_changes_append(app_store(), l, n)) {
			break;
		}
		total += n;
		count++;
	}
	CHECK(count == 14u && total == 1974u,
	      "14 wired changes of 141 octets (1974 octets) fit");
	got = get_changes(&len);
	CHECK(got != NULL && len == total, "changes_get gives all 14");
	n = mk_change(l, 114u, 0x01u, 0u);
	CHECK(ntl_store_changes_append(app_store(), l, n) == false,
	      "the 15th (2115 octets) is refused: a full store");
	got = get_changes(&len);
	CHECK(got != NULL && len == total,
	      "what was there stays readable after a refused append");
	CHECK(app_store_init() == 0, "restart");
	got = get_changes(&len);
	CHECK(got != NULL && len == total,
	      "the 1974 octets are still there after the restart");
	/* a remove of 75 octets does not fit: 1974 + 75 = 2049 > 2048 */
	for (unsigned i = 0; i < 2u; i++) {
		n = mk_change(l, (uint16_t)(200u + i), 0x03u, 0u);
		if (!ntl_store_changes_append(app_store(), l, n)) {
			break;
		}
		more++;
	}
	CHECK(more == 0u, "a remove (2049 octets) does not fit any more");
	got = get_changes(&len);
	CHECK(got != NULL && len == 1974u, "the list is 1974 octets");
	(void)more;
}

static void test_changes_damaged(void)
{
	uint8_t l1[141u], l2[141u], c[CHUNK];
	size_t n1, n2, len = 0, clen = 0;
	const uint8_t *got;

	shim_settings_clear();
	shim_console_clear();
	CHECK(app_store_init() == 0, "the store starts");
	n1 = mk_change(l1, 10u, 0x01u, 1u);
	n2 = mk_change(l2, 11u, 0x01u, 1u);
	CHECK(ntl_store_changes_append(app_store(), l1, n1) &&
		      ntl_store_changes_append(app_store(), l2, n2),
	      "two appends (regions a and b)");

	/* a bit in the chunk of the served region (b) */
	CHECK(shim_settings_get("ntl/b0", c, sizeof(c), &clen), "read b0");
	c[3] ^= 0x01u;
	CHECK(shim_settings_add_value("ntl/b0", c, clen), "a bit of b0 flipped");
	CHECK(app_store_init() == 0, "restart on the damaged chunk");
	got = get_changes(&len);
	CHECK(got != NULL && len == n1 && memcmp(got, l1, n1) == 0,
	      "the damaged list is not used: the list of the other region (125 octets)");

	/* damage the other region too: no changes */
	CHECK(shim_settings_get("ntl/a0", c, sizeof(c), &clen), "read a0");
	c[3] ^= 0x01u;
	CHECK(shim_settings_add_value("ntl/a0", c, clen), "a bit of a0 flipped");
	CHECK(app_store_init() == 0, "restart with both regions damaged");
	got = get_changes(&len);
	CHECK(got == NULL && len == 0u,
	      "no changes when neither region reads sound (never a mixture)");
	/* an append after that: a new list (the store is usable again) */
	CHECK(ntl_store_changes_append(app_store(), l1, n1),
	      "an append on a store without changes");
	got = get_changes(&len);
	CHECK(got != NULL && len == n1 && memcmp(got, l1, n1) == 0,
	      "the new list of one change");

	/* a header whose length is longer than the chunks */
	{
		uint8_t h[12];

		CHECK(shim_settings_get("ntl/h0", h, sizeof(h), &clen) &&
			      clen == 12u,
		      "read h0");
		ntl_put_u32be(h + 4, 1000u);
		ntl_put_u32be(h + 8, crc32(0u, h, 0u));
		CHECK(shim_settings_add_value("ntl/h0", h, 12u),
		      "h0 claims a list of 1000 octets whose chunks are not there");
		CHECK(app_store_init() == 0, "restart");
		got = get_changes(&len);
		CHECK(got == NULL && len == 0u,
		      "a header that does not match its chunks is not used");
	}
}

static void test_changes_bad_list(void)
{
	uint8_t junk[50];

	shim_settings_clear();
	shim_console_clear();
	CHECK(app_store_init() == 0, "the store starts");
	memset(junk, 0x11, sizeof(junk));
	junk[4] = 0x09u; /* no such operation */
	CHECK(ntl_store_changes_append(app_store(), junk, 40u) == false,
	      "a list that is not a list of signed changes is refused");
	CHECK(strstr(shim_console(), "not a list of signed changes") != NULL,
	      "the line names it");
	CHECK(shim_settings_stored() == 0, "nothing was written");
}

static void test_unknown_and_write_error(void)
{
	size_t got;
	uint8_t buf[64];

	shim_settings_clear();
	shim_console_clear();
	CHECK(shim_settings_add("ntl/zz", 5u) &&
		      shim_settings_add("ntl/le/x", 5u),
	      "a key that is not ours and a damaged name");
	CHECK(app_store_init() == 0, "the store starts");
	CHECK(shim_settings_stored() == 2,
	      "a key that is not ours is left alone (not deleted)");
	CHECK(!get_registry(buf, sizeof(buf), &got),
	      "no valid file from a store that holds no registry");

	/* a commit that cannot be written */
	{
		uint8_t file[64];
		size_t n = mk_registry(file, 4u, 0u, 0u);

		shim_settings_save_error(-ENOSPC);
		CHECK(ntl_store_registry_commit(app_store(), file, n, 4u) == false,
		      "a commit that cannot be written is refused");
		CHECK(strstr(shim_console(),
			     "NTL STORE: ntl/rg0 could not be saved") != NULL,
		      "the failed save is on the console");
		CHECK(!get_registry(buf, sizeof(buf), &got),
		      "nothing is served after a failed commit on an empty store");
		shim_settings_save_error(0);
		CHECK(ntl_store_registry_commit(app_store(), file, n, 4u),
		      "the commit works again");
		shim_settings_save_error(-ENOSPC);
		CHECK(ntl_store_registry_commit(app_store(), file, n, 4u) == false,
		      "a commit to the other slot fails");
		CHECK(get_registry(buf, sizeof(buf), &got) && got == n,
		      "the file of before stays readable");
		shim_settings_save_error(0);
	}
}

static void test_init_fails(void)
{
	size_t got;
	uint8_t buf[64];

	shim_settings_clear();
	shim_console_clear();
	CHECK(shim_settings_add("ntl/rg0", 5u), "an entry in the partition");
	shim_settings_init_error(-EDEADLK);
	CHECK(app_store_init() != 0, "the settings init fails: app_store_init() fails");
	CHECK(strstr(shim_console(), "NTL STORE: settings init failed") != NULL,
	      "the line names the failed init");
	CHECK(shim_handler_calls() == 0, "the load never ran");
	CHECK(!get_registry(buf, sizeof(buf), &got) && !get_key(buf) &&
		      get_changes(&got) == NULL,
	      "there is no store: every operation answers false");
	{
		uint8_t file[64];
		size_t n = mk_registry(file, 1u, 0u, 0u);

		CHECK(ntl_store_registry_commit(app_store(), file, n, 1u) == false,
		      "a commit is refused");
	}
	shim_settings_init_error(0);
}

int main(void)
{
	test_empty();
	test_registry_commit();
	test_registry_version_wrap();
	test_registry_damaged_slot();
	test_registry_limits();
	test_platform_key();
	test_changes();
	test_changes_chain();
	test_changes_damaged();
	test_changes_bad_list();
	test_unknown_and_write_error();
	test_init_fails();

	if (g_fail == 0) {
		printf("all checks passed\n");
		return 0;
	}
	printf("%d check(s) failed\n", g_fail);
	return 1;
}
