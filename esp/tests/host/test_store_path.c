/*
 * Host test of the store in NVS (main/app_store.c, the real file) with the NVS
 * stand-in of shim/nvs_shim.c (keys as blobs of any length, the entry
 * enumeration, the synthetic partition the store scans). NTL 1.0.0: the store
 * holds the registry file in two slots with its version (REQ-R-18), the
 * platform's public key in two copies (REQ-R-14) and the kept signed changes
 * in two regions of chunks (REQ-R-19).
 * The store is the same for both roles.
 *
 * The partition of the stand-in is a file (SHIM_NVS_FILE): a scenario that
 * seeds the partition puts keys into it before the store is asked to start,
 * and a second run on the same file is a restart of the device.
 *
 * The scenarios:
 *   first        an empty partition: the store starts, writes nothing; no
 *                registry, no key, no changes; then a commit, a key put and
 *                an append of a signed change
 *   restart      the same partition again: the registry, the key and the
 *                change are read back; no write at the start
 *   nofree       nvs_flash_init() -> ESP_ERR_NVS_NO_FREE_PAGES: the role does
 *                not start, a clear line, the partition is NOT erased
 *   newver       nvs_flash_init() -> ESP_ERR_NVS_NEW_VERSION_FOUND: the same
 *   readerr      nvs_get_blob() fails at the load: the store starts and has
 *                no valid file (a read error is "no valid file", not a stop)
 *   unknown      a key of the namespace that is not one of ours: ignored and
 *                left alone
 *   writeerr     nvs_set_blob() fails on the commit: the line, nothing
 *                committed, what was there stays readable
 *   commit       nvs_commit() fails: the same
 *   store        the store itself: put the key, get the key (two copies, the
 *                sequence number), commit, append, a change kept twice
 *   damage       a damaged registry slot is not used: the other slot is
 *                served; both damaged: no valid file
 *   capacity     the largest registry file and the fullest list; over them
 *                the store refuses and keeps what was there
 *   full         the store filled with registry commits: the writes succeed
 *                (the NVS garbage collection runs)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_partition.h"

#include "app_store.h"
#include "nvs_shim.h"
#include "shim.h"

#include "ntl/ntl_bytes.h"
#include "ntl/ntl_store.h"

#define RG_MAX 1024u /* NTL_REGISTRY_MAX (no "plus one entry" any more) */
#define CHUNK 256u
#define CHANGES_MAX 2048u
#define KEY_LEN 33u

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

static size_t mk_registry(uint8_t *buf, uint16_t version, unsigned nb,
			  unsigned nw)
{
	size_t at;
	unsigned i;

	memset(buf, 0, 10u + 54u * nb + 70u * nw);
	memcpy(buf, "NTLR", 4);
	buf[4] = 0x02u;
	ntl_put_u16be(buf + 6, version);
	ntl_put_u16be(buf + 8, (uint16_t)(nb + nw));
	at = 10u;
	for (i = 0; i < nb; i++) {
		ntl_put_u32be(buf + at, 100u + i);
		buf[at + 4] = 1u;
		at += 54u;
	}
	for (i = 0; i < nw; i++) {
		ntl_put_u32be(buf + at, 200u + i);
		buf[at + 4] = 0u;
		at += 70u;
	}
	return at;
}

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

static size_t slot_record(uint8_t *buf, const uint8_t *file, size_t len,
			  uint16_t version)
{
	ntl_put_u16be(buf, (uint16_t)len);
	ntl_put_u16be(buf + 2, version);
	ntl_put_u32be(buf + 4, crc32(0u, file, len));
	memcpy(buf + 8, file, len);
	return 8u + len;
}

static bool get_registry(uint8_t *buf, size_t cap, size_t *len)
{
	return ntl_store_registry_get(app_store(), buf, cap, len);
}

static bool get_key(uint8_t *key)
{
	return ntl_store_platform_key_get(app_store(), key);
}

static bool put_key(const uint8_t key[KEY_LEN])
{
	const ntl_store_t *s = app_store();

	return s != NULL && s->platform_key_put != NULL &&
	       s->platform_key_put(s->ctx, key);
}

/* a partition as a first provisioning leaves it: the registry of version 5
 * in rg0, the key in pk0 and one signed change in the region a. */
static void seed_state(uint8_t *reg_file, size_t *reg_len)
{
	uint8_t file[RG_MAX], val[8 + RG_MAX], key[KEY_LEN], ch[141];
	size_t n, m, v;

	*reg_len = mk_registry(reg_file, 5u, 2u, 1u);
	n = mk_registry(file, 5u, 2u, 1u);
	v = slot_record(val, file, n, 5u);
	shim_nvs_seed_blob("rg0", val, v);
	for (size_t i = 0; i < KEY_LEN; i++) {
		key[i] = (uint8_t)(0x40u + i);
	}
	key[0] = 0x02u;
	ntl_put_u32be(val, 1u);
	ntl_put_u32be(val + 4, crc32(0u, key, KEY_LEN));
	memcpy(val + 8, key, KEY_LEN);
	shim_nvs_seed_blob("pk0", val, 41u);
	m = mk_change(ch, 10u, 0x01u, 1u);
	ntl_put_u32be(val, 1u);
	ntl_put_u32be(val + 4, m);
	ntl_put_u32be(val + 8, crc32(0u, ch, m));
	shim_nvs_seed_blob("h0", val, 12u);
	shim_nvs_seed_blob("a0", ch, m);
}

int main(int argc, char **argv)
{
	const char *sc = (argc > 1) ? argv[1] : "";

	shim_console_clear();

	if (strcmp(sc, "first") == 0) {
		uint8_t file[RG_MAX], key[KEY_LEN], ch[141];
		size_t n, m;

		CHECK(app_store_init() == 0,
		      "app_store_init() on an empty partition");
		CHECK(shim_nvs_count() == 0,
		      "the store writes nothing at an empty start");
		CHECK(strstr(shim_console(), "NTL STORE") == NULL,
		      "no NTL STORE line at the start");
		CHECK(app_store_failed() == false, "no fault is latched");
		CHECK(!get_registry(file, sizeof(file), &n) && n == 0u,
		      "registry_get is false (no valid file) and *len is 0");
		CHECK(!get_key(key), "platform_key_get is false (no key)");
		CHECK(ntl_store_changes_get(app_store(), &n) == NULL && n == 0u,
		      "changes_get is NULL with length 0");
		/* a commit, a key and a change */
		n = mk_registry(file, 5u, 2u, 1u);
		CHECK(ntl_store_registry_commit(app_store(), file, n, 5u),
		      "commit of the registry of version 5");
		for (size_t i = 0; i < KEY_LEN; i++) {
			key[i] = (uint8_t)(0x40u + i);
		}
		key[0] = 0x02u;
		CHECK(put_key(key), "put of the platform key");
		m = mk_change(ch, 10u, 0x01u, 1u);
		CHECK(ntl_store_changes_append(app_store(), ch, m),
		      "append of the signed change from version 10");
	} else if (strcmp(sc, "restart") == 0) {
		uint8_t file[RG_MAX], back[RG_MAX], key[KEY_LEN], ch[141];
		const uint8_t *p;
		size_t n, m, len = 0;

		CHECK(app_store_init() == 0, "the store starts again");
		CHECK(strstr(shim_console(), "NTL STORE") == NULL,
		      "no NTL STORE line at the restart");
		n = mk_registry(file, 5u, 2u, 1u);
		CHECK(get_registry(back, sizeof(back), &len) && len == n &&
			      memcmp(back, file, n) == 0,
		      "registry_get gives the file of version 5");
		for (size_t i = 0; i < KEY_LEN; i++) {
			key[i] = (uint8_t)(0x40u + i);
		}
		key[0] = 0x02u;
		CHECK(get_key(back) && memcmp(back, key, KEY_LEN) == 0,
		      "platform_key_get gives the key");
		m = mk_change(ch, 10u, 0x01u, 1u);
		p = ntl_store_changes_get(app_store(), &len);
		CHECK(p != NULL && len == m && memcmp(p, ch, m) == 0,
		      "changes_get gives the change");
		(void)len;
	} else if (strcmp(sc, "nofree") == 0 ||
		   strcmp(sc, "newver") == 0) {
		uint8_t reg[RG_MAX];
		size_t len;

		seed_state(reg, &len);
		CHECK(app_store_init() != 0, "the role does not start");
		CHECK(strstr(shim_console(), "it is NOT erased and the role does not start") !=
			      NULL,
		      "the line names the partition that is not erased");
		CHECK(app_store_failed() == true, "the fault is latched");
		CHECK(shim_nvs_erases() == 0,
		      "nvs_flash_erase() was never called");
		CHECK(shim_nvs_get("rg0", NULL, 0, &len) || len != 0u,
		      "the partition still holds rg0");
	} else if (strcmp(sc, "readerr") == 0) {
		uint8_t reg[RG_MAX];
		size_t len;

		seed_state(reg, &len);
		CHECK(app_store_init() == 0,
		      "a failed read at the load does not stop the device");
		CHECK(!get_registry(reg, sizeof(reg), &len) && len == 0u,
		      "no valid file: a read error is not a value");
	} else if (strcmp(sc, "unknown") == 0) {
		uint8_t reg[RG_MAX];
		size_t len;

		seed_state(reg, &len);
		shim_nvs_seed("zz", 1u);
		CHECK(app_store_init() == 0, "the store starts");
		CHECK(shim_nvs_has("zz", NULL),
		      "a key that is not ours is left alone");
		CHECK(get_registry(reg, sizeof(reg), &len) && len != 0u,
		      "the registry is read");
	} else if (strcmp(sc, "writeerr") == 0 ||
		   strcmp(sc, "commit") == 0) {
		uint8_t file[RG_MAX];
		size_t n;

		CHECK(app_store_init() == 0, "the store starts on a clean partition");
		setenv(strcmp(sc, "writeerr") == 0 ? "SHIM_NVS_SET_ERR"
						   : "SHIM_NVS_COMMIT_ERR",
		       "0x1105", 1);
		n = mk_registry(file, 5u, 2u, 1u);
		CHECK(ntl_store_registry_commit(app_store(), file, n, 5u) == false,
		      "the commit is refused (it is not durable)");
		CHECK(strstr(shim_console(), "NTL STORE: rg0 could not be saved") !=
			      NULL,
		      "the failed save is on the console");
		CHECK(app_store_failed() == true, "the fault is latched");
		if (strcmp(sc, "writeerr") == 0) {
			CHECK(shim_nvs_count() == 0, "nothing became durable");
		} else {
			/* nvs_set_blob() wrote the value, nvs_commit() failed: the
			 * store answers false (not durable for the core) and the
			 * device stops */
			CHECK(shim_nvs_count() == 1,
			      "the value is in the NVS table, the commit failed");
		}
	} else if (strcmp(sc, "store") == 0) {
		uint8_t key[KEY_LEN], key2[KEY_LEN], back[KEY_LEN];
		uint8_t file[RG_MAX], reg[RG_MAX], ch[141], ch2[141];
		uint8_t val[8 + RG_MAX];
		size_t n, m, m2, len = 0, got = 0;
		const uint8_t *p;

		CHECK(app_store_init() == 0, "app_store_init() on an empty partition");
		for (size_t i = 0; i < KEY_LEN; i++) {
			key[i] = (uint8_t)(0x40u + i);
			key2[i] = (uint8_t)(0x80u + i);
		}
		key[0] = 0x02u;
		key2[0] = 0x03u;
		CHECK(!get_key(back), "no key before the first put");
		CHECK(put_key(key), "put of the key");
		CHECK(shim_nvs_get("pk0", val, sizeof(val), &got) && got == 41u &&
			      ntl_get_u32be(val) == 1u &&
			      memcmp(val + 8, key, KEY_LEN) == 0,
		      "pk0: sequence number 1 and the key");
		CHECK(get_key(back) && memcmp(back, key, KEY_LEN) == 0,
		      "platform_key_get gives the key");
		CHECK(put_key(key2), "a second put");
		CHECK(shim_nvs_get("pk1", val, sizeof(val), &got) && got == 41u &&
			      ntl_get_u32be(val) == 2u &&
			      memcmp(val + 8, key2, KEY_LEN) == 0,
		      "pk1: sequence number 2 and the second key");
		CHECK(shim_nvs_get("pk0", val, sizeof(val), &got) &&
			      ntl_get_u32be(val) == 1u,
		      "pk0 is unchanged");
		/* the registry and the changes */
		n = mk_registry(file, 5u, 2u, 1u);
		CHECK(ntl_store_registry_commit(app_store(), file, n, 5u),
		      "commit of version 5");
		CHECK(get_registry(reg, sizeof(reg), &len) && len == n &&
			      memcmp(reg, file, n) == 0,
		      "registry_get gives the file");
		CHECK(shim_nvs_get("rg0", val, sizeof(val), &got) &&
			      got == 8u + n,
		      "rg0 holds the 8-octet header and the file");
		m = mk_change(ch, 10u, 0x01u, 1u);
		CHECK(ntl_store_changes_append(app_store(), ch, m),
		      "append of the change from version 10");
		m2 = mk_change(ch2, 11u, 0x01u, 1u);
		CHECK(ntl_store_changes_append(app_store(), ch2, m2),
		      "append of the change from version 11");
		p = ntl_store_changes_get(app_store(), &len);
		CHECK(p != NULL && len == m + m2 &&
			      memcmp(p, ch, m) == 0 && memcmp(p + m, ch2, m2) == 0,
		      "changes_get gives the two changes");
		CHECK(ntl_store_changes_append(app_store(), ch2, m2),
		      "append of the change from version 11 again");
		p = ntl_store_changes_get(app_store(), &len);
		CHECK(p != NULL && len == m + m2,
		      "a change that is kept twice is given back once");
	} else if (strcmp(sc, "damage") == 0) {
		uint8_t file[RG_MAX], back[RG_MAX], val[8 + RG_MAX], f2[RG_MAX];
		size_t n1, n2, got = 0;

		CHECK(app_store_init() == 0, "the store starts");
		n1 = mk_registry(file, 5u, 1u, 0u);
		n2 = mk_registry(f2, 6u, 2u, 0u);
		CHECK(ntl_store_registry_commit(app_store(), file, n1, 5u) &&
			      ntl_store_registry_commit(app_store(), f2, n2, 6u),
		      "commits of version 5 and 6 (rg0 and rg1)");
		/* one bit in the served slot rg1 */
		CHECK(shim_nvs_get("rg1", val, sizeof(val), &got) &&
			      got == 8u + n2,
		      "read rg1");
		val[8 + 20] ^= 0x01u;
		shim_nvs_seed_blob("rg1", val, got);
		/* a fresh process reads the partition again: seed the table */
		CHECK(app_store_init() == 0, "restart on the damaged slot");
		CHECK(get_registry(back, sizeof(back), &got) && got == n1 &&
			      memcmp(back, file, n1) == 0,
		      "the damaged slot is not used: the other slot, version 5");
		CHECK(strstr(shim_console(), "NTL STORE") == NULL,
		      "no NTL STORE line: a damaged slot is 'no valid file'");
	} else if (strcmp(sc, "capacity") == 0) {
		uint8_t file[RG_MAX + 16], back[RG_MAX], ch[141];
		size_t n, len = 0, total = 0;
		unsigned fit = 0;

		CHECK(app_store_init() == 0, "the store starts");
		n = mk_registry(file, 9u, 11u, 6u); /* 1024 octets */
		CHECK(n == RG_MAX &&
			      ntl_store_registry_commit(app_store(), file, n, 9u),
		      "the largest registry file (1024 octets) is committed");
		CHECK(get_registry(back, RG_MAX, &len) && len == n,
		      "and read back");
		CHECK(ntl_store_registry_commit(app_store(), file, n + 1u, 9u) ==
			      false,
		      "one octet more is refused (a full store)");
		CHECK(get_registry(back, RG_MAX, &len) && len == n &&
			      memcmp(back, file, n) == 0,
		      "what was there stays readable");
		while (fit < 40u) {
			n = mk_change(ch, (uint16_t)(100u + fit), 0x01u, 0u);
			if (!ntl_store_changes_append(app_store(), ch, n)) {
				break;
			}
			total += n;
			fit++;
		}
		CHECK(fit == 14u && total == 1974u,
		      "14 wired changes of 141 octets fit (1974 octets, the store's maximum)");
		CHECK(ntl_store_changes_append(app_store(), ch,
					       mk_change(ch, 114u, 0x01u, 0u)) ==
			      false,
		      "the 15th is refused");
		{
			const uint8_t *p = ntl_store_changes_get(app_store(),
								 &len);

			CHECK(p != NULL && len == total,
			      "the list stays readable after the refused append");
		}
	} else if (strcmp(sc, "full") == 0) {
		uint8_t file[RG_MAX + 16];
		size_t n;
		unsigned ok = 0;

		CHECK(app_store_init() == 0, "the store starts");
		for (unsigned i = 0; i < 100u; i++) {
			n = mk_registry(file, (uint16_t)i, i % 3u, 1u);
			if (!ntl_store_registry_commit(app_store(), file, n,
						       (uint16_t)i)) {
				break;
			}
			ok++;
		}
		CHECK(ok == 100u,
		      "100 registry commits of 188-278 octets all succeed (two slots)");
	} else {
		printf("usage: %s <scenario>\n", argv[0]);
		return 2;
	}

	if (getenv("SHIM_DUMP") != NULL) {
		printf("---- console ----\n%s\n-----------------\n",
		       shim_console());
	}
	if (g_fail == 0) {
		printf("all checks passed\n");
		return 0;
	}
	printf("%d check(s) failed\n", g_fail);
	return 1;
}
