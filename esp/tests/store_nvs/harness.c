/* the fault injection with the real code of the ESP32-C6
 * store.
 *
 * The real esp/main/app_store.c on the real ESP-IDF v6.1.1 NVS
 * sources (components/nvs_flash/src) on a RAM partition (sim.c): 6 pages of
 * 4096 octets (the "nvs" partition of the project, 0x6000), erase value 0xff,
 * a write clears bits only. The sweeps are those of the Nordic harness
 * (nordic/tests/store_nvs/harness.c) with the same truth and the same
 * breach rules (see there); only the boot
 * differs (nvs_flash_deinit() then app_store_init()).
 *
 * The store of 1.0.0 holds the registry file (two slots), the platform's key
 * (two copies) and the kept signed changes (two regions of chunks). The truth
 * of a sweep is the committed state: the registry file that was committed and
 * the list of signed changes that was appended. A breach is:
 *  - a registry served that is not exactly one of the files the store could
 *    hold (version and octets together: a mixture is a breach), or "no valid
 *    file" where a valid file had to survive;
 *  - a list of changes served that is not exactly one of the lists the sweep
 *    allows, or no list where one had to survive.
 *
 * The sweeps:
 *  1. the flow: a blank start (no write), commit the registry, append
 *     changes, restart (no write) and read them back;
 *  2. fill: 200 registry commits (the garbage collection of NVS runs), then a
 *     list of changes and a registry of the largest size; the number of
 *     changes that fit is counted;
 *  3. damage: every octet of the partition, three patterns (0x00, 0xFF, one
 *     bit); three boots in a row after each damage, each checked: a registry
 *     or no valid file, the list, the list of before, or no list;
 *  4. power cut before every single flash operation of a registry commit (and
 *     of the GC it runs), with g_sim_torn = 0, 4 and 8: the registry is the
 *     file of version n or of n + 1, never a mixture and never "no valid
 *     file";
 *  5. power cut before every operation of a changes append (one chunk, two
 *     chunks, and a list with a duplicate), torn 0, 4, 8: the list of before
 *     or the new one;
 *  6. power cut at every operation from the blank partition to the end of the
 *     first commit; counted;
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nvs.h"
#include "nvs_flash.h"

#include "app_store.h"
#include "ntl/ntl_bytes.h"
#include "ntl/ntl_store.h"
#include "sim.h"

extern esp_err_t nvs_flash_deinit(void);

/* the largest geometry of the sweeps: 16 sectors of 4096 octets */
#define SIM_MAX (16u * 4096u)

#define RG_MAX 1024u /* NTL_REGISTRY_MAX (no "plus one entry" any more) */
#define CHUNK 256u
#define CHANGES_MAX 2048u
#define NBOOT 3
#define FILL_N 300u
#define PHY_EVERY 20u

struct val {
	size_t len;
	uint8_t b[CHANGES_MAX > RG_MAX ? CHANGES_MAX : RG_MAX];
};

/* the answers a boot may give without being a breach */
struct truth {
	struct val reg[2];
	int nreg;          /* acceptable registry files */
	bool reg_none_ok;  /* "no valid file" is acceptable */
	struct val chg[2];
	int nchg;          /* acceptable lists (a list of 0 octets: no list) */
	bool chg_empty_ok; /* "no changes" is acceptable */
	struct val key[2];
	int nkey;          /* acceptable platform keys (33 octets) */
	bool key_none_ok;  /* "no platform key" is acceptable */
	bool stop_bad;     /* the boot must not fail */
};

static uint32_t n_continues, n_stops, n_breaches, n_mixed;
static uint32_t dbg_stops;
static char last_stop_console[400];
static uint32_t g_bad_checks;
static uint32_t phy_writes, phy_bytes, phy_erases, phy_calls;

/* ---- building the values -------------------------------------------------- */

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

static void val_set(struct val *v, const uint8_t *b, size_t len)
{
	if (len > sizeof(v->b)) {
		printf("FAIL: val_set of %zu octets\n", len);
		g_bad_checks++;
		return;
	}
	memcpy(v->b, b, len);
	v->len = len;
}

/* ---- a boot and the check of what it gives -------------------------------- */

static int boot(void)
{
	(void)nvs_flash_deinit();
	sim_console_clear();
	return app_store_init();
}

/* a value described for a breach line: its length, the version if it is a
 * registry file, and its first 8 octets */
static void desc_val(const struct val *v, char *out, size_t cap)
{
	int at = 0;

	if (v->len == 0u) {
		at += snprintf(out + at, cap - (size_t)at, "none");
	} else if (v->len >= 10u && memcmp(v->b, "NTLR", 4) == 0 &&
		   v->b[4] == 0x02u) {
		at += snprintf(out + at, cap - (size_t)at,
			       "registry v%u, %zu octets",
			       (unsigned)ntl_get_u16be(v->b + 6), v->len);
	} else {
		at += snprintf(out + at, cap - (size_t)at, "%zu octets",
			       v->len);
	}
	for (int i = 0; i < 8 && (size_t)i < v->len; i++) {
		at += snprintf(out + at, cap - (size_t)at, " %02x", v->b[i]);
	}
}

/* what was read, for a breach line: length, the version of a registry file,
 * the first 8 octets */
static void desc_read(const uint8_t *b, size_t len, char *out, size_t cap)
{
	int at = 0;

	if (len >= 10u && memcmp(b, "NTLR", 4) == 0 && b[4] == 0x02u) {
		at += snprintf(out + at, cap - (size_t)at,
			       "registry v%u, %zu octets",
			       (unsigned)ntl_get_u16be(b + 6), len);
	} else {
		at += snprintf(out + at, cap - (size_t)at, "%zu octets", len);
	}
	for (int i = 0; i < 8 && (size_t)i < len; i++) {
		at += snprintf(out + at, cap - (size_t)at, " %02x", b[i]);
	}
}

/* 0 = the answers are sound, 1 = a breach; why = what was expected and what
 * was read */
static int check_once(const struct truth *t, bool *stopped, char *why,
		      size_t whycap)
{
	uint8_t buf[RG_MAX];
	uint8_t k[33];
	const uint8_t *p;
	size_t len = 0;
	const ntl_store_t *s;
	bool match;

	*stopped = false;
	if (boot() != 0) {
		*stopped = true;
		snprintf(last_stop_console, sizeof(last_stop_console), "%s",
			 sim_console());
		if (t->stop_bad) {
			snprintf(why, whycap, "the store stopped: %s",
				 sim_console());
			return 1;
		}
		return 0;
	}
	s = app_store();
	if (ntl_store_registry_get(s, buf, sizeof(buf), &len)) {
		match = false;
		for (int i = 0; i < t->nreg; i++) {
			if (len == t->reg[i].len &&
			    memcmp(buf, t->reg[i].b, len) == 0) {
				match = true;
			}
		}
		if (!match) {
			char e[512], r[256];
			int at = 0;

			for (int i = 0; i < t->nreg; i++) {
				char one[200];

				desc_val(&t->reg[i], one, sizeof(one));
				at += snprintf(e + at, sizeof(e) - (size_t)at,
					       "%s%s", i ? " or " : "", one);
			}
			if (t->reg_none_ok) {
				snprintf(e + at, sizeof(e) - (size_t)at,
					 "%sno valid file", at ? " or " : "");
			}
			desc_read(buf, len, r, sizeof(r));
			snprintf(why, whycap,
				 "registry: expected %s; read %s", e, r);
			return 1;
		}
	} else if (!t->reg_none_ok) {
		char e[512];
		int at = 0;

		for (int i = 0; i < t->nreg; i++) {
			char one[200];

			desc_val(&t->reg[i], one, sizeof(one));
			at += snprintf(e + at, sizeof(e) - (size_t)at,
				       "%s%s", i ? " or " : "", one);
		}
		snprintf(why, whycap,
			 "registry: expected %s; read no valid file", e);
		return 1;
	}
	p = ntl_store_changes_get(s, &len);
	if (p == NULL || len == 0u) {
		bool ok = t->chg_empty_ok;

		for (int i = 0; i < t->nchg; i++) {
			if (t->chg[i].len == 0u) {
				ok = true;
			}
		}
		if (!ok) {
			char e[512];
			int at = 0;

			for (int i = 0; i < t->nchg; i++) {
				char one[200];

				desc_val(&t->chg[i], one, sizeof(one));
				at += snprintf(e + at, sizeof(e) - (size_t)at,
					       "%s%s", i ? " or " : "", one);
			}
			snprintf(why, whycap,
				 "changes: expected %s; read no changes", e);
			return 1;
		}
	} else {
		match = false;
		for (int i = 0; i < t->nchg; i++) {
			if (len == t->chg[i].len &&
			    memcmp(p, t->chg[i].b, len) == 0) {
				match = true;
			}
		}
		if (!match) {
			char e[512], r[256];
			int at = 0;

			for (int i = 0; i < t->nchg; i++) {
				char one[200];

				desc_val(&t->chg[i], one, sizeof(one));
				at += snprintf(e + at, sizeof(e) - (size_t)at,
					       "%s%s", i ? " or " : "", one);
			}
			desc_read(p, len, r, sizeof(r));
			snprintf(why, whycap,
				 "changes: expected %s; read %s", e, r);
			return 1;
		}
	}
	if (ntl_store_platform_key_get(s, k)) {
		match = false;
		for (int i = 0; i < t->nkey; i++) {
			if (t->key[i].len == 33u &&
			    memcmp(k, t->key[i].b, 33u) == 0) {
				match = true;
			}
		}
		if (!match) {
			char e[512], r[256];
			int at = 0;

			for (int i = 0; i < t->nkey; i++) {
				char one[200];

				desc_val(&t->key[i], one, sizeof(one));
				at += snprintf(e + at, sizeof(e) - (size_t)at,
					       "%s%s", i ? " or " : "", one);
			}
			if (t->key_none_ok) {
				snprintf(e + at, sizeof(e) - (size_t)at,
					 "%sno key", at ? " or " : "");
			}
			desc_read(k, 33u, r, sizeof(r));
			snprintf(why, whycap,
				 "platform key: expected %s; read %s", e, r);
			return 1;
		}
	} else if (!t->key_none_ok) {
		char e[512];
		int at = 0;

		for (int i = 0; i < t->nkey; i++) {
			char one[200];

			desc_val(&t->key[i], one, sizeof(one));
			at += snprintf(e + at, sizeof(e) - (size_t)at,
				       "%s%s", i ? " or " : "", one);
		}
		snprintf(why, whycap,
			 "platform key: expected %s; read no key", e);
		return 1;
	}
	return 0;
}

/* NBOOT boots in a row, each checked: 0 = sound, 1 = breach on some boot.
 * *stopped = the first boot stopped; *mixed = the boots disagreed; why = the
 * reason of the first breach. */
static int check_boots(const struct truth *t, bool *stopped, bool *mixed,
		       char *why, size_t whycap)
{
	bool first = false;
	int bad = 0;

	*stopped = false;
	*mixed = false;
	if (why != NULL && whycap > 0u) {
		why[0] = '\0';
	}
	for (int b = 0; b < NBOOT; b++) {
		bool stop_b = false;
		char w[600];

		if (check_once(t, &stop_b, w, sizeof(w))) {
			if (!bad && why != NULL) {
				snprintf(why, whycap, "%s", w);
			}
			bad = 1;
		}
		if (b == 0) {
			first = stop_b;
			*stopped = stop_b;
		} else if (stop_b != first) {
			*mixed = true;
		}
	}
	return bad;
}

/* One case of a sweep: NBOOT boots, counted. */
/* 0 = continues with a sound answer, 1 = stopped, 2 = breach */
static int note(const char *what, size_t pos, const struct truth *t,
		uint32_t *cont, uint32_t *stop, uint32_t *br)
{
	bool stopped = false, mixed = false;
	char why[600] = "";
	int bad = check_boots(t, &stopped, &mixed, why, sizeof(why));

	if (mixed) {
		n_mixed++;
	}
	if (stopped) {
		(*stop)++;
		n_stops++;
		if (*stop <= 2u) {
			printf("STOP %s at %zu: %s\n", what, pos,
			       last_stop_console);
		}
		return 1;
	}
	if (bad) {
		(*br)++;
		n_breaches++;
		if (*br <= 3u) {
			printf("BREACH %s at %zu: %s\n", what, pos, why);
		}
		return 2;
	}
	(*cont)++;
	n_continues++;
	return 0;
}

/* ---- the radio driver's calibration in the same partition ---------------- */

static int phy_write_q(uint32_t n)
{
	nvs_handle_t h;
	uint8_t data[1904];
	uint8_t mac[6];
	esp_err_t err;

	err = nvs_open("phy", NVS_READWRITE, &h);
	if (err != ESP_OK) {
		return (int)err;
	}
	memset(data, 0x5a, sizeof(data));
	memcpy(data, &n, sizeof(n));
	memset(mac, 0x66, sizeof(mac));
	memcpy(mac, &n, sizeof(n));
	err = nvs_set_blob(h, "cal_data", data, sizeof(data));
	if (err == ESP_OK) {
		err = nvs_set_blob(h, "cal_mac", mac, sizeof(mac));
	}
	if (err == ESP_OK) {
		err = nvs_set_u32(h, "cal_version", 345u);
	}
	if (err == ESP_OK) {
		err = nvs_commit(h);
	}
	nvs_close(h);
	return (int)err;
}

static int phy_write(uint32_t n)
{
	int err = phy_write_q(n);

	if (err != 0) {
		printf("FAIL: phy write %u (err %d): %s\n", (unsigned)n, err,
		       sim_console());
		return -1;
	}
	return 0;
}

/* the octets of a filled image by what they are: 0 = pages, entry tables and
 * the store's own items, 1 = the payload entries of a live multi-entry item
 * (the driver's calibration data), 2 = the header of an item of the driver's
 * namespace "phy". */
static uint8_t pos_class[SIM_MAX];

static void classify(const uint8_t *img)
{
	memset(pos_class, 0, sizeof(pos_class));
	for (uint32_t pg = 0; pg < SIM_SECTORS; pg++) {
		const uint8_t *p = img + (size_t)pg * SIM_SECTOR;
		size_t base = (size_t)pg * SIM_SECTOR;

		for (uint32_t i = 0; i < 126u;) {
			uint8_t st = (uint8_t)((p[32u + i / 4u] >>
						((i % 4u) * 2u)) & 3u);
			const uint8_t *e = p + 64u + (size_t)i * 32u;
			uint8_t span = e[2];

			if (st != 2u) {
				i++;
				continue;
			}
			if (e[0] == 2u) { /* the driver's namespace "phy" */
				for (size_t k = 0; k < 32u; k++) {
					pos_class[base + 64u +
						  (size_t)i * 32u + k] = 2;
				}
			}
			for (uint32_t j = i + 1u; j < i + span; j++) {
				for (size_t k = 0; k < 32u; k++) {
					pos_class[base + 64u +
						  (size_t)j * 32u + k] = 1;
				}
			}
			i += span;
		}
	}
}

static size_t flash_used(void)
{
	size_t used = 0;

	for (size_t i = 0; i < sim_size(); i++) {
		if (((const uint8_t *)sim_flash())[i] != 0xff) {
			used++;
		}
	}
	return used;
}

/* ---- the committed states used by the sweeps ------------------------------ */

static uint8_t REG_A[RG_MAX + 16], REG_B[RG_MAX + 16], REG_C[RG_MAX + 16];
static size_t REG_A_LEN, REG_B_LEN, REG_C_LEN;
static uint8_t L1[141], L2[141], L3[141];
static size_t L1_LEN, L2_LEN, L3_LEN;
static uint8_t LIST12[2 * 141], LIST123[3 * 141], LIST23[2 * 141];
static size_t LIST12_LEN, LIST123_LEN, LIST23_LEN;
/* two platform keys (33 octets: a compressed point, 0x02/0x03 and 32 octets) */
static uint8_t K1[33], K2[33];

static void build_values(void)
{
	REG_A_LEN = mk_registry(REG_A, 5u, 2u, 1u); /* 188 octets */
	REG_B_LEN = mk_registry(REG_B, 6u, 3u, 1u);
	REG_C_LEN = mk_registry(REG_C, 7u, 4u, 1u);
	L1_LEN = mk_change(L1, 10u, 0x01u, 1u); /* add battery: 125 */
	L2_LEN = mk_change(L2, 11u, 0x01u, 1u);
	L3_LEN = mk_change(L3, 12u, 0x01u, 0u); /* add wired: 141 */
	memcpy(LIST12, L1, L1_LEN);
	memcpy(LIST12 + L1_LEN, L2, L2_LEN);
	LIST12_LEN = L1_LEN + L2_LEN;
	memcpy(LIST123, LIST12, LIST12_LEN);
	memcpy(LIST123 + LIST12_LEN, L3, L3_LEN);
	LIST123_LEN = LIST12_LEN + L3_LEN;
	memcpy(LIST23, L2, L2_LEN);
	memcpy(LIST23 + L2_LEN, L3, L3_LEN);
	LIST23_LEN = L2_LEN + L3_LEN;
}

/* A boot on the RAM flash as it is, no cut. 0 = started. */
static int boot_clean(void)
{
	sim_cut_none();
	return boot();
}

/* The state of the sweeps: registry A (v5) then B (v6) committed, the list
 * L1, L2 appended (list in the region of the last append). The flash image
 * after it is kept in `backup`. */
static void make_state(uint8_t *backup)
{
	sim_erase_all();
	sim_cut_none();
	if (boot_clean() != 0) {
		printf("FAIL: the store does not start for the state\n");
		g_bad_checks++;
		return;
	}
	if (!ntl_store_registry_commit(app_store(), REG_A, REG_A_LEN, 5u) ||
	    !ntl_store_changes_append(app_store(), L1, L1_LEN) ||
	    !ntl_store_registry_commit(app_store(), REG_B, REG_B_LEN, 6u) ||
	    !ntl_store_changes_append(app_store(), L2, L2_LEN) ||
	    app_store()->platform_key_put == NULL ||
	    !app_store()->platform_key_put(NULL, K1)) {
		printf("FAIL: building the state\n");
		g_bad_checks++;
	}
	memcpy(backup, sim_flash(), sim_size());
}

/* the entries of the namespace "ntl" the partition holds */
static int n_entries(void)
{
	nvs_iterator_t it = NULL;
	esp_err_t err = nvs_entry_find(NVS_DEFAULT_PART_NAME, "ntl",
				       NVS_TYPE_ANY, &it);
	int n = 0;

	while (err == ESP_OK && it != NULL) {
		n++;
		err = nvs_entry_next(&it);
	}
	nvs_release_iterator(it);
	return n;
}

/* ---- 1. the flow ---------------------------------------------------------- */

static void sweep_flow(void)
{
	struct truth t;
	uint32_t wr;
	uint8_t buf[RG_MAX];
	size_t len = 0;
	const uint8_t *p;

	sim_erase_all();
	sim_cut_none();
	sim_writes_reset();
	if (app_store_init() != 0) {
		printf("FAIL: the store does not start on a blank partition\n");
		g_bad_checks++;
		return;
	}
	/* one flash operation: the "gc done" ATE the NVS mount writes at the top
	 * of an empty sector (nvs_add_gc_done_ate); the store itself writes
	 * nothing: the subtree is empty */
	printf("blank start: %u flash operations (NVS's gc-done ATE), %d entries of the subtree\n",
	       g_sim_writes, n_entries());
	if (n_entries() != 0) {
		printf("FAIL: the store writes an entry at a blank start\n");
		g_bad_checks++;
	}
	if (!ntl_store_registry_commit(app_store(), REG_A, REG_A_LEN, 5u) ||
	    !ntl_store_changes_append(app_store(), L1, L1_LEN) ||
	    !ntl_store_registry_commit(app_store(), REG_B, REG_B_LEN, 6u) ||
	    !ntl_store_changes_append(app_store(), L2, L2_LEN) ||
	    !app_store()->platform_key_put(NULL, K1)) {
		printf("FAIL: the flow: commit, append and key put\n");
		g_bad_checks++;
	}
	sim_writes_reset();
	if (app_store_init() != 0) {
		printf("FAIL: the flow: restart\n");
		g_bad_checks++;
		return;
	}
	printf("restart on the filled store: %u flash operations, %d entries of the subtree\n",
	       g_sim_writes, n_entries());
	if (g_sim_writes != 0u) {
		printf("FAIL: the store writes at a restart\n");
		g_bad_checks++;
	}
	memset(&t, 0, sizeof(t));
	val_set(&t.reg[0], REG_B, REG_B_LEN);
	t.nreg = 1;
	val_set(&t.chg[0], LIST12, LIST12_LEN);
	t.nchg = 1;
	val_set(&t.key[0], K1, 33u);
	t.nkey = 1;
	{
		bool stopped = false, mixed = false;

		if (check_boots(&t, &stopped, &mixed, NULL, 0) || stopped) {
			printf("FAIL: the state does not read back\n");
			g_bad_checks++;
		}
	}
	{
		uint8_t k[33];

		if (!ntl_store_platform_key_get(app_store(), k) ||
		    memcmp(k, K1, 33u) != 0) {
			printf("FAIL: platform_key_get after the restart\n");
			g_bad_checks++;
		}
	}
	if (!ntl_store_registry_get(app_store(), buf, sizeof(buf), &len) ||
	    len != REG_B_LEN || memcmp(buf, REG_B, REG_B_LEN) != 0) {
		printf("FAIL: registry_get after the restart\n");
		g_bad_checks++;
	}
	p = ntl_store_changes_get(app_store(), &len);
	if (p == NULL || len != LIST12_LEN || memcmp(p, LIST12, len) != 0) {
		printf("FAIL: changes_get after the restart (%zu octets)\n",
		       len);
		g_bad_checks++;
	}
	(void)wr;
}

/* ---- 2. fill: the garbage collection and the capacity --------------------- */

static void sweep_fill(uint8_t *backup)
{
	uint8_t f[RG_MAX + 16], l[141];
	size_t len;
	unsigned n = 0, nfit = 0, total = 0;
	const uint8_t *p;
	struct truth t;
	bool stopped = false, mixed = false;

	sim_erase_all();
	sim_cut_none();
	if (boot_clean() != 0 || phy_write(0u) != 0) {
		printf("FAIL: the store does not start for the fill\n");
		g_bad_checks++;
		return;
	}
	sim_writes_reset();
	for (unsigned i = 0; i < 200u; i++) {
		len = mk_registry(f, (uint16_t)i, i % 3u, 1u);
		if (!ntl_store_registry_commit(app_store(), f, len,
					       (uint16_t)i)) {
			printf("FAIL: commit %u in the fill (writes %u, erases %u)\n",
			       i, g_sim_writes, g_sim_erases);
			g_bad_checks++;
			break;
		}
		n++;
		if (((i + 1u) % PHY_EVERY) == 0u) {
			uint32_t w0 = g_sim_writes, e0 = g_sim_erases;
			uint32_t b0 = g_sim_bytes;

			if (phy_write(i + 1u) != 0) {
				break;
			}
			phy_writes += g_sim_writes - w0;
			phy_erases += g_sim_erases - e0;
			phy_bytes += g_sim_bytes - b0;
			phy_calls++;
		}
	}
	printf("fill: %u registry commits of 188-278 octets (writes %u, page erases %u, %zu of %u octets not erased)\n",
	       n, g_sim_writes, g_sim_erases, flash_used(),
	       (unsigned)sim_size());
	printf("fill: the driver's calibration (cal_data 1904, cal_mac 6, cal_version) written %u times: %u writes, %u octets, %u page erases\n",
	       phy_calls, phy_writes, phy_bytes, phy_erases);
	if (n != 200u || g_sim_erases == 0u) {
		printf("FAIL: the fill did not run the garbage collection\n");
		g_bad_checks++;
	}
	/* the number of changes that fit: wired changes of 141 octets */
	sim_writes_reset();
	while (nfit < 40u) {
		len = mk_change(l, (uint16_t)(100u + nfit), 0x01u, 0u);
		if (!ntl_store_changes_append(app_store(), l, len)) {
			break;
		}
		total += (unsigned)len;
		nfit++;
	}
	printf("capacity: %u changes of 141 octets fit (%u octets, store limit %u); the next is refused\n",
	       nfit, total, CHANGES_MAX);
	if (nfit != 14u || total != 1974u) {
		printf("FAIL: the capacity is not the one of the store\n");
		g_bad_checks++;
	}
	p = ntl_store_changes_get(app_store(), &len);
	if (p == NULL || len != total) {
		printf("FAIL: the list after the fill is %zu octets\n", len);
		g_bad_checks++;
	}
	memcpy(backup, sim_flash(), sim_size());
	memset(&t, 0, sizeof(t));
	val_set(&t.reg[0], f, mk_registry(f, 199u, 199u % 3u, 1u));
	t.nreg = 1;
	t.chg_empty_ok = false;
	val_set(&t.chg[0], p, len);
	t.nchg = 1;
	t.key_none_ok = true; /* no key was put: none may be read */
	if (check_boots(&t, &stopped, &mixed, NULL, 0) || stopped) {
		printf("FAIL: the filled store does not read back\n");
		g_bad_checks++;
	}

	/* the largest registry next to the full list: both committed, restarted */
	len = mk_registry(f, 200u, 11u, 6u); /* 10 + 11*54 + 6*70 = 1024 octets, version 200 */
	if (len != RG_MAX ||
	    !ntl_store_registry_commit(app_store(), f, len, 200u)) {
		printf("FAIL: the largest registry (1024 octets) next to a full list\n");
		g_bad_checks++;
	}
	sim_writes_reset();
	if (boot_clean() != 0) {
		printf("FAIL: restart with the largest registry and the full list\n");
		g_bad_checks++;
	}
	printf("restart with the largest registry and the full list: %u flash operations\n",
	       g_sim_writes);
	memset(&t, 0, sizeof(t));
	val_set(&t.reg[0], f, len);
	t.nreg = 1;
	val_set(&t.chg[0], LIST12, LIST12_LEN); /* not used: only the registry */
	t.nchg = 0;
	t.chg_empty_ok = true;
	{
		uint8_t buf[RG_MAX];
		size_t got = 0;
		const uint8_t *q;

		if (!ntl_store_registry_get(app_store(), buf, sizeof(buf), &got) ||
		    got != len || memcmp(buf, f, len) != 0) {
			printf("FAIL: the largest registry does not read back\n");
			g_bad_checks++;
		}
		q = ntl_store_changes_get(app_store(), &got);
		if (q == NULL || got != 1974u) {
			printf("FAIL: the full list is not there next to the largest registry (%zu)\n",
			       got);
			g_bad_checks++;
		}
	}
}

/* ---- 3. the damage sweep -------------------------------------------------- */

static void sweep_damage(const uint8_t *backup, const struct truth *t)
{
	static uint8_t img[SIM_MAX];
	const uint8_t pats[3] = { 0x00, 0xFF, 0x01 };
	const char *names[3] = { "0x00", "0xFF", "1 bit" };
	uint32_t pos[3] = { 0 }, cont[3] = { 0 }, stop[3] = { 0 }, br[3] = { 0 };
	uint32_t cl_pos[3] = { 0 }, cl_cont[3] = { 0 }, cl_stop[3] = { 0 },
		 cl_br[3] = { 0 };
	const char *cl_names[3] = { "other (pages, tables, the store)",
				    "multi-entry payload",
				    "phy item headers" };
	size_t maxpos = sim_size();

	classify(backup);
	if (getenv("SIM_MAXPOS") != NULL) {
		maxpos = (size_t)strtoul(getenv("SIM_MAXPOS"), NULL, 0);
		if (maxpos > sim_size()) {
			maxpos = sim_size();
		}
	}
	memcpy(img, backup, sim_size());
	for (size_t i = 0; i < maxpos; i++) {
		for (int p = 0; p < 3; p++) {
			uint8_t orig = img[i];
			uint8_t v = (p == 2) ? (uint8_t)(orig ^ 0x01u) : pats[p];
			uint32_t *cp = &cl_cont[pos_class[i]];
			uint32_t *cst = &cl_stop[pos_class[i]];
			uint32_t *cbr = &cl_br[pos_class[i]];
			int out;

			if (v == orig) {
				continue;
			}
			memcpy(sim_flash(), img, sim_size());
			((uint8_t *)sim_flash())[i] = v;
			pos[p]++;
			cl_pos[pos_class[i]]++;
			out = note("damage", i, t, &cont[p], &stop[p],
				   &br[p]);
			if (out == 1) {
				(*cst)++;
			} else if (out == 2) {
				(*cbr)++;
			} else {
				(*cp)++;
			}
		}
	}
	memcpy(sim_flash(), img, sim_size());
	printf("\ndamage sweep (%u boots after each damage):\n", NBOOT);
	for (int p = 0; p < 3; p++) {
		printf("  %-5s positions %u  continue %u  stop %u  breach %u\n",
		       names[p], pos[p], cont[p], stop[p], br[p]);
	}
	printf("  total positions %u  continue %u  stop %u  breach %u  boots-disagreed %u\n",
	       pos[0] + pos[1] + pos[2], cont[0] + cont[1] + cont[2],
	       stop[0] + stop[1] + stop[2], br[0] + br[1] + br[2], n_mixed);
	for (int c = 0; c < 3; c++) {
		printf("  %-30s positions %u  continue %u  stop %u  breach %u\n",
		       cl_names[c], cl_pos[c], cl_cont[c], cl_stop[c],
		       cl_br[c]);
	}
	printf("CALPAY positions=%u continues=%u stops=%u breaches=%u\n",
	       cl_pos[1], cl_cont[1], cl_stop[1], cl_br[1]);
}

/* ---- 4/5. the power-cut sweeps -------------------------------------------- */

/* The truth of a cut sweep: the state of `base` and the new value. */
static void truth_of(const struct truth *base, struct truth *out,
		     const struct val *reg_new, const struct val *chg_new)
{
	*out = *base;
	if (reg_new != NULL && out->nreg < 2) {
		out->reg[out->nreg++] = *reg_new;
	}
	if (chg_new != NULL && out->nchg < 2) {
		out->chg[out->nchg++] = *chg_new;
	}
}

/* Power cut before every flash operation of `op` (a function called after the
 * boot on `backup`), with the torn values. */
static void sweep_cut(const uint8_t *backup, const struct truth *before,
		      const struct val *reg_new, const struct val *chg_new,
		      int kind, const char *what)
/* kind 1: a registry commit of reg_new (its version is in its header);
 * kind 0: an append of the list chg_new */
{
	const uint32_t torn_list[4] = { 0, 4, 8, 16 };

	for (int ti = 0; ti < 4; ti++) {
		uint32_t cont = 0, stop = 0, br = 0, nw = 0;
		struct truth t;

		truth_of(before, &t, reg_new, chg_new);
		g_sim_torn = torn_list[ti];
		for (unsigned k = 1; k <= 400u; k++) {
			memcpy(sim_flash(), backup, sim_size());
			sim_cut_none();
			if (boot() != 0) {
				printf("FAIL: the boot before the cut (%s)\n",
				       what);
				g_bad_checks++;
				break;
			}
			sim_cut_at((int)k);
			if (kind == 1) {
				(void)ntl_store_registry_commit(
					app_store(), reg_new->b, reg_new->len,
					ntl_get_u16be(reg_new->b + 6));
			} else {
				(void)ntl_store_changes_append(
					app_store(), chg_new->b, chg_new->len);
			}
			if (!g_sim_cut_hit) {
				nw = g_sim_writes;
				sim_cut_none();
				break;
			}
			sim_cut_none();
			note(what, k, &t, &cont, &stop, &br);
			nw = k;
		}
		g_sim_torn = 0;
		printf("%s, torn %u: %u ops; cut before each: continue %u  stop %u  breach %u\n",
		       what, (unsigned)torn_list[ti], nw, cont, stop, br);
	}
}

/* 2b. every single bit of every page state word (4 octets at the start of each
 * page). The state is not part of the page header's CRC-32, so a bit flip in
 * it is not seen by the CRC: FULL -> FREEING is the case the store has to
 * catch by itself. */
static void sweep_state_bits(const uint8_t *backup, const struct truth *t)
{
	uint32_t pos = 0, cont = 0, stop = 0, br = 0;

	for (int pg = 0; pg < (int)SIM_SECTORS; pg++) {
		size_t base = (size_t)pg * SIM_SECTOR;
		uint32_t st = (uint32_t)backup[base] |
			      (uint32_t)backup[base + 1] << 8 |
			      (uint32_t)backup[base + 2] << 16 |
			      (uint32_t)backup[base + 3] << 24;

		for (int bit = 0; bit < 32; bit++) {
			uint32_t ns = st ^ (1u << bit);
			uint8_t *f;

			memcpy(sim_flash(), backup, sim_size());
			f = (uint8_t *)sim_flash() + base;
			f[0] = (uint8_t)(ns & 0xffu);
			f[1] = (uint8_t)((ns >> 8) & 0xffu);
			f[2] = (uint8_t)((ns >> 16) & 0xffu);
			f[3] = (uint8_t)((ns >> 24) & 0xffu);
			pos++;
			(void)note("state bit", (size_t)pg * 32u + (size_t)bit,
				   t, &cont, &stop, &br);
		}
	}
	memcpy(sim_flash(), backup, sim_size());
	printf("state word, every single bit (%d pages x 32 bits): positions %u  continue %u  stop %u  breach %u\n",
	       (int)SIM_SECTORS, pos, cont, stop, br);
	printf("STATEBITS positions=%u continues=%u stops=%u breaches=%u\n", pos,
	       cont, stop, br);
}

/* 3c. a power cut before every operation of a calibration write: the store
 * must start again and serve the same values. */
static void sweep_phy_cut(const uint8_t *backup, const struct truth *t)
{
	const uint32_t torn[4] = { 0, 4, 8, 16 };
	uint32_t ops;

	memcpy(sim_flash(), backup, sim_size());
	sim_cut_none();
	sim_writes_reset();
	if (boot() != 0 || phy_write(9001u) != 0) {
		printf("FAIL: phy write before its cut sweep\n");
		g_bad_checks++;
		return;
	}
	ops = g_sim_ops;
	printf("phy write (cal_data 1904 octets, cal_mac 6, cal_version): %u ops (%u octets)\n",
	       ops, g_sim_bytes);
	for (uint32_t ti = 0; ti < 4u; ti++) {
		uint32_t cont = 0, stop = 0, br = 0;

		g_sim_torn = torn[ti];
		for (uint32_t k = 1; k <= ops; k++) {
			memcpy(sim_flash(), backup, sim_size());
			if (boot() != 0) {
				printf("FAIL: the boot before the phy write\n");
				g_bad_checks++;
				break;
			}
			sim_cut_at((int)k);
			(void)phy_write_q(9002u);
			sim_cut_none();
			(void)note("phy cut", k, t, &cont, &stop, &br);
		}
		g_sim_torn = 0;
		printf("PHYCUT torn=%u continues=%u stops=%u breaches=%u ops=%u\n",
		       (unsigned)torn[ti], cont, stop, br, ops);
	}
}

/* 3d. the commit that triggers a page erase (the move that copies the live
 * items of the page): a power cut before every operation of it. */
static void sweep_move(void)
{
	static uint8_t mv_backup[SIM_MAX];
	uint32_t ops = 0, v = 0;
	struct truth base, t;
	uint8_t f[RG_MAX + 16], f_prev[RG_MAX + 16];
	size_t len = 0, n_prev = 0;
	int found = 0;

	sim_erase_all();
	sim_cut_none();
	if (boot() != 0 || phy_write(0u) != 0) {
		printf("FAIL: the boot for the move\n");
		g_bad_checks++;
		return;
	}
	for (v = 1; v < 400u; v++) {
		len = mk_registry(f, (uint16_t)(1000u + v), v % 3u, 1u);
		memcpy(mv_backup, sim_flash(), sim_size());
		sim_writes_reset();
		if (!ntl_store_registry_commit(app_store(), f, len,
					       (uint16_t)(1000u + v))) {
			printf("FAIL: commit %u for the move\n", v);
			g_bad_checks++;
			return;
		}
		if (g_sim_erases > 0u) {
			found = 1;
			break;
		}
		memcpy(f_prev, f, len); /* the file of version 1000 + v - 1 */
		n_prev = len;
	}
	if (!found) {
		printf("FAIL: no move found in 400 commits\n");
		g_bad_checks++;
		return;
	}
	memset(&base, 0, sizeof(base));
	val_set(&base.reg[0], f, len);
	base.nreg = 1;
	base.chg_empty_ok = true;
	base.key_none_ok = true; /* no key was put */
	memcpy(sim_flash(), mv_backup, sim_size());
	if (boot() != 0) {
		printf("FAIL: the boot before the move\n");
		g_bad_checks++;
		return;
	}
	sim_writes_reset();
	if (!ntl_store_registry_commit(app_store(), f, len,
				       (uint16_t)(1000u + v))) {
		printf("FAIL: the move commit\n");
		g_bad_checks++;
		return;
	}
	if (g_sim_erases == 0u) {
		printf("FAIL: the move commit was not found\n");
		g_bad_checks++;
		return;
	}
	ops = g_sim_ops;
	printf("move commit (version %u): %u ops\n", (unsigned)(1000u + v), ops);
	{
		const uint32_t torn[4] = { 0, 4, 8, 16 };

		for (uint32_t ti = 0; ti < 4u; ti++) {
			uint32_t cont = 0, stop = 0, br = 0;

			/* the commit writes the slot that holds the file of
			 * version 1000 + v - 2; the slot served holds
			 * version 1000 + v - 1. A cut leaves the served file
			 * or the new one */
			t = base;
			val_set(&t.reg[1], f_prev, n_prev);
			t.nreg = 2;
			t.reg_none_ok = false;
			g_sim_torn = torn[ti];
			for (uint32_t k = 1; k <= ops; k++) {
				memcpy(sim_flash(), mv_backup, sim_size());
				if (boot() != 0) {
					printf("FAIL: the boot before the move commit\n");
					g_bad_checks++;
					break;
				}
				sim_cut_at((int)k);
				(void)ntl_store_registry_commit(
					app_store(), f, len,
					(uint16_t)(1000u + v));
				sim_cut_none();
				(void)note("move cut", k, &t, &cont, &stop,
					   &br);
			}
			g_sim_torn = 0;
			printf("MOVECUT torn=%u continues=%u stops=%u breaches=%u ops=%u\n",
			       (unsigned)torn[ti], cont, stop, br, ops);
		}
	}
}

/* 5d. a platform key put (K1 -> K2, REQ-R-14): a power cut before every
 * operation. The store must serve K1 or K2, never no key. */
static void sweep_key_cut(const uint8_t *backup, const struct truth *before)
{
	const uint32_t torn_list[4] = { 0, 4, 8, 16 };

	for (int ti = 0; ti < 4; ti++) {
		uint32_t cont = 0, stop = 0, br = 0, nw = 0;
		struct truth t;

		truth_of(before, &t, NULL, NULL);
		val_set(&t.key[1], K2, 33u);
		t.nkey = 2;
		g_sim_torn = torn_list[ti];
		for (unsigned k = 1; k <= 100u; k++) {
			memcpy(sim_flash(), backup, sim_size());
			sim_cut_none();
			if (boot() != 0) {
				printf("FAIL: the boot before the key put\n");
				g_bad_checks++;
				break;
			}
			sim_cut_at((int)k);
			(void)app_store()->platform_key_put(NULL, K2);
			if (!g_sim_cut_hit) {
				nw = g_sim_writes;
				sim_cut_none();
				break;
			}
			sim_cut_none();
			(void)note("key put", k, &t, &cont, &stop, &br);
			nw = k;
		}
		g_sim_torn = 0;
		printf("platform key put (K1 -> K2), torn %u: %u ops; cut before each: continue %u  stop %u  breach %u\n",
		       (unsigned)torn_list[ti], nw, cont, stop, br);
	}
}

/* ---- 6. blank to the first commit ---------------------------------------- */

static void sweep_blank(uint8_t *backup)
{
	struct truth t;
	uint32_t cont = 0, stop = 0, br = 0, nw = 0;

	sim_erase_all();
	sim_cut_none();
	sim_writes_reset();
	if (boot_clean() != 0 ||
	    !ntl_store_registry_commit(app_store(), REG_A, REG_A_LEN, 5u)) {
		printf("FAIL: the blank sequence\n");
		g_bad_checks++;
		return;
	}
	nw = g_sim_writes;
	memset(&t, 0, sizeof(t));
	val_set(&t.reg[0], REG_A, REG_A_LEN);
	t.nreg = 1;
	t.reg_none_ok = true; /* the commit may not have started writing */
	t.nchg = 0;
	t.chg_empty_ok = true;
	t.key_none_ok = true;
	t.stop_bad = false;
	for (uint32_t k = 1; k <= nw; k++) {
		sim_erase_all();
		sim_cut_none();
		sim_cut_at((int)k);
		(void)boot();
		(void)ntl_store_registry_commit(app_store(), REG_A, REG_A_LEN,
						5u);
		sim_cut_none();
		note("blank", k, &t, &cont, &stop, &br);
	}
	sim_cut_none();
	printf("blank -> first commit: %u ops; cut before each: continue %u  stop %u  breach %u\n",
	       nw, cont, stop, br);
	(void)backup;
}

int main(void)
{
	static uint8_t backup[SIM_MAX];
	struct truth base, t2;

	sim_erase_all();
	sim_cut_none();
	build_values();

	sweep_flow();
	sweep_fill(backup);

	/* the state of the damage sweep and the cut sweeps */
	make_state(backup);
	memset(&base, 0, sizeof(base));
	val_set(&base.reg[0], REG_B, REG_B_LEN);
	base.nreg = 1;
	val_set(&base.chg[0], LIST12, LIST12_LEN);
	base.nchg = 1;
	val_set(&base.key[0], K1, 33u);
	base.nkey = 1;

	/* damage: a registry, no valid file, the list, the list of before, none */
	memset(&t2, 0, sizeof(t2));
	val_set(&t2.reg[0], REG_B, REG_B_LEN);
	val_set(&t2.reg[1], REG_A, REG_A_LEN);
	t2.nreg = 2;
	t2.reg_none_ok = true;
	val_set(&t2.chg[0], LIST12, LIST12_LEN);
	val_set(&t2.chg[1], L1, L1_LEN);
	t2.nchg = 2;
	t2.chg_empty_ok = true;
	val_set(&t2.key[0], K1, 33u);
	t2.nkey = 1;
	t2.key_none_ok = true;
	sweep_damage(backup, &t2);
	sweep_state_bits(backup, &t2);

	/* 4. a registry commit (version 7) */
	{
		struct val c;

		val_set(&c, REG_C, REG_C_LEN);
		sweep_cut(backup, &base, &c, NULL, 1, "registry commit");
	}
	/* 5a. a changes append of one change (the new list is L1, L2, L3) */
	{
		struct val c;

		val_set(&c, LIST123, LIST123_LEN);
		sweep_cut(backup, &base, NULL, &c, 0, "append one change");
	}
	/* 5b. an append of a list whose first change is kept already: the
	 * new list is still L1, L2, L3 */
	{
		struct val c;

		val_set(&c, LIST123, LIST123_LEN);
		sweep_cut(backup, &base, NULL, &c, 0, "append with a kept change");
	}
	/* 5c. an append of two new changes (278 octets: two chunks) */
	{
		struct val c;
		uint8_t list[4 * 141];
		size_t n = 0;
		uint8_t x[141];

		memcpy(list, LIST12, LIST12_LEN);
		n = LIST12_LEN;
		for (unsigned i = 0; i < 2u; i++) {
			size_t m = mk_change(x, (uint16_t)(20u + i), 0x01u, 0u);

			memcpy(list + n, x, m);
			n += m;
		}
		val_set(&c, list, n);
		sweep_cut(backup, &base, NULL, &c, 0, "append two chunks");
	}
	sweep_key_cut(backup, &base);
	sweep_phy_cut(backup, &base);
	sweep_move();

	sweep_blank(backup);

	printf("\nSUMMARY continues=%u stops=%u breaches=%u\n", n_continues,
	       n_stops, n_breaches);
	if (g_bad_checks != 0u) {
		printf("FAIL: %u check(s) failed\n", (unsigned int)g_bad_checks);
	}
	return (n_breaches == 0 && g_bad_checks == 0) ? 0 : 2;
}
