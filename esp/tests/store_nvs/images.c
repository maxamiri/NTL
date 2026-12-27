/*
 * the two dumps of the ESP32-C6 board's default NVS
 * partition (partition 0x9000, 0x6000 octets), run through the real ESP-IDF
 * v6.1.1 NVS sources and the real main/app_store.c:
 *
 *   images/with-calibration.bin  values in the namespace "ntl" that are not the
 *                       store's, next to the radio driver's calibration
 *                       (namespace "phy": cal_data 1904 octets = BLOB_DATA
 *                       span 61 + BLOB_IDX, cal_mac 6 octets = span 2 +
 *                       BLOB_IDX, cal_version U32).
 *   images/other-blob.bin  one blob in the namespace "ntl" that is not the
 *                       store's.
 *
 * With both the store starts, there is no registry ("no valid file": the device
 * must be provisioned), a registry commit reads back, and the starts after it
 * too. The other values are left alone.
 *
 * The dumps
 * are read only. Boot = nvs_flash_deinit(), then app_store_init() — the power
 * stays on, the RAM of the NVS is dropped as a reset does.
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

#define NBOOT 3
#define RG_MAX 1024u /* NTL_REGISTRY_MAX: the core's buffer (no "plus one entry") */

static int g_fail;
static const char *g_dir = "images";

#define CHECK(cond, what)                                                     \
	do {                                                                  \
		if (!(cond)) {                                                \
			printf("FAIL: %s\n", (what));                         \
			g_fail++;                                             \
		} else {                                                      \
			printf("ok: %s\n", (what));                           \
		}                                                             \
	} while (0)

static int boot(void)
{
	(void)nvs_flash_deinit();
	sim_console_clear();
	return app_store_init();
}

static int load_image(const char *name)
{
	char path[512];
	FILE *f;
	size_t n;

	snprintf(path, sizeof(path), "%s/%s", g_dir, name);
	f = fopen(path, "rb");
	if (f == NULL) {
		printf("FAIL: open %s\n", path);
		return -1;
	}
	sim_erase_all();
	n = fread(sim_flash(), 1, SIM_SIZE, f);
	fclose(f);
	if (n != SIM_SIZE) {
		printf("FAIL: %s is %zu octets, not %u\n", path, n,
		       (unsigned)SIM_SIZE);
		return -1;
	}
	return 0;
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

/* does the namespace hold the key (of any type)? */
static bool nvs_has(const char *key)
{
	nvs_handle_t h;
	size_t len = 0;

	if (nvs_open("ntl", NVS_READONLY, &h) != ESP_OK) {
		return false;
	}
	return nvs_get_blob(h, key, NULL, &len) == ESP_OK;
}

/* After a start: no valid registry, no fault, no NTL STORE line; then a
 * registry commit and the starts after it. */
static void after_start(int rc, const char *what)
{
	uint8_t file[RG_MAX], back[RG_MAX];
	size_t n, len = 0;
	char line[512];

	CHECK(rc == 0, what);
	CHECK(rc != 0 || strstr(sim_console(), "NTL STORE") == NULL,
	      "no NTL STORE line at the start: a normal start");
	CHECK(rc == 0 && !app_store_failed(), "no fault latched at the start");
	CHECK(rc == 0 &&
		      !ntl_store_registry_get(app_store(), back, sizeof(back),
					      &len) &&
		      len == 0u,
	      "no valid registry file: the device must be provisioned again");
	CHECK(rc == 0 && !ntl_store_platform_key_get(app_store(), back),
	      "no platform key");
	CHECK(rc == 0 && ntl_store_changes_get(app_store(), &len) == NULL &&
		      len == 0u,
	      "no kept signed changes");
	if (rc != 0) {
		return;
	}
	/* a registry, then the starts after it */
	n = mk_registry(file, 5u, 2u, 1u);
	CHECK(ntl_store_registry_commit(app_store(), file, n, 5u),
	      "commit of a registry of version 5");
	for (int b = 0; b < NBOOT; b++) {
		rc = boot();
		len = 0;
		snprintf(line, sizeof(line),
			 "start %d after the commit: the store starts and the registry reads back%s%s",
			 b + 1, rc == 0 ? "" : "; console: ",
			 rc == 0 ? "" : sim_console());
		CHECK(rc == 0 &&
			      ntl_store_registry_get(app_store(), back,
						     sizeof(back), &len) &&
			      len == n && memcmp(back, file, n) == 0,
		      line);
	}
}

/* values that are not ours, and the calibration */
static void calibration_image(void)
{
	int rc;

	if (load_image("with-calibration.bin") != 0) {
		g_fail++;
		return;
	}
	rc = boot();
	after_start(rc, "with-calibration.bin: the store starts");
}

/* one blob that is not ours: a normal start */
static void other_image(void)
{
	int rc;

	if (load_image("other-blob.bin") != 0) {
		g_fail++;
		return;
	}
	rc = boot();
	CHECK(strstr(sim_console(), "partition is damaged") == NULL,
	      "other-blob.bin: the partition is not reported as damaged");
	after_start(rc,
		    "other-blob.bin: the store starts (nothing in the namespace stops it)");
	CHECK(rc == 0 && nvs_has("cbw"),
	      "a value that is not ours is left alone");
	if (getenv("SIM_DUMP") != NULL) {
		printf("console: %s\n", sim_console());
	}
}

int main(int argc, char **argv)
{
	if (argc > 1) {
		g_dir = argv[1];
	}
	calibration_image();
	other_image();
	if (g_fail == 0) {
		printf("all checks passed\n");
		return 0;
	}
	printf("%d check(s) failed\n", g_fail);
	return 1;
}
