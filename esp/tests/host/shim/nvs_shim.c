/*
 * The NVS stand-in of the host tests (nvs.h, nvs_flash.h, esp_partition.h,
 * esp_rom_crc.h, nvs_shim.h): the values are blobs of any
 * length, as the store of 1.0.0 writes them (nvs_set_blob / nvs_get_blob).
 *
 * The partition is the file named by SHIM_NVS_FILE: one line per key,
 * "<name> <length> <2*length hex digits>", and a line "!ns" once the namespace
 * "ntl" exists (nvs_open() with NVS_READWRITE creates it, as the real NVS
 * does). Every process of the test that names the same file sees the same
 * partition: a restart of the device.
 *
 * The partition image the store reads with esp_partition_read_raw() is
 * synthesized from the table: page 0 with a valid NVS header (state ACTIVE,
 * sequence 0, version 0xfe, CRC-32 as nvs_page.cpp:18-23 computes it), the
 * namespace "ntl", the radio driver's calibration ("phy"), and a blob item
 * (BLOB_DATA of one span + BLOB_IDX) per key that fits in the page; the other
 * pages erased (0xff). An empty table with no namespace is an erased partition
 * (every octet 0xff).
 *
 * The fault switches of nvs_shim.h are read from the environment at each use.
 */
#include "nvs_shim.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_partition.h"
#include "esp_rom_crc.h"
#include "nvs.h"
#include "nvs_flash.h"

#define SHIM_NVS_MAX 64
#define SHIM_VALUE_MAX 1200
#define SHIM_PAGE 4096u
#define SHIM_PAGES 6u
#define SHIM_SIZE (SHIM_PAGE * SHIM_PAGES)

typedef struct {
	char name[NVS_KEY_NAME_MAX_SIZE];
	uint8_t val[SHIM_VALUE_MAX];
	size_t len;
	bool used;
} nvs_entry_t;

static nvs_entry_t g_nvs_entries[SHIM_NVS_MAX];
static bool g_nvs_loaded;
static bool g_nvs_inited;
static bool g_nvs_ns;
static int g_nvs_erases;
static nvs_handle_t g_nvs_handle = 0x4e54u;

static const char *part_file(void)
{
	const char *p = getenv("SHIM_NVS_FILE");

	return (p != NULL && p[0] != '\0') ? p : NULL;
}

static int env_err(const char *name)
{
	const char *p = getenv(name);

	if (p == NULL || p[0] == '\0') {
		return 0;
	}
	if (strcmp(p, "nofree") == 0) {
		return ESP_ERR_NVS_NO_FREE_PAGES;
	}
	if (strcmp(p, "newver") == 0) {
		return ESP_ERR_NVS_NEW_VERSION_FOUND;
	}
	if (strcmp(p, "fail") == 0) {
		return ESP_FAIL;
	}
	return (int)strtol(p, NULL, 0);
}

static nvs_entry_t *find(const char *name, bool create)
{
	nvs_entry_t *slot = NULL;

	for (int i = 0; i < SHIM_NVS_MAX; i++) {
		if (g_nvs_entries[i].used &&
		    strcmp(g_nvs_entries[i].name, name) == 0) {
			return &g_nvs_entries[i];
		}
		if (!g_nvs_entries[i].used && slot == NULL) {
			slot = &g_nvs_entries[i];
		}
	}
	if (!create || slot == NULL) {
		return NULL;
	}
	memset(slot, 0, sizeof(*slot));
	snprintf(slot->name, sizeof(slot->name), "%s", name);
	slot->used = true;
	return slot;
}

static int hexval(int c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

static void load(void)
{
	const char *path = part_file();
	char line[2 * SHIM_VALUE_MAX + 64];
	FILE *f;

	if (g_nvs_loaded) {
		return;
	}
	g_nvs_loaded = true;
	if (path == NULL) {
		return;
	}
	f = fopen(path, "r");
	if (f == NULL) {
		return;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		char name[NVS_KEY_NAME_MAX_SIZE];
		unsigned long long len = 0;
		char hex[2 * SHIM_VALUE_MAX + 8];
		nvs_entry_t *e;

		if (strncmp(line, "!ns", 3) == 0) {
			g_nvs_ns = true;
			continue;
		}
		if (sscanf(line, "%15s %llu %2400s", name, &len, hex) != 3) {
			continue;
		}
		if (len > SHIM_VALUE_MAX || strlen(hex) < 2 * len) {
			continue;
		}
		e = find(name, true);
		if (e == NULL) {
			continue;
		}
		for (unsigned long long i = 0; i < len; i++) {
			int hi = hexval(hex[2 * i]);
			int lo = hexval(hex[2 * i + 1]);

			if (hi < 0 || lo < 0) {
				e->len = 0;
				break;
			}
			e->val[i] = (uint8_t)((hi << 4) | lo);
			e->len = (size_t)i + 1u;
		}
	}
	fclose(f);
}

static void store(void)
{
	const char *path = part_file();
	FILE *f;

	if (path == NULL) {
		return;
	}
	f = fopen(path, "w");
	if (f == NULL) {
		return;
	}
	if (g_nvs_ns) {
		fprintf(f, "!ns\n");
	}
	for (int i = 0; i < SHIM_NVS_MAX; i++) {
		if (!g_nvs_entries[i].used) {
			continue;
		}
		fprintf(f, "%s %zu ", g_nvs_entries[i].name,
			g_nvs_entries[i].len);
		for (size_t k = 0; k < g_nvs_entries[i].len; k++) {
			fprintf(f, "%02x", g_nvs_entries[i].val[k]);
		}
		fprintf(f, "\n");
	}
	fclose(f);
}

esp_err_t nvs_flash_init(void)
{
	int err = env_err("SHIM_NVS_INIT_ERR");

	if (err != 0) {
		return err;
	}
	load();
	g_nvs_inited = true;
	return ESP_OK;
}

esp_err_t nvs_flash_erase(void)
{
	g_nvs_erases++;
	g_nvs_loaded = true;
	g_nvs_ns = false;
	memset(g_nvs_entries, 0, sizeof(g_nvs_entries));
	store();
	return ESP_OK;
}

esp_err_t nvs_open(const char *namespace_name, nvs_open_mode_t open_mode,
		   nvs_handle_t *out_handle)
{
	(void)open_mode;
	if (!g_nvs_inited) {
		return ESP_ERR_NVS_NOT_INITIALIZED;
	}
	if (namespace_name == NULL || out_handle == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	g_nvs_ns = true; /* NVS_READWRITE creates the namespace */
	*out_handle = g_nvs_handle;
	return ESP_OK;
}

esp_err_t nvs_set_blob(nvs_handle_t handle, const char *key, const void *value,
		       size_t length)
{
	int err = env_err("SHIM_NVS_SET_ERR");
	nvs_entry_t *e;

	if (handle != g_nvs_handle) {
		return ESP_ERR_NVS_INVALID_HANDLE;
	}
	if (err != 0) {
		return err;
	}
	if (key == NULL || (value == NULL && length != 0u)) {
		return ESP_ERR_INVALID_ARG;
	}
	if (length > SHIM_VALUE_MAX) {
		return ESP_ERR_NVS_VALUE_TOO_LONG;
	}
	if (strlen(key) >= NVS_KEY_NAME_MAX_SIZE) {
		return ESP_ERR_NVS_KEY_TOO_LONG;
	}
	e = find(key, true);
	if (e == NULL) {
		return ESP_ERR_NVS_NOT_ENOUGH_SPACE;
	}
	memset(e->val, 0, sizeof(e->val));
	if (length > 0u) {
		memcpy(e->val, value, length);
	}
	e->len = length;
	return ESP_OK;
}

esp_err_t nvs_get_blob(nvs_handle_t handle, const char *key, void *out_value,
		       size_t *length)
{
	int err = env_err("SHIM_NVS_GET_ERR");
	nvs_entry_t *e;

	if (handle != g_nvs_handle) {
		return ESP_ERR_NVS_INVALID_HANDLE;
	}
	if (err != 0) {
		return err;
	}
	if (key == NULL || length == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	e = find(key, false);
	if (e == NULL) {
		return ESP_ERR_NVS_NOT_FOUND;
	}
	if (out_value == NULL) {
		*length = e->len;
		return ESP_OK;
	}
	if (*length < e->len) {
		*length = e->len;
		return ESP_ERR_NVS_INVALID_LENGTH;
	}
	memcpy(out_value, e->val, e->len);
	*length = e->len;
	return ESP_OK;
}

esp_err_t nvs_set_u64(nvs_handle_t handle, const char *key, uint64_t value)
{
	return nvs_set_blob(handle, key, &value, sizeof(value));
}

esp_err_t nvs_set_u32(nvs_handle_t handle, const char *key, uint32_t value)
{
	return nvs_set_blob(handle, key, &value, sizeof(value));
}

esp_err_t nvs_get_u64(nvs_handle_t handle, const char *key, uint64_t *out_value)
{
	size_t len = sizeof(*out_value);
	esp_err_t err = nvs_get_blob(handle, key, out_value, &len);

	if (err == ESP_OK && len != sizeof(*out_value)) {
		return ESP_ERR_NVS_TYPE_MISMATCH;
	}
	return err;
}

esp_err_t nvs_commit(nvs_handle_t handle)
{
	int err = env_err("SHIM_NVS_COMMIT_ERR");

	if (handle != g_nvs_handle) {
		return ESP_ERR_NVS_INVALID_HANDLE;
	}
	if (err != 0) {
		return err;
	}
	store();
	return ESP_OK;
}

esp_err_t nvs_erase_key(nvs_handle_t handle, const char *key)
{
	int err = env_err("SHIM_NVS_ERASE_ERR");
	nvs_entry_t *e;

	if (handle != g_nvs_handle) {
		return ESP_ERR_NVS_INVALID_HANDLE;
	}
	if (err != 0) {
		return err;
	}
	if (key == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	e = find(key, false);
	if (e == NULL) {
		return ESP_ERR_NVS_NOT_FOUND;
	}
	memset(e, 0, sizeof(*e));
	return ESP_OK;
}

void nvs_close(nvs_handle_t handle)
{
	(void)handle;
}

/* ---- the entry enumeration (nvs_entry_find ...) ------------------------- */

struct nvs_opaque_iterator_t {
	int idx;
};

esp_err_t nvs_entry_find(const char *part_name, const char *namespace_name,
			 nvs_type_t type, nvs_iterator_t *output_iterator)
{
	int i;

	if (output_iterator == NULL || part_name == NULL || namespace_name == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	(void)type;
	if (!g_nvs_inited) {
		return ESP_ERR_NVS_NOT_INITIALIZED;
	}
	if (strcmp(part_name, NVS_DEFAULT_PART_NAME) != 0 ||
	    strcmp(namespace_name, "ntl") != 0) {
		*output_iterator = NULL;
		return ESP_ERR_NVS_NOT_FOUND;
	}
	for (i = 0; i < SHIM_NVS_MAX; i++) {
		if (g_nvs_entries[i].used) {
			nvs_iterator_t it = malloc(sizeof(*it));

			if (it == NULL) {
				return ESP_ERR_NO_MEM;
			}
			it->idx = i;
			*output_iterator = it;
			return ESP_OK;
		}
	}
	*output_iterator = NULL;
	return ESP_ERR_NVS_NOT_FOUND;
}

esp_err_t nvs_entry_next(nvs_iterator_t *iterator)
{
	if (iterator == NULL || *iterator == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	for (int i = (*iterator)->idx + 1; i < SHIM_NVS_MAX; i++) {
		if (g_nvs_entries[i].used) {
			(*iterator)->idx = i;
			return ESP_OK;
		}
	}
	free(*iterator);
	*iterator = NULL;
	return ESP_ERR_NVS_NOT_FOUND;
}

esp_err_t nvs_entry_info(const nvs_iterator_t iterator, nvs_entry_info_t *out_info)
{
	if (iterator == NULL || out_info == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	if (iterator->idx < 0 || iterator->idx >= SHIM_NVS_MAX ||
	    !g_nvs_entries[iterator->idx].used) {
		return ESP_ERR_NVS_NOT_FOUND;
	}
	memset(out_info, 0, sizeof(*out_info));
	snprintf(out_info->key, sizeof(out_info->key), "%s",
		 g_nvs_entries[iterator->idx].name);
	out_info->type = NVS_TYPE_BLOB;
	return ESP_OK;
}

void nvs_release_iterator(nvs_iterator_t iterator)
{
	free(iterator);
}

/* ---- the partition the store scans (esp_partition_read_raw) ------------- */

static const esp_partition_t g_part = {
	.flash_chip = NULL,
	.type = ESP_PARTITION_TYPE_DATA,
	.subtype = ESP_PARTITION_SUBTYPE_DATA_NVS,
	.address = 0x9000,
	.size = SHIM_SIZE,
	.label = "nvs",
	.encrypted = false,
	.readonly = false,
};

const esp_partition_t *esp_partition_find_first(esp_partition_type_t type,
		esp_partition_subtype_t subtype, const char *label)
{
	if (type != ESP_PARTITION_TYPE_DATA ||
	    subtype != ESP_PARTITION_SUBTYPE_DATA_NVS) {
		return NULL;
	}
	if (label != NULL && strcmp(label, g_part.label) != 0) {
		return NULL;
	}
	return &g_part;
}

static uint8_t g_image[SHIM_PAGE];

static void wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void put_header(uint8_t *page, unsigned idx, uint8_t ns, uint8_t dt,
		       uint8_t span, uint8_t chunk, const char *key,
		       const uint8_t *meta, size_t mlen)
{
	uint8_t *e = page + 64u + (size_t)idx * 32u;
	uint32_t crc;

	memset(e, 0xff, 32u);
	e[0] = ns;
	e[1] = dt;
	e[2] = span;
	e[3] = chunk;
	memset(e + 8, 0xff, 16u);
	snprintf((char *)e + 8, 16u, "%s", key);
	memset(e + 24, 0xff, 8u);
	if (meta != NULL && mlen > 0u) {
		memcpy(e + 24, meta, mlen > 8u ? 8u : mlen);
	}
	crc = esp_rom_crc32_le(0xffffffffu, e, 4u);
	crc = esp_rom_crc32_le(crc, e + 8, 16u);
	crc = esp_rom_crc32_le(crc, e + 24, 8u);
	wr32(e + 4, crc);
}

static void mark_written(uint8_t *page, unsigned idx)
{
	page[32u + idx / 4u] &= (uint8_t) ~(1u << ((idx % 4u) * 2u));
}

static void put_item(uint8_t *page, unsigned idx, uint8_t ns, uint8_t dt,
		     const char *key, const uint8_t *data, size_t dlen)
{
	put_header(page, idx, ns, dt, 1u, 0xffu, key, data, dlen);
	mark_written(page, idx);
}

/* nvs_set_blob(): a BLOB_DATA item (span = ceil(size / 32) + 1) and a BLOB_IDX
 * item (span 1, chunkIndex CHUNK_ANY). 0 when it does not fit the page. */
static unsigned put_blob(uint8_t *page, unsigned idx, uint8_t ns,
			 const char *key, unsigned size)
{
	uint8_t meta[8];
	uint16_t sz = (uint16_t)size;
	uint8_t sq[8];
	unsigned span = (size + 31u) / 32u + 1u;

	if (idx + span + 1u > 126u) {
		return idx;
	}
	memset(meta, 0xff, sizeof(meta));
	memcpy(meta, &sz, 2u);
	put_header(page, idx, ns, 0x42u, (uint8_t)span, 0x00u, key, meta,
		   sizeof(meta));
	mark_written(page, idx);
	for (unsigned k = 1u; k < span; k++) {
		memset(page + 64u + (size_t)(idx + k) * 32u, 0x5a, 32u);
		mark_written(page, idx + k);
	}
	idx += span;
	memset(sq, 0xff, sizeof(sq));
	memcpy(sq, &size, 2u);
	sq[2] = (uint8_t)((size >> 16) & 0xffu);
	sq[3] = (uint8_t)((size >> 24) & 0xffu);
	sq[4] = 1u;
	sq[5] = 0u;
	put_header(page, idx, ns, 0x48u, 1u, 0xffu, key, sq, sizeof(sq));
	mark_written(page, idx);
	return idx + 1u;
}

static void build_image(void)
{
	uint32_t crc;
	unsigned idx = 0;
	uint8_t nsid = 1u;
	uint8_t phyid = 2u;
	uint8_t ver[4];

	memset(g_image, 0xff, sizeof(g_image));
	if (!g_nvs_ns) {
		bool any = false;

		for (int i = 0; i < SHIM_NVS_MAX; i++) {
			if (g_nvs_entries[i].used) {
				any = true;
			}
		}
		if (!any) {
			return; /* erased: every octet 0xff */
		}
	}
	wr32(g_image, 0xfffffffeu); /* ACTIVE */
	wr32(g_image + 4, 0u);      /* sequence number 0 */
	g_image[8] = 0xfeu;         /* NVS format version */
	crc = esp_rom_crc32_le(0xffffffffu, g_image + 4, 24u);
	wr32(g_image + 28, crc);
	put_item(g_image, idx++, 0u, 0x01u, "ntl", &nsid, 1u);
	/* the radio driver's calibration, namespace "phy" (ns index 2), as on the
	 * board: cal_data 1904 octets (BLOB_DATA span 61 + BLOB_IDX), cal_mac 6
	 * octets (span 2 + BLOB_IDX), cal_version U32 = 345 */
	put_item(g_image, idx++, 0u, 0x01u, "phy", &phyid, 1u);
	idx = put_blob(g_image, idx, 2u, "cal_data", 1904u);
	idx = put_blob(g_image, idx, 2u, "cal_mac", 6u);
	memset(ver, 0xff, sizeof(ver));
	ver[0] = 0x59u;
	ver[1] = 0x01u;
	put_item(g_image, idx++, 2u, 0x04u, "cal_version", ver, 4u);
	for (int i = 0; i < SHIM_NVS_MAX; i++) {
		if (!g_nvs_entries[i].used || idx >= 126u) {
			continue;
		}
		idx = put_blob(g_image, idx, 1u, g_nvs_entries[i].name,
			       (unsigned)g_nvs_entries[i].len);
	}
}

esp_err_t esp_partition_read_raw(const esp_partition_t *partition, size_t offset,
				 void *dst, size_t size)
{
	if (partition == NULL || offset > SHIM_SIZE || size > SHIM_SIZE - offset) {
		return ESP_ERR_INVALID_ARG;
	}
	for (size_t k = 0; k < size; k++) {
		size_t o = offset + k;
		size_t pg = o / SHIM_PAGE;

		if (pg == 0u) {
			if (!g_nvs_inited) {
				load();
			}
			build_image();
			((uint8_t *)dst)[k] = g_image[o % SHIM_PAGE];
		} else {
			((uint8_t *)dst)[k] = 0xffu;
		}
	}
	return ESP_OK;
}

esp_err_t esp_partition_read(const esp_partition_t *partition, size_t offset,
			     void *dst, size_t size)
{
	return esp_partition_read_raw(partition, offset, dst, size);
}

/*
 * esp_rom_crc32_le (esp_rom_crc.h): reflected polynomial 0xedb88320, the
 * initial value passed in, inverted at the start and the end.
 */
uint32_t esp_rom_crc32_le(uint32_t crc, uint8_t const *buf, uint32_t len)
{
	uint32_t c = ~crc;

	for (uint32_t k = 0; k < len; k++) {
		c ^= buf[k];
		for (int i = 0; i < 8; i++) {
			c = (c >> 1) ^ (0xedb88320u & (uint32_t)(-(int32_t)(c & 1u)));
		}
	}
	return ~c;
}

/* ---- what the test may look at ------------------------------------------ */

int shim_nvs_erases(void)
{
	return g_nvs_erases;
}

int shim_nvs_count(void)
{
	int n = 0;

	for (int i = 0; i < SHIM_NVS_MAX; i++) {
		if (g_nvs_entries[i].used) {
			n++;
		}
	}
	return n;
}

/* the partition file, as a process that starts now would read it */
static bool file_get(const char *key, uint8_t *buf, size_t cap, size_t *len)
{
	const char *path = part_file();
	char line[2 * SHIM_VALUE_MAX + 64];
	FILE *f;

	if (path == NULL) {
		return false;
	}
	f = fopen(path, "r");
	if (f == NULL) {
		return false;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		char name[NVS_KEY_NAME_MAX_SIZE];
		unsigned long long n = 0;
		char hex[2 * SHIM_VALUE_MAX + 8];

		if (sscanf(line, "%15s %llu %2400s", name, &n, hex) != 3) {
			continue;
		}
		if (strcmp(name, key) != 0) {
			continue;
		}
		if (len != NULL) {
			*len = (size_t)n;
		}
		if (n > cap || strlen(hex) < 2u * n) {
			fclose(f);
			return false;
		}
		for (unsigned long long i = 0; i < n; i++) {
			int hi = hexval(hex[2 * i]);
			int lo = hexval(hex[2 * i + 1]);

			if (hi < 0 || lo < 0) {
				fclose(f);
				return false;
			}
			if (buf != NULL) {
				buf[i] = (uint8_t)((hi << 4) | lo);
			}
		}
		fclose(f);
		return true;
	}
	fclose(f);
	return false;
}

bool shim_nvs_has(const char *key, uint64_t *value)
{
	uint8_t buf[16];
	size_t len = 0;

	if (!file_get(key, buf, sizeof(buf), &len) || len != 8u) {
		return false;
	}
	if (value != NULL) {
		memcpy(value, buf, 8u);
	}
	return true;
}

bool shim_nvs_get(const char *key, uint8_t *buf, size_t cap, size_t *len)
{
	uint8_t tmp[SHIM_VALUE_MAX];
	size_t n = 0;
	bool ok = file_get(key, tmp, sizeof(tmp), &n);

	if (!ok) {
		return false;
	}
	if (len != NULL) {
		*len = n;
	}
	if (n > cap) {
		return false;
	}
	if (buf != NULL && n > 0u) {
		memcpy(buf, tmp, n);
	}
	return true;
}

/* a key put into the partition by the test (a state of the device before the
 * store was asked to start) */
void shim_nvs_seed_blob(const char *key, const uint8_t *val, size_t len)
{
	nvs_entry_t *e;

	load();
	g_nvs_loaded = true;
	if (!g_nvs_ns) {
		g_nvs_ns = true;
	}
	e = find(key, true);
	if (e != NULL) {
		memset(e->val, 0, sizeof(e->val));
		if (len > SHIM_VALUE_MAX) {
			len = SHIM_VALUE_MAX;
		}
		if (len > 0u) {
			memcpy(e->val, val, len);
		}
		e->len = len;
	}
	store();
}

void shim_nvs_seed(const char *key, uint64_t value)
{
	shim_nvs_seed_blob(key, (const uint8_t *)&value, sizeof(value));
}
