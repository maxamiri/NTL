/*
 * the RAM partition: the esp_partition API on a RAM flash, the ROM
 * CRC-32 and the console that replaces printf() in main/app_store.c.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_err.h"
#include "esp_partition.h"
#include "esp_rom_crc.h"

#include "sim.h"

static uint8_t g_flash[SIM_SIZE];

uint32_t g_sim_writes;
uint32_t g_sim_bytes;
uint32_t g_sim_erases;
uint32_t g_sim_ops;
int g_sim_cut_at = -1;
bool g_sim_cut_hit;
uint32_t g_sim_torn;

void *sim_flash(void) { return g_flash; }
size_t sim_size(void) { return SIM_SIZE; }
void sim_erase_all(void) { memset(g_flash, 0xff, SIM_SIZE); }

void sim_writes_reset(void)
{
	g_sim_writes = 0;
	g_sim_bytes = 0;
	g_sim_erases = 0;
	g_sim_ops = 0;
	g_sim_cut_hit = false;
}

void sim_cut_at(int k)
{
	sim_writes_reset();
	g_sim_cut_at = k;
}

/* the power is back: disarm the cut AND clear its latch */
void sim_cut_none(void)
{
	g_sim_cut_at = -1;
	g_sim_cut_hit = false;
}

/* 0 = the operation may happen, 1 = the power died before it (this op),
 * 2 = the power is still gone (a later op of the same boot) */
static int power_op(void)
{
	if (g_sim_cut_hit) {
		return 2;
	}
	g_sim_ops++;
	if (g_sim_cut_at > 0 && (int)g_sim_ops == g_sim_cut_at) {
		g_sim_cut_hit = true;
		return 1;
	}
	return 0;
}

/* the partition of the harness: the "nvs" data partition (6 pages of 4096) */
static const esp_partition_t g_part = {
	.flash_chip = NULL,
	.type = ESP_PARTITION_TYPE_DATA,
	.subtype = ESP_PARTITION_SUBTYPE_DATA_NVS,
	.address = 0x9000,
	.size = SIM_SIZE,
	.label = "nvs",
	.encrypted = false,
	.readonly = false,
};

const esp_partition_t *esp_partition_find_first(esp_partition_type_t type,
		esp_partition_subtype_t subtype, const char *label)
{
	if (type != ESP_PARTITION_TYPE_DATA || subtype != ESP_PARTITION_SUBTYPE_DATA_NVS) {
		return NULL;
	}
	if (label != NULL && strcmp(label, g_part.label) != 0) {
		return NULL;
	}
	return &g_part;
}

static esp_err_t check_range(const esp_partition_t *p, size_t off, size_t len)
{
	if (p == NULL || off > p->size || len > p->size - off) {
		return ESP_ERR_INVALID_ARG;
	}
	return ESP_OK;
}

esp_err_t esp_partition_read(const esp_partition_t *partition, size_t offset,
			     void *dst, size_t size)
{
	esp_err_t err = check_range(partition, offset, size);

	if (err != ESP_OK) {
		return err;
	}
	memcpy(dst, &g_flash[offset], size);
	return ESP_OK;
}

esp_err_t esp_partition_read_raw(const esp_partition_t *partition, size_t offset,
				 void *dst, size_t size)
{
	return esp_partition_read(partition, offset, dst, size);
}

/* a write of NOR flash can only clear bits (1 -> 0) */
static esp_err_t write_flash(size_t offset, const void *src, size_t size)
{
	const uint8_t *s = (const uint8_t *)src;
	int op = power_op();

	if (op != 0) {
		if (op == 1 && g_sim_torn > 0u) {
			size_t n = g_sim_torn < size ? g_sim_torn : size;

			if (offset + n > SIM_SIZE) {
				n = SIM_SIZE - offset;
			}
			for (size_t i = 0; i < n; i++) {
				g_flash[offset + i] &= s[i]; /* the torn octets */
			}
		}
		return ESP_FAIL;
	}
	g_sim_writes++;
	g_sim_bytes += size;
	for (size_t i = 0; i < size; i++) {
		g_flash[offset + i] &= s[i];
	}
	return ESP_OK;
}

esp_err_t esp_partition_write(const esp_partition_t *partition, size_t offset,
			      const void *src, size_t size)
{
	esp_err_t err = check_range(partition, offset, size);

	if (err != ESP_OK) {
		return err;
	}
	return write_flash(offset, src, size);
}

esp_err_t esp_partition_write_raw(const esp_partition_t *partition, size_t offset,
				  const void *src, size_t size)
{
	return esp_partition_write(partition, offset, src, size);
}

esp_err_t esp_partition_erase_range(const esp_partition_t *partition, size_t offset,
				    size_t size)
{
	esp_err_t err = check_range(partition, offset, size);

	if (err != ESP_OK) {
		return err;
	}
	if ((offset % SIM_SECTOR) != 0 || (size % SIM_SECTOR) != 0) {
		return ESP_ERR_INVALID_ARG;
	}
	if (power_op() != 0) {
		return ESP_FAIL;
	}
	g_sim_erases++;
	memset(&g_flash[offset], 0xff, size);
	return ESP_OK;
}

/*
 * The ROM CRC-32: reflected polynomial 0xedb88320, the initial value passed in
 * and inverted at the start and at the end, i.e. the CRC-32 of the data when
 * the caller passes 0xffffffff (as NVS does, nvs_page.cpp:20,
 * nvs_types.cpp:18): esp_rom_crc32_le(0xffffffff, "123456789", 9) =
 * 0xcbf43926.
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

const char *esp_err_to_name(esp_err_t code)
{
	static char buf[24];

	snprintf(buf, sizeof(buf), "ESP_ERR_%d", (int)code);
	return buf;
}

/* the console of the store (printf is replaced by sim_printf) */
static char g_console[16384];
static size_t g_console_len;

const char *sim_console(void) { return g_console; }
void sim_console_clear(void) { g_console[0] = '\0'; g_console_len = 0; }

int sim_printf(const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(g_console + g_console_len, sizeof(g_console) - g_console_len,
		      fmt, ap);
	va_end(ap);
	if (n > 0) {
		g_console_len += (size_t)n;
		if (g_console_len > sizeof(g_console) - 1) {
			g_console_len = sizeof(g_console) - 1;
		}
	}
	return n;
}
