/* point 4: RAM flash, the flash / flash_area API and the
 * CRC functions that nvs.c uses, and the console of printk().
 *
 * The power model: sim_cut_at(k) — the k-th flash operation (flash_write,
 * flash_flatten, flash_erase: NVS erases a sector with flash_flatten) does
 * not happen and returns -EIO; every further operation of that boot fails too
 * until sim_cut_none() clears the latch (the supply is back). With
 * g_sim_torn = 4 or 8 a cut flash_write() leaves its first 4 or 8 octets in
 * the flash (a torn write) before the power dies.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/drivers/flash.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/crc.h>
#include <zephyr/sys/printk.h>

#include "sim.h"

static uint8_t g_flash[SIM_SIZE];
static const struct flash_parameters g_fp = {
	.write_block_size = SIM_WRITE_BLOCK,
	.erase_value = 0xff,
};

uint32_t g_sim_writes;
uint32_t g_sim_erases;
int g_sim_cut_at = -1;
bool g_sim_cut_hit;
uint32_t g_sim_torn;

void *sim_flash(void) { return g_flash; }
size_t sim_size(void) { return SIM_SIZE; }
void sim_erase_all(void) { memset(g_flash, 0xff, SIM_SIZE); }

void sim_writes_reset(void)
{
	g_sim_writes = 0;
	g_sim_erases = 0;
	g_sim_cut_hit = false;
}

void sim_cut_at(int k)
{
	sim_writes_reset();
	g_sim_cut_at = k;
}

/* the power is back: disarm the cut AND clear its latch (the latch
 * used to stay set, so every write of the next boot failed too) */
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
	g_sim_writes++;
	if (g_sim_cut_at > 0 && (int)g_sim_writes == g_sim_cut_at) {
		g_sim_cut_hit = true;
		return 1;
	}
	return 0;
}

int flash_write(const struct device *dev, off_t offset, const void *data, size_t len)
{
	int op = power_op();

	(void)dev;
	if (op != 0) {
		if (op == 1 && g_sim_torn > 0u && offset >= 0 &&
		    (size_t)offset < SIM_SIZE) {
			size_t n = g_sim_torn < len ? g_sim_torn : len;

			if ((size_t)offset + n > SIM_SIZE) {
				n = SIM_SIZE - (size_t)offset;
			}
			memcpy(&g_flash[offset], data, n); /* the torn octets */
		}
		return -5;
	}
	if (offset < 0 || (size_t)offset + len > SIM_SIZE) {
		return -22;
	}
	memcpy(&g_flash[offset], data, len);
	return 0;
}

int flash_read(const struct device *dev, off_t offset, void *data, size_t len)
{
	(void)dev;
	if (offset < 0 || (size_t)offset + len > SIM_SIZE) {
		return -22;
	}
	memcpy(data, &g_flash[offset], len);
	return 0;
}

int flash_erase(const struct device *dev, off_t offset, size_t len)
{
	(void)dev;
	if (offset < 0 || (size_t)offset + len > SIM_SIZE) {
		return -22;
	}
	if (power_op() != 0) {
		return -5;
	}
	g_sim_erases++;
	memset(&g_flash[offset], 0xff, len);
	return 0;
}

/* NVS erases a sector with flash_flatten(): the power dies before it as well */
int flash_flatten(const struct device *dev, off_t offset, size_t len)
{
	(void)dev;
	if (offset < 0 || (size_t)offset + len > SIM_SIZE) {
		return -22;
	}
	if (power_op() != 0) {
		return -5;
	}
	g_sim_erases++;
	memset(&g_flash[offset], 0xff, len);
	return 0;
}

const struct flash_parameters *flash_get_parameters(const struct device *dev)
{
	(void)dev;
	return &g_fp;
}

size_t flash_get_write_block_size(const struct device *dev)
{
	(void)dev;
	return g_fp.write_block_size;
}

int flash_get_page_info_by_offs(const struct device *dev, off_t offset,
				struct flash_pages_info *info)
{
	(void)dev;
	info->start_offset = (uint32_t)offset & ~(SIM_SECTOR - 1u);
	info->size = SIM_SECTOR;
	info->index = info->start_offset / SIM_SECTOR;
	return 0;
}

static const struct device g_dev;

static struct flash_area g_fa = {
	.fa_id = 0,
	.fa_off = 0,
	.fa_size = SIM_SIZE,
	.fa_dev = &g_dev,
};

int flash_area_open(uint8_t id, const struct flash_area **fa)
{
	(void)id;
	*fa = &g_fa;
	return 0;
}

void flash_area_close(const struct flash_area *fa) { (void)fa; }

int flash_area_read(const struct flash_area *fa, off_t off, void *dst, size_t len)
{
	return flash_read(fa->fa_dev, (off_t)fa->fa_off + off, dst, len);
}

int flash_area_write(const struct flash_area *fa, off_t off, const void *src, size_t len)
{
	return flash_write(fa->fa_dev, (off_t)fa->fa_off + off, src, len);
}

int flash_area_erase(const struct flash_area *fa, off_t off, size_t len)
{
	return flash_erase(fa->fa_dev, (off_t)fa->fa_off + off, len);
}

int flash_area_get_sectors(int fa_id, uint32_t *cnt, struct flash_sector *sectors)
{
	uint32_t i;
	bool small = (*cnt < SIM_SECTORS);

	(void)fa_id;
	for (i = 0; i < *cnt && i < SIM_SECTORS; i++) {
		sectors[i].fs_off = (off_t)(i * SIM_SECTOR);
		sectors[i].fs_size = SIM_SECTOR;
	}
	*cnt = SIM_SECTORS;
	return small ? -12 /* -ENOMEM */ : 0;
}

/* CRC: the Zephyr definitions (crc32_ieee: poly 0xedb88320 reflected;
 * crc8_ccitt: poly 0x31, MSB first) */
uint32_t crc32_ieee_update(uint32_t crc, const uint8_t *data, size_t len)
{
	int i;

	crc = ~crc;
	for (size_t k = 0; k < len; k++) {
		crc ^= data[k];
		for (i = 0; i < 8; i++) {
			crc = (crc >> 1) ^ (0xedb88320u & (uint32_t)(-(int32_t)(crc & 1u)));
		}
	}
	return ~crc;
}

uint32_t crc32_ieee(const uint8_t *data, size_t len)
{
	return crc32_ieee_update(0, data, len);
}

uint8_t crc8_ccitt(uint8_t crc, const void *data_, size_t len)
{
	const uint8_t *data = (const uint8_t *)data_;

	for (size_t k = 0; k < len; k++) {
		crc ^= data[k];
		for (int i = 0; i < 8; i++) {
			crc = (crc & 0x80u) ? (uint8_t)((crc << 1) ^ 0x31u)
					    : (uint8_t)(crc << 1);
		}
	}
	return crc;
}

/* the console */
static char g_console[16384];
static size_t g_console_len;

const char *sim_console(void) { return g_console; }
void sim_console_clear(void) { g_console[0] = '\0'; g_console_len = 0; }

void printk(const char *fmt, ...)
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
}
