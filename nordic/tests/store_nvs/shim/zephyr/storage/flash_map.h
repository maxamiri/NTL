#ifndef SHIM_ZEPHYR_STORAGE_FLASH_MAP_H
#define SHIM_ZEPHYR_STORAGE_FLASH_MAP_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <zephyr/device.h>
#include <zephyr/drivers/flash.h>
#define DT_HAS_CHOSEN(x) 0
#define PARTITION_ID(label) 0u
#define FIXED_PARTITION_ID(label) 0u
struct flash_area {
	uint8_t fa_id;
	off_t fa_off;
	size_t fa_size;
	const struct device *fa_dev;
};
struct flash_sector {
	off_t fs_off;
	size_t fs_size;
};
int flash_area_open(uint8_t id, const struct flash_area **fa);
void flash_area_close(const struct flash_area *fa);
int flash_area_read(const struct flash_area *fa, off_t off, void *dst, size_t len);
int flash_area_write(const struct flash_area *fa, off_t off, const void *src, size_t len);
int flash_area_erase(const struct flash_area *fa, off_t off, size_t len);
int flash_area_get_sectors(int fa_id, uint32_t *cnt, struct flash_sector *sectors);
#endif
