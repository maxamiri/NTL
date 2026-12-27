/* Host stand-in for <zephyr/storage/flash_map.h>: the one settings partition
 * of the stand-in (a buffer in settings_shim.c). */
#ifndef SHIM_ZEPHYR_STORAGE_FLASH_MAP_H
#define SHIM_ZEPHYR_STORAGE_FLASH_MAP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <zephyr/device.h>
#include <zephyr/drivers/flash.h>

#define DT_HAS_CHOSEN(x) 0
#define PARTITION_ID(label) 0u

struct flash_area {
	uint8_t fa_id;
	off_t fa_off;
	size_t fa_size;
	const struct device *fa_dev;
};

int flash_area_open(uint8_t id, const struct flash_area **fa);
int flash_area_read(const struct flash_area *fa, off_t off, void *dst,
		    size_t len);
void flash_area_close(const struct flash_area *fa);

#endif /* SHIM_ZEPHYR_STORAGE_FLASH_MAP_H */
