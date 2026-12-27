#ifndef SHIM_ZEPHYR_DRIVERS_FLASH_H
#define SHIM_ZEPHYR_DRIVERS_FLASH_H
#include <stddef.h>
#include <stdint.h>
#include <zephyr/device.h>
#include <sys/types.h>
struct flash_parameters {
	size_t write_block_size;
	uint8_t erase_value;
	struct {
		uint8_t no_explicit_erase : 1;
	} caps;
};
struct flash_pages_info {
	uint32_t start_offset;
	size_t size;
	uint32_t index;
};
int flash_read(const struct device *dev, off_t offset, void *data, size_t len);
int flash_write(const struct device *dev, off_t offset, const void *data, size_t len);
int flash_erase(const struct device *dev, off_t offset, size_t len);
int flash_flatten(const struct device *dev, off_t offset, size_t len);
const struct flash_parameters *flash_get_parameters(const struct device *dev);
size_t flash_get_write_block_size(const struct device *dev);
int flash_get_page_info_by_offs(const struct device *dev, off_t offset, struct flash_pages_info *info);
#endif
