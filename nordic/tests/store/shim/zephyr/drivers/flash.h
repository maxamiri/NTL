/* Host stand-in for <zephyr/drivers/flash.h>: what app_store.c reads for the
 * blank check of the partition (erase value) and the flash area of the
 * stand-in partition (settings_shim.c). */
#ifndef SHIM_ZEPHYR_DRIVERS_FLASH_H
#define SHIM_ZEPHYR_DRIVERS_FLASH_H

#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>

struct flash_parameters {
	size_t write_block_size;
	uint8_t erase_value;
};

const struct flash_parameters *flash_get_parameters(const struct device *dev);

#endif /* SHIM_ZEPHYR_DRIVERS_FLASH_H */
