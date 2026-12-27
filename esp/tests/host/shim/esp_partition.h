/*
 * Host test stand-in for <esp_partition.h> of ESP-IDF v6.1.1, the part the
 * store of the firmware uses for its partition scan:
 * esp_partition_find_first and esp_partition_read_raw. The partition the
 * stand-in answers for is the synthetic NVS image of nvs_shim.c.
 */
#ifndef SHIM_ESP_PARTITION_H
#define SHIM_ESP_PARTITION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

typedef enum {
	ESP_PARTITION_TYPE_APP = 0x00,
	ESP_PARTITION_TYPE_DATA = 0x01,
	ESP_PARTITION_TYPE_ANY = 0xff,
} esp_partition_type_t;

typedef enum {
	ESP_PARTITION_SUBTYPE_DATA_OTA = 0x00,
	ESP_PARTITION_SUBTYPE_DATA_PHY = 0x01,
	ESP_PARTITION_SUBTYPE_DATA_NVS = 0x02,
	ESP_PARTITION_SUBTYPE_DATA_COREDUMP = 0x03,
	ESP_PARTITION_SUBTYPE_DATA_NVS_KEYS = 0x04,
	ESP_PARTITION_SUBTYPE_DATA_ANY = 0xff,
} esp_partition_subtype_t;

typedef struct {
	void *flash_chip;
	esp_partition_type_t type;
	esp_partition_subtype_t subtype;
	uint32_t address;
	uint32_t size;
	char label[17];
	bool encrypted;
	bool readonly;
} esp_partition_t;

const esp_partition_t *esp_partition_find_first(esp_partition_type_t type,
		esp_partition_subtype_t subtype, const char *label);
esp_err_t esp_partition_read(const esp_partition_t *partition, size_t offset,
			     void *dst, size_t size);
esp_err_t esp_partition_read_raw(const esp_partition_t *partition, size_t offset,
				 void *dst, size_t size);

#endif /* SHIM_ESP_PARTITION_H */
