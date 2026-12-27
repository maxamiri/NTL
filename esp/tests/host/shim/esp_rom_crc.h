/*
 * Host test stand-in for <esp_rom_crc.h> of ESP-IDF v6.1.1: the ROM CRC-32
 * the NVS page headers and items are made with (nvs_page.cpp:20,
 * nvs_types.cpp:18-21), implemented in nvs_shim.c.
 */
#ifndef SHIM_ESP_ROM_CRC_H
#define SHIM_ESP_ROM_CRC_H

#include <stdint.h>

uint32_t esp_rom_crc32_le(uint32_t crc, uint8_t const *buf, uint32_t len);

#endif /* SHIM_ESP_ROM_CRC_H */
