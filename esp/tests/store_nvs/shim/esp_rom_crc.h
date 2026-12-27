/*
 * the ROM CRC of ESP-IDF v6.1.1 (esp_rom_crc.h), implemented in sim.c
 * (esp_rom_crc32_le: the standard reflected CRC-32, initial value passed in,
 * as the ROM function is documented: "Initial CRC value (result of last
 * calculation or 0 for the first time)").
 */
#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint32_t esp_rom_crc32_le(uint32_t crc, uint8_t const *buf, uint32_t len);

#ifdef __cplusplus
}
#endif
