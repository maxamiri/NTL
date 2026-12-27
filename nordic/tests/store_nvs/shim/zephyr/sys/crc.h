#ifndef SHIM_ZEPHYR_SYS_CRC_H
#define SHIM_ZEPHYR_SYS_CRC_H
#include <stdint.h>
#include <stddef.h>
uint32_t crc32_ieee(const uint8_t *data, size_t len);
uint32_t crc32_ieee_update(uint32_t crc, const uint8_t *data, size_t len);
uint8_t crc8_ccitt(uint8_t crc, const void *data, size_t len);
#endif
