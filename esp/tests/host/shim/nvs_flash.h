/*
 * Host test stand-in for <nvs_flash.h> of ESP-IDF v6.1.1 (components/nvs_flash:
 * nvs_flash_init :77, nvs_flash_erase :182, nvs_flash_deinit :205).
 */
#ifndef SHIM_NVS_FLASH_H
#define SHIM_NVS_FLASH_H

#include "esp_err.h"

esp_err_t nvs_flash_init(void);
esp_err_t nvs_flash_erase(void);
esp_err_t nvs_flash_deinit(void);

#endif /* SHIM_NVS_FLASH_H */
