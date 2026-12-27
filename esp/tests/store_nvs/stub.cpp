/*
 * the one symbol the real NVS sources call but define only with
 * ESP_PLATFORM (nvs_partition_manager.cpp:106-144, nvs_partition_manager.hpp:24):
 * the encrypted initialisation. The harness has no encryption (the images have
 * CONFIG_NVS_ENCRYPTION unset); the store never calls it.
 */
#include "esp_err.h"
#include "nvs_partition_manager.hpp"

namespace nvs {

esp_err_t NVSPartitionManager::secure_init_partition(const char *part_name, nvs_sec_cfg_t *cfg)
{
    (void)part_name;
    (void)cfg;
    return ESP_ERR_NOT_SUPPORTED;
}

} // namespace nvs
