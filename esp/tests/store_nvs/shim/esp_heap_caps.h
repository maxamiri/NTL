/*
 * esp_heap_caps.h of ESP-IDF v6.1.1. NVS includes it in
 * nvs_memory_management.hpp; with CONFIG_NVS_ALLOCATE_CACHE_IN_SPIRAM unset
 * (the board's sdkconfig) nothing of it is called.
 */
#pragma once

#define MALLOC_CAP_DEFAULT   0
#define MALLOC_CAP_SPIRAM    0
#define MALLOC_CAP_INTERNAL  0
