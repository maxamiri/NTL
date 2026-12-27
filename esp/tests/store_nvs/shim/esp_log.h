/*
 * the ESP_LOG* macros of ESP-IDF v6.1.1 (esp_log.h), silent in the
 * harness: the console of the host test is the one of the store (sim_printf).
 */
#pragma once

#define ESP_LOGE(tag, fmt, ...) do { } while (0)
#define ESP_LOGW(tag, fmt, ...) do { } while (0)
#define ESP_LOGI(tag, fmt, ...) do { } while (0)
#define ESP_LOGD(tag, fmt, ...) do { } while (0)
#define ESP_LOGV(tag, fmt, ...) do { } while (0)
