/* Host test stand-in for <esp_random.h> (ESP-IDF v6.1.1, esp_hw_support). */
#ifndef SHIM_ESP_RANDOM_H
#define SHIM_ESP_RANDOM_H

#include <stddef.h>
#include <stdint.h>

/* fixed values: the test checks the frame, not the draw */
#define SHIM_FIRST_SEQ 0x5Au

uint32_t esp_random(void);
void esp_fill_random(void *buf, size_t len);

#endif /* SHIM_ESP_RANDOM_H */
