/* Host test stand-in for <freertos/semphr.h> (ESP-IDF v6.1.1). */
#ifndef SHIM_FREERTOS_SEMPHR_H
#define SHIM_FREERTOS_SEMPHR_H

#include "FreeRTOS.h"

typedef struct shim_sem *SemaphoreHandle_t;

SemaphoreHandle_t xSemaphoreCreateBinary(void);
BaseType_t xSemaphoreTake(SemaphoreHandle_t xSemaphore, TickType_t xBlockTime);
BaseType_t xSemaphoreGive(SemaphoreHandle_t xSemaphore);
BaseType_t xSemaphoreGiveFromISR(SemaphoreHandle_t xSemaphore,
				 BaseType_t *pxHigherPriorityTaskWoken);

#endif /* SHIM_FREERTOS_SEMPHR_H */
