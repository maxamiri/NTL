/*
 * Host test stand-in for <freertos/FreeRTOS.h> (ESP-IDF v6.1.1 FreeRTOS):
 * only what the ESP-IDF adapters use. The tasks, queues and
 * semaphores of the shim are pthread based (shim.c). Nothing here is firmware
 * code.
 */
#ifndef SHIM_FREERTOS_FREERTOS_H
#define SHIM_FREERTOS_FREERTOS_H

#include <stddef.h>
#include <stdint.h>

typedef int BaseType_t;
typedef unsigned int UBaseType_t;
typedef uint32_t TickType_t;
typedef void (*TaskFunction_t)(void *);
typedef void *TaskHandle_t;

#define pdFALSE ((BaseType_t)0)
#define pdTRUE ((BaseType_t)1)
#define pdPASS (pdTRUE)
#define pdFAIL (pdFALSE)

#define portMAX_DELAY ((TickType_t)0xffffffffu)

/* 1 tick = 1 ms (CONFIG_FREERTOS_HZ=1000 in sdkconfig.defaults) */
#define pdMS_TO_TICKS(ms) ((TickType_t)(ms))

#define portYIELD_FROM_ISR() ((void)0)

#endif /* SHIM_FREERTOS_FREERTOS_H */
