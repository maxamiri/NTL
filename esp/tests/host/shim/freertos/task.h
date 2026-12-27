/* Host test stand-in for <freertos/task.h> (ESP-IDF v6.1.1). */
#ifndef SHIM_FREERTOS_TASK_H
#define SHIM_FREERTOS_TASK_H

#include "FreeRTOS.h"

BaseType_t xTaskCreate(TaskFunction_t pxTaskCode, const char *pcName,
		       uint32_t usStackDepth, void *pvParameters,
		       UBaseType_t uxPriority, TaskHandle_t *pxCreatedTask);
void vTaskDelay(TickType_t xTicksToDelay);
void vTaskDelete(TaskHandle_t xTaskToDelete);

#endif /* SHIM_FREERTOS_TASK_H */
