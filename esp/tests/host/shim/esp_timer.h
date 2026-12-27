/*
 * Host test stand-in for <esp_timer.h> (ESP-IDF v6.1.1, components/esp_timer).
 * A one-shot timer is a record (callback, arg, armed); the test can fire it
 * with shim_timer_fire() (the esp_timer task of the real firmware would call
 * the callback). esp_timer_get_time() is a virtual clock: one microsecond
 * count of 1 ms per observation, so that the times the adapter prints in the
 * bench line are distinct and non-zero.
 */
#ifndef SHIM_ESP_TIMER_H
#define SHIM_ESP_TIMER_H

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

typedef struct shim_timer *esp_timer_handle_t;
typedef void (*esp_timer_cb_t)(void *arg);

typedef enum {
	ESP_TIMER_TASK = 0,
	ESP_TIMER_ISR = 1,
} esp_timer_dispatch_t;

typedef struct {
	esp_timer_cb_t callback;
	void *arg;
	esp_timer_dispatch_t dispatch_method;
	const char *name;
} esp_timer_create_args_t;

esp_err_t esp_timer_create(const esp_timer_create_args_t *create_args,
			   esp_timer_handle_t *out_handle);
esp_err_t esp_timer_start_once(esp_timer_handle_t timer, uint64_t timeout_us);
esp_err_t esp_timer_stop(esp_timer_handle_t timer);
bool esp_timer_is_active(esp_timer_handle_t timer);
int64_t esp_timer_get_time(void);

/* the test's hand: run the callback of an armed timer (the esp_timer task) */
void shim_timer_fire(esp_timer_handle_t timer);

#endif /* SHIM_ESP_TIMER_H */
