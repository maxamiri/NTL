/* The local time source of the bench firmware (see app_time.h). */

#include "app_time.h"

#include "esp_timer.h"

uint32_t app_uptime_ms(void)
{
	return (uint32_t)(esp_timer_get_time() / 1000);
}

uint32_t app_epoch_now(void)
{
	return (uint32_t)CONFIG_NTL_EPOCH_START_S + app_uptime_ms() / 1000u;
}

