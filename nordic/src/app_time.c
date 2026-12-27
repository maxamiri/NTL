/* The local time source of the bench firmware (see app_time.h). */

#include "app_time.h"

#include <zephyr/kernel.h>

uint32_t app_epoch_now(void)
{
	return (uint32_t)CONFIG_NTL_EPOCH_START_S +
	       (uint32_t)(k_uptime_get() / 1000);
}
