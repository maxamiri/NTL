/* Host stand-in for <hal/nrf_ficr.h>: the factory device id of the platform
 * address (app_radio154.c platform_own_addr). */
#ifndef SHIM_HAL_NRF_FICR_H
#define SHIM_HAL_NRF_FICR_H

#include <stdint.h>

#define NRF_FICR ((const void *)0)

static inline uint32_t nrf_ficr_deviceid_get(const void *p, uint32_t i)
{
	(void)p;
	return i == 0 ? 0x11223344u : 0x55667788u;
}

#endif /* SHIM_HAL_NRF_FICR_H */
