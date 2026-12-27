/* Host stand-in for <zephyr/device.h>: one device, the driver stand-in
 * (shim/net/ieee802154_radio.h and shim.c). */
#ifndef SHIM_ZEPHYR_DEVICE_H
#define SHIM_ZEPHYR_DEVICE_H

#include <stdbool.h>
#include <stdint.h>

struct device {
	const void *api;
};

extern struct device shim_radio_dev;
extern const struct device *shim_radio_api_dev(void);

#define DT_CHOSEN(node) 0
#define DEVICE_DT_GET(node) (&shim_radio_dev)

static inline bool device_is_ready(const struct device *dev)
{
	return dev != 0 && dev->api != 0;
}

#endif /* SHIM_ZEPHYR_DEVICE_H */
