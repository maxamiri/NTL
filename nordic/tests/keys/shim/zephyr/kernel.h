/*
 * Host stand-in for <zephyr/kernel.h>, only what app_keys.c includes it for
 * (printk). The test brings its own Kconfig values on the compiler command
 * line (-DCONFIG_NTL_DEVICE_ID=..., -DCONFIG_NTL_ROLE_...=1,
 * -DCONFIG_NTL_DEMO_REGISTRY=1): this header defines none of them.
 */
#ifndef SHIM_ZEPHYR_KERNEL_H
#define SHIM_ZEPHYR_KERNEL_H

#include <stddef.h>
#include <stdint.h>

#endif /* SHIM_ZEPHYR_KERNEL_H */
