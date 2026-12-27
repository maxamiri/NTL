/* Host stand-in for <zephyr/kernel.h>: only what nordic/src/app_store.c
 * uses (ARG_UNUSED and printk, which the real header pulls in). */
#ifndef SHIM_ZEPHYR_KERNEL_H
#define SHIM_ZEPHYR_KERNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/printk.h>

#define ARG_UNUSED(x) ((void)(x))

#endif /* SHIM_ZEPHYR_KERNEL_H */
