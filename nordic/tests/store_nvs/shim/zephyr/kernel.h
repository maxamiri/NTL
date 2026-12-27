#ifndef SHIM_ZEPHYR_KERNEL_H
#define SHIM_ZEPHYR_KERNEL_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <zephyr/types.h>
#include <zephyr/toolchain.h>
#include <zephyr/sys/util.h>
void printk(const char *fmt, ...);
#define K_FOREVER (-1)
#define K_NO_WAIT 0
struct k_mutex { int locked; };
#define K_MUTEX_DEFINE(name) struct k_mutex name = { 0 }
static inline int k_mutex_init(struct k_mutex *m) { m->locked = 0; return 0; }
static inline int k_mutex_lock(struct k_mutex *m, int timeout) { (void)timeout; m->locked = 1; return 0; }
static inline int k_mutex_unlock(struct k_mutex *m) { m->locked = 0; return 0; }
#endif
