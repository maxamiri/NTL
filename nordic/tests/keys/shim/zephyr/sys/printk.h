/* Host stand-in for <zephyr/sys/printk.h>: printk writes to stdout (console.c
 * of this test). */
#ifndef SHIM_ZEPHYR_SYS_PRINTK_H
#define SHIM_ZEPHYR_SYS_PRINTK_H

int printk(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif /* SHIM_ZEPHYR_SYS_PRINTK_H */
