/* The console of the host test: printk() of app_keys.c writes to stdout. */
#include <stdarg.h>
#include <stdio.h>

int printk(const char *fmt, ...);

int printk(const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vprintf(fmt, ap);
	va_end(ap);
	return n;
}
