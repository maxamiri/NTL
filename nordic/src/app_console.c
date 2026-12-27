/*
 * The console of the bench images in the background (CONFIG_NTL_BENCH).
 *
 * printk() with CONFIG_PRINTK_SYNC keeps the interrupts off until the UART has
 * taken the whole line: up to 25 ms at 115200 baud. In that time the radio
 * driver sends no MAC acknowledgement and received console octets are lost
 * (both found on the boards). Here printk() only fills a buffer;
 * a thread of the lowest priority writes it to the UART. When the buffer is
 * full the output is dropped, and the number of lost octets is printed.
 * Output of a fault goes straight to the UART: no thread runs after it. Output
 * of an interrupt goes through the buffer like the rest; written directly, it
 * lands in the middle of the line the thread is writing.
 */
#include <zephyr/kernel.h>
#include <zephyr/init.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/printk-hooks.h>
#include <cmsis_core.h>

#define CONSOLE_BUF 16384u /* a power of two */

static uint8_t g_buf[CONSOLE_BUF];
static volatile uint32_t g_head; /* written under the lock of printk() */
static volatile uint32_t g_tail; /* written by the console thread only */
static volatile uint32_t g_lost;
static printk_hook_fn_t g_uart_out;
static K_SEM_DEFINE(g_sem, 0, 1);

/* In a fault handler: exceptions 1 to 14 of the Cortex-M; 15 is the system
 * tick and 16 and up are the interrupts. */
static bool in_fault(void)
{
	uint32_t n = __get_IPSR();

	return n > 0u && n < 15u;
}

static int console_put(int c)
{
	if (in_fault() || k_is_pre_kernel()) {
		return g_uart_out(c);
	}
	if (g_head - g_tail >= CONSOLE_BUF) {
		g_lost++;
		return c;
	}
	g_buf[g_head % CONSOLE_BUF] = (uint8_t)c;
	g_head++;
	if (c == '\n') {
		k_sem_give(&g_sem);
	}
	return c;
}

static void console_thread(void *p1, void *p2, void *p3)
{
	uint32_t told = 0;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		(void)k_sem_take(&g_sem, K_MSEC(100));
		while (g_tail != g_head) {
			(void)g_uart_out(g_buf[g_tail % CONSOLE_BUF]);
			g_tail++;
		}
		if (g_lost != told) {
			told = g_lost;
			printk("\r\nNTL CONSOLE: %u octets of output lost\r\n",
			       (unsigned int)told);
		}
	}
}

K_THREAD_DEFINE(ntl_console, 1024, console_thread, NULL, NULL, NULL,
		K_LOWEST_APPLICATION_THREAD_PRIO, 0, 0);

static int console_init(void)
{
	g_uart_out = __printk_get_hook();
	__printk_hook_install(console_put);
	return 0;
}

SYS_INIT(console_init, APPLICATION, 0);
