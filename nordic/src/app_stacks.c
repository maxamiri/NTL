/* NTL firmware — the bench stack report (see app_stacks.h). */

#include "app_stacks.h"

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#if defined(CONFIG_THREAD_ANALYZER)

#include <zephyr/debug/thread_analyzer.h>

/* The report is assembled here and leaves in a single printk() (the thread_analyzer_print() lines came out interleaved with
 * the other console output: one printk() per line is atomic, a report of one
 * printk() per line is not). */
#define STACK_REPORT_LEN 1024
static char g_report[STACK_REPORT_LEN];
static size_t g_report_len;
static bool g_report_full;

static void report_cb(struct thread_analyzer_info *info)
{
	unsigned int pcnt = 0;
	int n;

	if (g_report_full) {
		return;
	}
	if (info->stack_size > 0) {
		pcnt = (unsigned int)((info->stack_used * 100u) / info->stack_size);
	}
	n = snprintk(g_report + g_report_len, STACK_REPORT_LEN - g_report_len,
		     " %-20s: unused %u usage %u / %u (%u %%)\r\n",
		     info->name,
		     (unsigned int)(info->stack_size - info->stack_used),
		     (unsigned int)info->stack_used,
		     (unsigned int)info->stack_size, pcnt);
	if (n < 0) {
		g_report_full = true;
		return;
	}
	if ((size_t)n >= STACK_REPORT_LEN - g_report_len) {
		g_report_len = STACK_REPORT_LEN - 1;
		g_report_full = true;
		return;
	}
	g_report_len += (size_t)n;
}

void app_stacks_print(const char *headline)
{
	int n;

	g_report_len = 0;
	g_report_full = false;
	n = snprintk(g_report, STACK_REPORT_LEN, "%s\r\nThread analyze:\r\n",
		     headline);
	if (n < 0) {
		return;
	}
	g_report_len = ((size_t)n < STACK_REPORT_LEN) ? (size_t)n
						      : STACK_REPORT_LEN - 1;
	thread_analyzer_run(report_cb, 0);
	printk("%s", g_report);
}

#else /* !CONFIG_THREAD_ANALYZER */

void app_stacks_print(const char *headline)
{
	ARG_UNUSED(headline);
}

#endif /* CONFIG_THREAD_ANALYZER */

#if defined(CONFIG_INIT_STACKS) && defined(CONFIG_THREAD_STACK_INFO)

/* The high-water mark of the thread that runs a work handler: one line, printed
 * after the work of the exchange (prj.conf sets both options so that the bench
 * build AND the normal build print it). */
void app_stacks_print_self(const char *label, size_t total)
{
	size_t unused = 0;
	int rc = k_thread_stack_space_get(k_current_get(), &unused);

	if (rc != 0) {
		printk("%s: stack space not available (%d)\r\n", label, rc);
		return;
	}
	if (unused > total) {
		unused = total;
	}
	printk("%s: used %u of %u bytes, unused %u (high-water mark of this thread)\r\n",
	       label, (unsigned int)(total - unused), (unsigned int)total,
	       (unsigned int)unused);
}

#else /* !(CONFIG_INIT_STACKS && CONFIG_THREAD_STACK_INFO) */

void app_stacks_print_self(const char *label, size_t total)
{
	ARG_UNUSED(label);
	ARG_UNUSED(total);
}

#endif
