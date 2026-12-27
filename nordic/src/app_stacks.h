/*
 * NTL firmware — the bench stack report (CONFIG_THREAD_ANALYZER=y, a
 * build option of the bench image; the normal images do not set it).
 */
#ifndef APP_STACKS_H
#define APP_STACKS_H

#include <stddef.h>

/*
 * Prints, in ONE printk() call, headline, "Thread analyze:" and one line per
 * thread: unused, used and size of its stack (the format of Zephyr's
 * thread_analyzer_print). One printk() is atomic with CONFIG_PRINTK_SYNC;
 * thread_analyzer_print() prints line by line, and on the fifth bench test the
 * lines of the report interleaved with the output of the advertising thread
 * and the work queues.
 */
void app_stacks_print(const char *headline);

/*
 * Prints the high-water mark of the calling thread's own stack (one line):
 * k_thread_stack_space_get() of k_current_get() against the total given.
 * Needs CONFIG_INIT_STACKS and CONFIG_THREAD_STACK_INFO (prj.conf: both are
 * set so that the bench line is printed by every image).
 */
void app_stacks_print_self(const char *label, size_t total);

#endif /* APP_STACKS_H */
