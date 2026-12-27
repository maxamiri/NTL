/*
 * Host stand-in for <zephyr/kernel.h>, only what app_radio154.c and
 * app_battery154.c use(a host test of the whole
 * path from net_recv_data() to the outcome). The kernel primitives are
 * pthread-based: a thread is a pthread, a message queue a mutex + condition,
 * a delayable a recorded (pointer, delay) pair that the test fires by hand.
 * Nothing here is firmware code.
 */
#ifndef SHIM_ZEPHYR_KERNEL_H
#define SHIM_ZEPHYR_KERNEL_H

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* the Kconfig values of the 802.15.4 images that app_battery154.c reads */
#define CONFIG_BT 0
#define CONFIG_NTL_154_CHANNEL 20
#define CONFIG_NTL_154_PAN_ID 0x4E54
#define CONFIG_NTL_154_TX_POWER_DBM 0
#define CONFIG_NTL_154_EXT_ADDR ""
#define CONFIG_NTL_SCAN_WINDOW_MS 1000
#define CONFIG_NTL_SCAN_PERIOD_MS 10000
#define CONFIG_NTL_READ_TIMEOUT_MS 5000
#define CONFIG_NTL_WRITE_TIMEOUT_MS 5000
#define CONFIG_NTL_ACK_TIMEOUT_MS 5000
#define CONFIG_NTL_COOLDOWN_MS 8000
#define CONFIG_NTL_RETRY_MAX 2
#define CONFIG_NTL_BACKOFF_1_MS 2000
#define CONFIG_NTL_BACKOFF_2_MS 4000
#define CONFIG_NTL_NOTREADY_MAX 2
#define CONFIG_NTL_NOTREADY_WAIT_MS 2000
#define CONFIG_NTL_SETUP_TIMEOUT_MS 30000
#define CONFIG_NTL_IDLE_TIMEOUT_MS 10000
#define CONFIG_NTL_ADV_PERIOD_MS 1000
#define CONFIG_NTL_ADV_RESTART_AFTER_DISCONNECT_MS 2000
#define CONFIG_NTL_WIRED_LATITUDE_E4 (-458712)
#define CONFIG_NTL_WIRED_LONGITUDE_E4 1705043
#define CONFIG_NTL_BENCH_TRACE 0
#define CONFIG_NTL_BENCH_REPEAT 1
#define CONFIG_NTL_BENCH_PAYLOAD_LEN 12
#define CONFIG_NTL_BENCH_COUNTS_MS 5000
#define CONFIG_NTL_BATTERY_INTERVAL_S 1
#define CONFIG_NTL_BATTERY_WORK_STACK_SIZE 4096
#define CONFIG_NTL_WIRED_WORK_STACK_SIZE 4096
#define CONFIG_NTL_DEVICE_ID 202

#define ARG_UNUSED(x) ((void)(x))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define BUILD_ASSERT(cond, msg) _Static_assert(cond, msg)
#define IS_ENABLED(x) (!!(x))

typedef int64_t k_timeout_t;
#define K_MSEC(ms) ((k_timeout_t)(ms))
#define K_SECONDS(s) ((k_timeout_t)((s) * 1000))
#define K_NO_WAIT ((k_timeout_t)0)
#define K_FOREVER ((k_timeout_t)(-1))
#define K_PRIO_PREEMPT(x) (x)

int k_sleep(k_timeout_t t);
int64_t k_uptime_get(void);
uint32_t k_uptime_get_32(void);

/* ---- threads ------------------------------------------------------------- */
struct k_thread {
	void (*entry)(void *p1, void *p2, void *p3);
	void *p1, *p2, *p3;
	pthread_t th;
};
typedef struct k_thread *k_tid_t;
#define K_THREAD_STACK_DEFINE(name, size)                                     \
	char __attribute__((aligned(8))) name[size]
#define K_THREAD_STACK_SIZEOF(name) sizeof(name)
k_tid_t k_thread_create(struct k_thread *t, void *stack, size_t stack_size,
			void (*entry)(void *p1, void *p2, void *p3), void *p1,
			void *p2, void *p3, int prio, uint32_t options,
			k_timeout_t delay);

/* ---- message queues ------------------------------------------------------ */
struct k_msgq {
	char *buf;
	size_t msg_size;
	uint32_t max_msgs;
	uint32_t count;
	uint32_t head;
	uint32_t tail;
	pthread_mutex_t mu;
	pthread_cond_t cond;
};
#define K_MSGQ_DEFINE(name, msgsize, maxmsgs, align)                          \
	static char __attribute__((aligned(align))) name##___buf[(msgsize) *  \
								 (maxmsgs)];  \
	struct k_msgq name = { name##___buf, (msgsize), (maxmsgs), 0, 0, 0,   \
			       PTHREAD_MUTEX_INITIALIZER,                     \
			       PTHREAD_COND_INITIALIZER }
int k_msgq_put(struct k_msgq *q, const void *data, k_timeout_t t);
/* 0 when an item was read; -1 on the timeout (never in this test: K_FOREVER) */
int k_msgq_get(struct k_msgq *q, void *data, k_timeout_t t);

/* ---- semaphores ---------------------------------------------------------- */
struct k_sem {
	pthread_mutex_t mu;
	pthread_cond_t cond;
	unsigned int count;
};
#define K_SEM_DEFINE(name, init, lim)                                        \
	struct k_sem name = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, \
			      (init) }
void k_sem_give(struct k_sem *s);
int k_sem_take(struct k_sem *s, k_timeout_t t);
void k_sem_reset(struct k_sem *s);

/* ---- work items ---------------------------------------------------------- */
struct k_work;
typedef void (*k_work_handler_t)(struct k_work *work);
struct k_work {
	k_work_handler_t fn;
};
struct k_work_delayable {
	struct k_work work; /* first: k_work_delayable_from_work is a cast */
	uint32_t delay_ms;
	bool pending;
};
#define k_work_init_delayable(d, handler)                                    \
	do {                                                                 \
		(d)->work.fn = (handler);                                   \
		(d)->pending = false;                                       \
		(d)->delay_ms = 0;                                          \
	} while (0)
#define k_work_delayable_from_work(w) ((struct k_work_delayable *)(void *)(w))
bool k_work_delayable_is_pending(struct k_work_delayable *d);
int k_work_reschedule(struct k_work_delayable *d, k_timeout_t delay);
int k_work_cancel_delayable(struct k_work_delayable *d);

/* ---- what the test may look at (shim.c) ---------------------------------- */
const char *shim_console(void);
void shim_console_clear(void);
int shim_work_arm_count(void);
struct k_work_delayable *shim_work_arm_get(int i, uint32_t *delay_ms);
void shim_work_fire(struct k_work_delayable *d);

#endif /* SHIM_ZEPHYR_KERNEL_H */
