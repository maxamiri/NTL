/*
 * Host stand-in for the nRF 802.15.4 driver and the Zephyr kernel primitives
 * that app_radio154.c and app_battery154.c use. See shim.h and
 * shim/zephyr/kernel.h.
 */
#include "shim.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/net/ieee802154_radio.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_pkt.h>
#include <zephyr/sys/printk.h>

#include <psa/crypto.h>

#include "ntl_frame154.h"

/* ---- the console --------------------------------------------------------- */
#define CONSOLE_MAX 32768
static char g_console[CONSOLE_MAX];
static size_t g_console_len;
static pthread_mutex_t g_console_mu = PTHREAD_MUTEX_INITIALIZER;

int printk(const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	pthread_mutex_lock(&g_console_mu);
	n = vsnprintf(g_console + g_console_len,
		      CONSOLE_MAX - g_console_len, fmt, ap);
	if (n > 0) {
		g_console_len += (size_t)n;
		if (g_console_len > CONSOLE_MAX) {
			g_console_len = CONSOLE_MAX;
		}
	}
	pthread_mutex_unlock(&g_console_mu);
	va_end(ap);
	return n;
}

const char *shim_console(void)
{
	return g_console;
}

void shim_console_clear(void)
{
	pthread_mutex_lock(&g_console_mu);
	g_console_len = 0;
	g_console[0] = '\0';
	pthread_mutex_unlock(&g_console_mu);
}

/* ---- time ---------------------------------------------------------------- */
/*
 * The test clock: one millisecond per observation. An exchange on the host
 * takes no real time (no air, no radio), so the kernel's uptime is virtual:
 * every call to k_uptime_get()/k_uptime_get_32() reads the next millisecond.
 * The times the adapter records (the broadcast, the frames, the ACK) are then
 * distinct and non-zero, and the bench line can be checked for them.
 */
static int64_t g_virtual_ms;

int64_t k_uptime_get(void)
{
	return ++g_virtual_ms;
}

uint32_t k_uptime_get_32(void)
{
	return (uint32_t)++g_virtual_ms;
}

int k_sleep(k_timeout_t t)
{
	struct timespec ts;

	if (t <= 0) {
		return 0;
	}
	ts.tv_sec = t / 1000;
	ts.tv_nsec = (t % 1000) * 1000000L;
	nanosleep(&ts, NULL);
	return 0;
}

/* ---- threads ------------------------------------------------------------- */
static void *thread_body(void *arg)
{
	struct k_thread *t = arg;

	t->entry(t->p1, t->p2, t->p3);
	return NULL;
}

k_tid_t k_thread_create(struct k_thread *t, void *stack, size_t stack_size,
			void (*entry)(void *p1, void *p2, void *p3), void *p1,
			void *p2, void *p3, int prio, uint32_t options,
			k_timeout_t delay)
{
	(void)stack;
	(void)stack_size;
	(void)prio;
	(void)options;
	(void)delay;
	t->entry = entry;
	t->p1 = p1;
	t->p2 = p2;
	t->p3 = p3;
	if (pthread_create(&t->th, NULL, thread_body, t) != 0) {
		printf("shim: pthread_create failed\n");
		exit(2);
	}
	return t;
}

/* ---- message queues ------------------------------------------------------ */
int k_msgq_put(struct k_msgq *q, const void *data, k_timeout_t t)
{
	(void)t;
	pthread_mutex_lock(&q->mu);
	if (q->count == q->max_msgs) {
		pthread_mutex_unlock(&q->mu);
		return -2; /* full (-ENOMSG in Zephyr): the caller counts it */
	}
	memcpy(q->buf + (size_t)q->tail * q->msg_size, data, q->msg_size);
	q->tail = (q->tail + 1) % q->max_msgs;
	q->count++;
	pthread_cond_signal(&q->cond);
	pthread_mutex_unlock(&q->mu);
	return 0;
}

int k_msgq_get(struct k_msgq *q, void *data, k_timeout_t t)
{
	pthread_mutex_lock(&q->mu);
	while (q->count == 0) {
		if (t == K_NO_WAIT) {
			pthread_mutex_unlock(&q->mu);
			return -1;
		}
		if (t < 0) {
			pthread_cond_wait(&q->cond, &q->mu);
		} else {
			struct timespec ts;
			clock_gettime(CLOCK_REALTIME, &ts);
			ts.tv_sec += t / 1000;
			ts.tv_nsec += (t % 1000) * 1000000L;
			if (ts.tv_nsec >= 1000000000L) {
				ts.tv_sec++;
				ts.tv_nsec -= 1000000000L;
			}
			if (pthread_cond_timedwait(&q->cond, &q->mu, &ts) != 0 &&
			    q->count == 0) {
				pthread_mutex_unlock(&q->mu);
				return -1;
			}
		}
	}
	memcpy(data, q->buf + (size_t)q->head * q->msg_size, q->msg_size);
	q->head = (q->head + 1) % q->max_msgs;
	q->count--;
	pthread_mutex_unlock(&q->mu);
	return 0;
}

/* ---- semaphores ---------------------------------------------------------- */
void k_sem_give(struct k_sem *s)
{
	pthread_mutex_lock(&s->mu);
	s->count++;
	pthread_cond_signal(&s->cond);
	pthread_mutex_unlock(&s->mu);
}

int k_sem_take(struct k_sem *s, k_timeout_t t)
{
	pthread_mutex_lock(&s->mu);
	while (s->count == 0) {
		if (t == K_NO_WAIT) {
			pthread_mutex_unlock(&s->mu);
			return -1;
		}
		/* the test uses K_FOREVER only */
		pthread_cond_wait(&s->cond, &s->mu);
	}
	s->count--;
	pthread_mutex_unlock(&s->mu);
	return 0;
}

/* ---- work items ---------------------------------------------------------- */
#define WORK_MAX 64
static struct {
	struct k_work_delayable *d;
	uint32_t delay_ms;
	bool used;
} g_work[WORK_MAX];
static pthread_mutex_t g_work_mu = PTHREAD_MUTEX_INITIALIZER;

int k_work_reschedule(struct k_work_delayable *d, k_timeout_t delay)
{
	pthread_mutex_lock(&g_work_mu);
	for (int i = 0; i < WORK_MAX; i++) {
		if (g_work[i].used && g_work[i].d == d) {
			g_work[i].delay_ms = (uint32_t)delay;
			d->delay_ms = (uint32_t)delay;
			d->pending = true;
			pthread_mutex_unlock(&g_work_mu);
			return 1;
		}
	}
	for (int i = 0; i < WORK_MAX; i++) {
		if (!g_work[i].used) {
			g_work[i].used = true;
			g_work[i].d = d;
			g_work[i].delay_ms = (uint32_t)delay;
			d->delay_ms = (uint32_t)delay;
			d->pending = true;
			pthread_mutex_unlock(&g_work_mu);
			return 1;
		}
	}
	pthread_mutex_unlock(&g_work_mu);
	return 0;
}

int k_work_cancel_delayable(struct k_work_delayable *d)
{
	int was;

	pthread_mutex_lock(&g_work_mu);
	was = d->pending ? 1 : 0;
	d->pending = false;
	for (int i = 0; i < WORK_MAX; i++) {
		if (g_work[i].used && g_work[i].d == d) {
			g_work[i].used = false;
		}
	}
	pthread_mutex_unlock(&g_work_mu);
	return was;
}

int shim_work_arm_count(void)
{
	int n = 0;

	pthread_mutex_lock(&g_work_mu);
	for (int i = 0; i < WORK_MAX; i++) {
		if (g_work[i].used) {
			n++;
		}
	}
	pthread_mutex_unlock(&g_work_mu);
	return n;
}

struct k_work_delayable *shim_work_arm_get(int i, uint32_t *delay_ms)
{
	int n = 0;

	pthread_mutex_lock(&g_work_mu);
	for (int k = 0; k < WORK_MAX; k++) {
		if (g_work[k].used) {
			if (n == i) {
				*delay_ms = g_work[k].delay_ms;
				pthread_mutex_unlock(&g_work_mu);
				return g_work[k].d;
			}
			n++;
		}
	}
	pthread_mutex_unlock(&g_work_mu);
	return NULL;
}

/* runs a delayable the test judges due (the system work queue of Zephyr
 * would call its handler) */
void shim_work_fire(struct k_work_delayable *d)
{
	if (d == NULL || !d->pending) {
		return;
	}
	k_work_cancel_delayable(d);
	d->work.fn(&d->work);
}

/* ---- net_pkt -------------------------------------------------------------- */
#define PKT_POOL 32
static struct net_pkt g_pkts[PKT_POOL];
static pthread_mutex_t g_pkt_mu = PTHREAD_MUTEX_INITIALIZER;

struct net_pkt *net_pkt_alloc_with_buffer(struct net_if *iface, size_t len,
					  uint16_t af, uint8_t proto,
					  k_timeout_t timeout)
{
	struct net_pkt *p = NULL;

	(void)iface;
	(void)len;
	(void)af;
	(void)proto;
	(void)timeout;
	pthread_mutex_lock(&g_pkt_mu);
	for (int i = 0; i < PKT_POOL; i++) {
		if (!g_pkts[i].used) {
			p = &g_pkts[i];
			memset(p, 0, sizeof(*p));
			p->used = true;
			p->frag.data = p->data;
			p->frag.len = 0;
			p->buffer = &p->frag;
			break;
		}
	}
	pthread_mutex_unlock(&g_pkt_mu);
	return p;
}

int net_pkt_write(struct net_pkt *pkt, const void *data, size_t len)
{
	if (pkt == NULL || pkt->len + len > sizeof(pkt->data)) {
		return -1;
	}
	memcpy(pkt->data + pkt->len, data, len);
	pkt->len += len;
	pkt->frag.len = pkt->len;
	return 0;
}

int net_pkt_read(struct net_pkt *pkt, void *dst, size_t len)
{
	if (pkt == NULL || pkt->rpos + len > pkt->len) {
		return -1;
	}
	memcpy(dst, pkt->data + pkt->rpos, len);
	pkt->rpos += len;
	return 0;
}

void net_pkt_cursor_init(struct net_pkt *pkt)
{
	if (pkt != NULL) {
		pkt->rpos = 0;
	}
}

size_t net_pkt_get_len(struct net_pkt *pkt)
{
	return pkt == NULL ? 0 : pkt->len;
}

void net_pkt_unref(struct net_pkt *pkt)
{
	if (pkt == NULL) {
		return;
	}
	pthread_mutex_lock(&g_pkt_mu);
	pkt->used = false;
	pthread_mutex_unlock(&g_pkt_mu);
}

int8_t net_pkt_ieee802154_rssi_dbm(struct net_pkt *pkt)
{
	return pkt == NULL ? 0 : pkt->rssi;
}

/* ---- the driver stand-in ------------------------------------------------- */
struct net_if shim_iface = { .index = 1 };

static int g_calls[SHIM_CALL_N];
static bool g_rx_on;
static int g_tx_rc;
static bool g_direct_only;
static shim_peer_fn g_peer;
static struct {
	uint8_t data[160];
	size_t len;
	uint8_t mode;
} g_tx[SHIM_MAX_TX];
static int g_tx_n;
static pthread_mutex_t g_radio_mu = PTHREAD_MUTEX_INITIALIZER;

static int api_filter(const struct device *dev, bool set,
		      enum ieee802154_filter_type type,
		      const struct ieee802154_filter *filter)
{
	(void)dev;
	(void)set;
	(void)filter;
	pthread_mutex_lock(&g_radio_mu);
	g_calls[type == IEEE802154_FILTER_TYPE_PAN_ID ? SHIM_CALL_FILTER_PAN
						     : SHIM_CALL_FILTER_ADDR]++;
	pthread_mutex_unlock(&g_radio_mu);
	return 0;
}

static int api_set_channel(const struct device *dev, uint16_t channel)
{
	(void)dev;
	(void)channel;
	pthread_mutex_lock(&g_radio_mu);
	g_calls[SHIM_CALL_CHANNEL]++;
	pthread_mutex_unlock(&g_radio_mu);
	return 0;
}

static int api_set_txpower(const struct device *dev, int16_t dbm)
{
	(void)dev;
	(void)dbm;
	pthread_mutex_lock(&g_radio_mu);
	g_calls[SHIM_CALL_TXPOWER]++;
	pthread_mutex_unlock(&g_radio_mu);
	return 0;
}

static int api_start(const struct device *dev)
{
	(void)dev;
	pthread_mutex_lock(&g_radio_mu);
	g_calls[SHIM_CALL_START]++;
	g_rx_on = true;
	pthread_mutex_unlock(&g_radio_mu);
	return 0;
}

static int api_stop(const struct device *dev)
{
	(void)dev;
	pthread_mutex_lock(&g_radio_mu);
	g_calls[SHIM_CALL_STOP]++;
	g_rx_on = false;
	pthread_mutex_unlock(&g_radio_mu);
	return 0;
}

/*
 * The transmission: the buffer holds the PSDU without its FCS (the driver
 * appends it). The frame on the air goes to the peer (the wired device) while
 * this call still blocks, then the result is returned.
 */
static int g_tx_fail_first;
static int g_tx_fail_rc;

void shim_set_tx_fail_first(int n, int rc)
{
	g_tx_fail_first = n;
	g_tx_fail_rc = rc;
}

static int api_tx(const struct device *dev, enum ieee802154_tx_mode mode,
		  struct net_pkt *pkt, struct net_buf *buf)
{
	uint8_t onair[160];
	size_t n;

	(void)dev;
	(void)pkt;
	if (g_direct_only && mode != IEEE802154_TX_MODE_DIRECT) {
		return -134; /* -ENOTSUP: the adapter falls back to DIRECT */
	}
	if (buf == NULL || buf->len > sizeof(onair) - IEEE802154_FCS_LENGTH) {
		return -22;
	}
	n = buf->len;
	memcpy(onair, buf->data, n);
	/* the driver: tx_psdu[0] = payload_len + IEEE802154_FCS_LENGTH, and the
	 * nrf_802154 library puts the FCS of the PSDU on the air */
	ntl_frame154_fcs(onair, n, onair + n);
	n += IEEE802154_FCS_LENGTH;
	pthread_mutex_lock(&g_radio_mu);
	g_calls[SHIM_CALL_TX]++;
	if (g_tx_n < SHIM_MAX_TX) {
		memcpy(g_tx[g_tx_n].data, onair, n);
		g_tx[g_tx_n].len = n;
		g_tx[g_tx_n].mode = (uint8_t)mode;
		g_tx_n++;
	}
	pthread_mutex_unlock(&g_radio_mu);
	if (g_peer != NULL) {
		g_peer(onair, n);
	}
	if (g_tx_fail_first > 0) {
		g_tx_fail_first--;
		return g_tx_fail_rc;
	}
	return g_tx_rc;
}

const struct ieee802154_radio_api shim_radio_api = {
	.tx = api_tx,
	.filter = api_filter,
	.set_channel = api_set_channel,
	.set_txpower = api_set_txpower,
	.start = api_start,
	.stop = api_stop,
};

struct device shim_radio_dev = { .api = &shim_radio_api };

void shim_rx(const uint8_t *psdu, size_t len)
{
	struct net_pkt *pkt;
	static const uint8_t tail[2] = { 0xA5, 0x55 }; /* not the FCS */

	if (len < 4) {
		printf("shim: shim_rx: frame too short\n");
		return;
	}
	pkt = net_pkt_alloc_with_buffer(&shim_iface, len, 0, 0, K_NO_WAIT);
	if (pkt == NULL) {
		printf("shim: shim_rx: no net_pkt\n");
		return;
	}
	/* the driver's RX thread: net_pkt_write(pkt, psdu + 1, pkt_len) with
	 * pkt_len = psdu[0] (CONFIG_IEEE802154_L2_PKT_INCL_FCS) — the frame it
	 * delivers is the MHR and the MSDU followed by the two octets the
	 * driver keeps there (LQI), which are not the FCS */
	net_pkt_write(pkt, psdu, len - 2);
	net_pkt_write(pkt, tail, 2);
	pkt->rssi = -40;
	(void)net_recv_data(&shim_iface, pkt);
}

void shim_set_peer(shim_peer_fn fn)
{
	g_peer = fn;
}

void shim_set_tx_result(int rc)
{
	g_tx_rc = rc;
}

void shim_set_tx_mode_unavailable(bool direct_only)
{
	g_direct_only = direct_only;
}

int shim_tx_count(void)
{
	return g_tx_n;
}

size_t shim_tx_len(int i)
{
	return (i >= 0 && i < g_tx_n) ? g_tx[i].len : 0;
}

const uint8_t *shim_tx_frame(int i)
{
	return (i >= 0 && i < g_tx_n) ? g_tx[i].data : NULL;
}

uint8_t shim_tx_mode(int i)
{
	return (i >= 0 && i < g_tx_n) ? g_tx[i].mode : 0;
}

int shim_calls(int which)
{
	int n;

	pthread_mutex_lock(&g_radio_mu);
	n = g_calls[which];
	pthread_mutex_unlock(&g_radio_mu);
	return n;
}

bool shim_rx_on(void)
{
	bool on;

	pthread_mutex_lock(&g_radio_mu);
	on = g_rx_on;
	pthread_mutex_unlock(&g_radio_mu);
	return on;
}

/* ---- PSA ------------------------------------------------------------------ */
static int g_psa_random_ok = 1;

void shim_set_psa_random_ok(int ok)
{
	g_psa_random_ok = ok;
}

psa_status_t psa_generate_random(uint8_t *out, size_t len)
{
	if (!g_psa_random_ok) {
		return PSA_ERROR_NOT_SUPPORTED; /* -134: what the nRF5340 did */
	}
	for (size_t i = 0; i < len; i++) {
		out[i] = (uint8_t)(0x5Au + i);
	}
	return PSA_SUCCESS;
}
