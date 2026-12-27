/*
 * Host test stand-in for the ESP-IDF v6.1.1 IEEE 802.15.4 driver, FreeRTOS and
 * esp_timer. See shim.h and the headers in shim/ (freertos/, esp_*.h).
 */
#include "shim.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_err.h"
#include "esp_ieee802154.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "ntl/ntl_frame154.h"

/* ---- the console --------------------------------------------------------- */
#define CONSOLE_MAX 32768
static char g_console[CONSOLE_MAX];
static size_t g_console_len;
static pthread_mutex_t g_console_mu = PTHREAD_MUTEX_INITIALIZER;

int shim_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

int shim_printf(const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	pthread_mutex_lock(&g_console_mu);
	n = vsnprintf(g_console + g_console_len, CONSOLE_MAX - g_console_len,
		      fmt, ap);
	if (n > 0) {
		g_console_len += (size_t)n;
		if (g_console_len >= CONSOLE_MAX) {
			g_console_len = CONSOLE_MAX - 1;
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

/* ---- time --------------------------------------------------------------- */
/*
 * The virtual clock: one millisecond per observation (esp_timer_get_time()
 * adds 1000 us on every call). An exchange on the host takes no real time, so
 * the times the adapter records (the broadcast, the frames, the ACK) are
 * distinct and non-zero and the bench line can be checked for them.
 */
static int64_t g_virtual_us;
static pthread_mutex_t g_clock_mu = PTHREAD_MUTEX_INITIALIZER;

int64_t esp_timer_get_time(void)
{
	int64_t v;

	pthread_mutex_lock(&g_clock_mu);
	g_virtual_us += 1000;
	v = g_virtual_us;
	pthread_mutex_unlock(&g_clock_mu);
	return v;
}

static void sleep_ms(uint32_t ms)
{
	struct timespec ts;

	if (ms == 0u) {
		return;
	}
	ts.tv_sec = ms / 1000u;
	ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
	nanosleep(&ts, NULL);
}

/* ---- tasks --------------------------------------------------------------- */
static void *task_body(void *arg)
{
	void **v = arg;
	TaskFunction_t fn = (TaskFunction_t)v[0];
	void *param = v[1];

	free(v);
	fn(param);
	return NULL;
}

BaseType_t xTaskCreate(TaskFunction_t pxTaskCode, const char *pcName,
		       uint32_t usStackDepth, void *pvParameters,
		       UBaseType_t uxPriority, TaskHandle_t *pxCreatedTask)
{
	pthread_t th;
	pthread_attr_t attr;
	void **v = malloc(2 * sizeof(void *));

	(void)pcName;
	(void)usStackDepth;
	(void)uxPriority;
	(void)pxCreatedTask;
	if (v == NULL) {
		return pdFALSE;
	}
	v[0] = (void *)pxTaskCode;
	v[1] = pvParameters;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	if (pthread_create(&th, &attr, task_body, v) != 0) {
		pthread_attr_destroy(&attr);
		free(v);
		return pdFALSE;
	}
	pthread_attr_destroy(&attr);
	return pdPASS;
}

void vTaskDelay(TickType_t xTicksToDelay)
{
	if (xTicksToDelay == portMAX_DELAY) {
		return;
	}
	sleep_ms((uint32_t)xTicksToDelay);
}

void vTaskDelete(TaskHandle_t xTaskToDelete)
{
	(void)xTaskToDelete;
	pthread_exit(NULL);
}

/* ---- queues -------------------------------------------------------------- */
struct shim_queue {
	size_t item_size;
	uint32_t len;
	uint32_t count;
	uint32_t head;
	uint32_t tail;
	void *buf;
	pthread_mutex_t mu;
	pthread_cond_t cond;
};

QueueHandle_t xQueueCreate(UBaseType_t uxQueueLength, UBaseType_t uxItemSize)
{
	struct shim_queue *q = calloc(1, sizeof(*q));

	if (q == NULL) {
		return NULL;
	}
	q->item_size = uxItemSize;
	q->len = uxQueueLength;
	q->buf = calloc(uxQueueLength, uxItemSize);
	if (q->buf == NULL) {
		free(q);
		return NULL;
	}
	pthread_mutex_init(&q->mu, NULL);
	pthread_cond_init(&q->cond, NULL);
	return q;
}

static bool queue_push(QueueHandle_t q, const void *item)
{
	if (q == NULL) {
		return false;
	}
	pthread_mutex_lock(&q->mu);
	if (q->count == q->len) {
		pthread_mutex_unlock(&q->mu);
		return false;
	}
	memcpy((char *)q->buf + (size_t)q->tail * q->item_size, item,
	       q->item_size);
	q->tail = (q->tail + 1u) % q->len;
	q->count++;
	pthread_cond_signal(&q->cond);
	pthread_mutex_unlock(&q->mu);
	return true;
}

BaseType_t xQueueSend(QueueHandle_t xQueue, const void *pvItemToQueue,
		      TickType_t xTicksToWait)
{
	struct timespec ts;

	if (xQueue == NULL) {
		return pdFALSE;
	}
	if (xTicksToWait == 0) {
		return queue_push(xQueue, pvItemToQueue) ? pdTRUE : pdFALSE;
	}
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += (time_t)(xTicksToWait / 1000u);
	ts.tv_nsec += (long)(xTicksToWait % 1000u) * 1000000L;
	if (ts.tv_nsec >= 1000000000L) {
		ts.tv_sec++;
		ts.tv_nsec -= 1000000000L;
	}
	pthread_mutex_lock(&xQueue->mu);
	while (xQueue->count == xQueue->len) {
		if (pthread_cond_timedwait(&xQueue->cond, &xQueue->mu, &ts) !=
		    0) {
			pthread_mutex_unlock(&xQueue->mu);
			return pdFALSE;
		}
	}
	memcpy((char *)xQueue->buf + (size_t)xQueue->tail * xQueue->item_size,
	       pvItemToQueue, xQueue->item_size);
	xQueue->tail = (xQueue->tail + 1u) % xQueue->len;
	xQueue->count++;
	pthread_mutex_unlock(&xQueue->mu);
	return pdTRUE;
}

BaseType_t xQueueSendFromISR(QueueHandle_t xQueue, const void *pvItemToQueue,
			     BaseType_t *pxHigherPriorityTaskWoken)
{
	BaseType_t r;

	if (pxHigherPriorityTaskWoken != NULL) {
		*pxHigherPriorityTaskWoken = pdFALSE;
	}
	r = queue_push(xQueue, pvItemToQueue) ? pdTRUE : pdFALSE;
	return r;
}

BaseType_t xQueueReceive(QueueHandle_t xQueue, void *pvBuffer,
			 TickType_t xTicksToWait)
{
	if (xQueue == NULL) {
		return pdFALSE;
	}
	pthread_mutex_lock(&xQueue->mu);
	while (xQueue->count == 0) {
		if (xTicksToWait == 0) {
			pthread_mutex_unlock(&xQueue->mu);
			return pdFALSE;
		}
		if (xTicksToWait == portMAX_DELAY) {
			pthread_cond_wait(&xQueue->cond, &xQueue->mu);
		} else {
			struct timespec ts;

			clock_gettime(CLOCK_REALTIME, &ts);
			ts.tv_sec += (time_t)(xTicksToWait / 1000u);
			ts.tv_nsec += (long)(xTicksToWait % 1000u) * 1000000L;
			if (ts.tv_nsec >= 1000000000L) {
				ts.tv_sec++;
				ts.tv_nsec -= 1000000000L;
			}
			if (pthread_cond_timedwait(&xQueue->cond, &xQueue->mu,
						   &ts) != 0 &&
			    xQueue->count == 0) {
				pthread_mutex_unlock(&xQueue->mu);
				return pdFALSE;
			}
		}
	}
	memcpy(pvBuffer,
	       (char *)xQueue->buf + (size_t)xQueue->head * xQueue->item_size,
	       xQueue->item_size);
	xQueue->head = (xQueue->head + 1u) % xQueue->len;
	xQueue->count--;
	pthread_mutex_unlock(&xQueue->mu);
	return pdTRUE;
}

/* ---- semaphores ---------------------------------------------------------- */
struct shim_sem {
	uint32_t count;
	pthread_mutex_t mu;
	pthread_cond_t cond;
};

SemaphoreHandle_t xSemaphoreCreateBinary(void)
{
	struct shim_sem *s = calloc(1, sizeof(*s));

	if (s == NULL) {
		return NULL;
	}
	pthread_mutex_init(&s->mu, NULL);
	pthread_cond_init(&s->cond, NULL);
	return s;
}

BaseType_t xSemaphoreTake(SemaphoreHandle_t xSemaphore, TickType_t xBlockTime)
{
	struct shim_sem *s = xSemaphore;

	if (s == NULL) {
		return pdFALSE;
	}
	pthread_mutex_lock(&s->mu);
	while (s->count == 0) {
		if (xBlockTime == 0) {
			pthread_mutex_unlock(&s->mu);
			return pdFALSE;
		}
		if (xBlockTime == portMAX_DELAY) {
			pthread_cond_wait(&s->cond, &s->mu);
		} else {
			struct timespec ts;

			clock_gettime(CLOCK_REALTIME, &ts);
			ts.tv_sec += (time_t)(xBlockTime / 1000u);
			ts.tv_nsec += (long)(xBlockTime % 1000u) * 1000000L;
			if (ts.tv_nsec >= 1000000000L) {
				ts.tv_sec++;
				ts.tv_nsec -= 1000000000L;
			}
			if (pthread_cond_timedwait(&s->cond, &s->mu, &ts) !=
				    0 &&
			    s->count == 0) {
				pthread_mutex_unlock(&s->mu);
				return pdFALSE;
			}
		}
	}
	s->count--;
	pthread_mutex_unlock(&s->mu);
	return pdTRUE;
}

BaseType_t xSemaphoreGive(SemaphoreHandle_t xSemaphore)
{
	struct shim_sem *s = xSemaphore;

	if (s == NULL) {
		return pdFALSE;
	}
	pthread_mutex_lock(&s->mu);
	s->count++;
	pthread_cond_signal(&s->cond);
	pthread_mutex_unlock(&s->mu);
	return pdTRUE;
}

BaseType_t xSemaphoreGiveFromISR(SemaphoreHandle_t xSemaphore,
				 BaseType_t *pxHigherPriorityTaskWoken)
{
	if (pxHigherPriorityTaskWoken != NULL) {
		*pxHigherPriorityTaskWoken = pdFALSE;
	}
	return xSemaphoreGive(xSemaphore);
}

/* ---- esp_timer ----------------------------------------------------------- */
struct shim_timer {
	esp_timer_cb_t cb;
	void *arg;
	bool used;
	bool active;
	uint64_t timeout_us;
};

#define TIMER_MAX 16
static struct shim_timer g_timers[TIMER_MAX];
static pthread_mutex_t g_timer_mu = PTHREAD_MUTEX_INITIALIZER;

esp_err_t esp_timer_create(const esp_timer_create_args_t *create_args,
			   esp_timer_handle_t *out_handle)
{
	if (create_args == NULL || out_handle == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	pthread_mutex_lock(&g_timer_mu);
	for (int i = 0; i < TIMER_MAX; i++) {
		if (!g_timers[i].used) {
			g_timers[i].used = true;
			g_timers[i].active = false;
			g_timers[i].cb = create_args->callback;
			g_timers[i].arg = create_args->arg;
			g_timers[i].timeout_us = 0;
			*out_handle = &g_timers[i];
			pthread_mutex_unlock(&g_timer_mu);
			return ESP_OK;
		}
	}
	pthread_mutex_unlock(&g_timer_mu);
	return ESP_ERR_NO_MEM;
}

esp_err_t esp_timer_start_once(esp_timer_handle_t timer, uint64_t timeout_us)
{
	if (timer == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	timer->timeout_us = timeout_us;
	timer->active = true;
	return ESP_OK;
}

esp_err_t esp_timer_stop(esp_timer_handle_t timer)
{
	if (timer == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	timer->active = false;
	return ESP_OK;
}

bool esp_timer_is_active(esp_timer_handle_t timer)
{
	return timer != NULL && timer->active;
}

void shim_timer_fire(esp_timer_handle_t timer)
{
	esp_timer_cb_t cb;
	void *arg;

	if (timer == NULL || !timer->active) {
		return;
	}
	timer->active = false;
	cb = timer->cb;
	arg = timer->arg;
	cb(arg);
}

/* ---- esp_random / esp_read_mac ------------------------------------------- */
uint32_t esp_random(void)
{
	static uint32_t s = 0x1234567u;

	s = s * 1103515245u + 12345u;
	return s >> 8;
}

void esp_fill_random(void *buf, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		((uint8_t *)buf)[i] = (uint8_t)SHIM_FIRST_SEQ;
	}
}

static uint8_t g_mac[NTL_154_ADDR_LEN] = { 0xb1, 0xb2, 0xb3, 0xb4,
					   0xb5, 0xb6, 0x00, 0xca };

void shim_set_mac(const uint8_t mac[8])
{
	memcpy(g_mac, mac, NTL_154_ADDR_LEN);
}

esp_err_t esp_read_mac(uint8_t *mac, esp_mac_type_t type)
{
	if (mac == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	if (type != ESP_MAC_IEEE802154) {
		memset(mac, 0, 8);
		return ESP_OK;
	}
	memcpy(mac, g_mac, NTL_154_ADDR_LEN);
	return ESP_OK;
}

/* ---- the driver stand-in ------------------------------------------------- */
static int g_calls[SHIM_CALL_N];
static bool g_rx_on;
static int g_radio_dropped;
static int g_tx_err;
static shim_peer_fn g_peer;
static struct {
	uint8_t data[NTL_154_MAX_PSDU];
	size_t len;
	bool cca;
} g_tx[SHIM_MAX_TX];
static int g_tx_n;
static pthread_mutex_t g_radio_mu = PTHREAD_MUTEX_INITIALIZER;

static void call(int which)
{
	pthread_mutex_lock(&g_radio_mu);
	g_calls[which]++;
	pthread_mutex_unlock(&g_radio_mu);
}

esp_err_t esp_ieee802154_enable(void)
{
	call(SHIM_CALL_ENABLE);
	return ESP_OK;
}

esp_err_t esp_ieee802154_set_promiscuous(bool enable)
{
	(void)enable;
	call(SHIM_CALL_PROMISCUOUS);
	return ESP_OK;
}

esp_err_t esp_ieee802154_set_panid(uint16_t panid)
{
	(void)panid;
	call(SHIM_CALL_PANID);
	return ESP_OK;
}

esp_err_t esp_ieee802154_set_extended_address(const uint8_t *ext_addr)
{
	if (ext_addr == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	call(SHIM_CALL_EXT_ADDR);
	return ESP_OK;
}

esp_err_t esp_ieee802154_set_channel(uint8_t channel)
{
	(void)channel;
	call(SHIM_CALL_CHANNEL);
	return ESP_OK;
}

esp_err_t esp_ieee802154_set_txpower(int8_t power)
{
	(void)power;
	call(SHIM_CALL_TXPOWER);
	return ESP_OK;
}

esp_err_t esp_ieee802154_set_rx_when_idle(bool enable)
{
	(void)enable;
	call(SHIM_CALL_RX_WHEN_IDLE);
	return ESP_OK;
}

esp_err_t esp_ieee802154_receive(void)
{
	call(SHIM_CALL_RECEIVE);
	pthread_mutex_lock(&g_radio_mu);
	g_rx_on = true;
	pthread_mutex_unlock(&g_radio_mu);
	return ESP_OK;
}

esp_err_t esp_ieee802154_sleep(void)
{
	call(SHIM_CALL_SLEEP);
	pthread_mutex_lock(&g_radio_mu);
	g_rx_on = false;
	pthread_mutex_unlock(&g_radio_mu);
	return ESP_OK;
}

esp_err_t esp_ieee802154_receive_handle_done(const uint8_t *frame)
{
	(void)frame;
	return ESP_OK;
}

/*
 * The transmission. `frame` is the driver's buffer: [0] the PSDU length
 * including the FCS, then the PSDU without its FCS (the hardware appends it:
 * esp_ieee802154.h, esp_ieee802154_transmit). The frame goes to the peer
 * while the caller still waits, then the result is reported with the driver's
 * callbacks.
 */
esp_err_t esp_ieee802154_transmit(const uint8_t *frame, bool cca)
{
	uint8_t onair[NTL_154_MAX_PSDU];
	size_t n;
	bool ack_req;
	int err;

	if (frame == NULL) {
		return ESP_ERR_INVALID_ARG;
	}
	n = (size_t)(frame[0] & 0x7fu);
	if (n < 4u || n > sizeof(onair)) {
		return ESP_ERR_INVALID_ARG;
	}
	/* the PSDU on the air = the octets of the buffer without the length
	 * octet, plus the FCS the hardware calculates over them */
	memcpy(onair, frame + 1, n - NTL_154_FCS_LEN);
	ntl_frame154_fcs(onair, n - NTL_154_FCS_LEN,
			 onair + n - NTL_154_FCS_LEN);
	pthread_mutex_lock(&g_radio_mu);
	g_calls[SHIM_CALL_TX]++;
	if (g_tx_n < SHIM_MAX_TX) {
		memcpy(g_tx[g_tx_n].data, onair, n);
		g_tx[g_tx_n].len = n;
		g_tx[g_tx_n].cca = cca;
		g_tx_n++;
	}
	err = g_tx_err;
	pthread_mutex_unlock(&g_radio_mu);
	ack_req = (onair[0] & 0x20u) != 0u; /* FC bit 5, acknowledgement request */
	if (g_peer != NULL) {
		g_peer(onair, n); /* the answer may arrive while we "wait" */
	}
	if (err != 0) {
		esp_ieee802154_transmit_failed(
			frame, (esp_ieee802154_tx_error_t)err);
	} else if (ack_req) {
		static uint8_t ack[3] = { 2u, 0x02u, 0x00u };
		esp_ieee802154_frame_info_t info;

		memset(&info, 0, sizeof(info));
		info.rssi = -40;
		info.lqi = 0x55;
		/* the driver's ACK of the frame: a 2-octet frame (esp_ieee802154_
		 * types.h: the ACK is reported to transmit_done) */
		esp_ieee802154_transmit_done(frame, ack, &info);
	} else {
		esp_ieee802154_transmit_done(frame, NULL, NULL);
	}
	return ESP_OK;
}

void shim_rx(const uint8_t *psdu, size_t len)
{
	uint8_t buf[NTL_154_MAX_PSDU + 1];
	esp_ieee802154_frame_info_t info;
	bool on;

	if (len < 4u || len > NTL_154_MAX_PSDU) {
		fprintf(stderr, "shim: shim_rx: bad frame length %zu\n", len);
		return;
	}
	pthread_mutex_lock(&g_radio_mu);
	on = g_rx_on;
	if (!on) {
		g_radio_dropped++;
	}
	pthread_mutex_unlock(&g_radio_mu);
	if (!on) {
		return; /* the radio is not receiving (esp_ieee802154_sleep) */
	}
	/* the driver's buffer: frame[0] the length (PSDU length incl. FCS),
	 * frame[1..len-2] the MHR and the MSDU, frame[len-1] the RSSI and
	 * frame[len] the LQI (esp_ieee802154_dev.c:257-258) */
	memset(buf, 0, sizeof(buf));
	buf[0] = (uint8_t)len;
	memcpy(buf + 1, psdu, len - NTL_154_FCS_LEN);
	buf[len - 1] = 0xA5u; /* RSSI: not the FCS */
	buf[len] = 0x55u;     /* LQI: not the FCS */
	memset(&info, 0, sizeof(info));
	info.process = true;
	info.channel = 20;
	info.rssi = -40;
	info.lqi = 0x55;
	info.timestamp = (uint64_t)esp_timer_get_time();
	esp_ieee802154_receive_done(buf, &info);
}

void shim_set_peer(shim_peer_fn fn)
{
	g_peer = fn;
}

void shim_set_tx_error(int err)
{
	pthread_mutex_lock(&g_radio_mu);
	g_tx_err = err;
	pthread_mutex_unlock(&g_radio_mu);
}

int shim_tx_count(void)
{
	return g_tx_n;
}

const uint8_t *shim_tx_frame(int i)
{
	return (i >= 0 && i < g_tx_n) ? g_tx[i].data : NULL;
}

size_t shim_tx_len(int i)
{
	return (i >= 0 && i < g_tx_n) ? g_tx[i].len : 0;
}

bool shim_tx_cca(int i)
{
	return (i >= 0 && i < g_tx_n) ? g_tx[i].cca : false;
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

int shim_rx_radio_dropped(void)
{
	int n;

	pthread_mutex_lock(&g_radio_mu);
	n = g_radio_dropped;
	pthread_mutex_unlock(&g_radio_mu);
	return n;
}
