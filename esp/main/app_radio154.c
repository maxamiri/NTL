/*
 * NTL firmware, ESP32-C6 (ESP-IDF v6.1.1) — the IEEE 802.15.4 radio of
 * both roles. See app_radio154.h.
 *
 * Calls used (ESP-IDF v6.1.1, components/ieee802154/include/esp_ieee802154.h):
 * esp_ieee802154_enable, esp_ieee802154_set_promiscuous(false),
 * esp_ieee802154_set_panid, esp_ieee802154_set_extended_address,
 * esp_ieee802154_set_channel, esp_ieee802154_set_txpower,
 * esp_ieee802154_set_rx_when_idle, esp_ieee802154_receive,
 * esp_ieee802154_sleep, esp_ieee802154_transmit(frame, cca),
 * esp_ieee802154_receive_handle_done, and the three callbacks
 * esp_ieee802154_receive_done, esp_ieee802154_transmit_done,
 * esp_ieee802154_transmit_failed (the other callbacks of the driver have weak
 * empty definitions in esp_ieee802154.c:366-411).
 */
#include "app_radio154.h"

#include <errno.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_err.h"
#include "esp_ieee802154.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "ntl/ntl_frame154.h"

/* The wait for the result of one transmission: the driver's ACK timer is
 * 200 ms (receive_ack_timeout_timer_start, esp_ieee802154_dev.c:528) and its
 * CCA detection is 8 symbols (CCA_DETECTION_TIME, dev.c:49). */
#define APP_RADIO154_TX_TIMEOUT_MS 500

/* IEEE 802.15.4 unslotted CSMA-CA (2020 edition, 7.5.1.4): macMinBE = 3,
 * macMaxBE = 5, macMaxCSMABackoffs = 4, macMaxFrameRetries = 3 (the default
 * values of the standard), aUnitBackoffPeriod = 20 symbols of 16 us. The
 * ESP-IDF driver does one CCA and one transmission per esp_ieee802154_transmit()
 * call (there is no retry in the driver: dev.c, ieee802154_transmit_internal),
 * so the backoffs and the retransmissions are run here. */
#define APP_RADIO154_MIN_BE 3u
#define APP_RADIO154_MAX_BE 5u
#define APP_RADIO154_CSMA_BACKOFFS 4u
#define APP_RADIO154_FRAME_RETRIES 3u
#define APP_RADIO154_UNIT_BACKOFF_US 320u

static uint8_t g_own[NTL_154_ADDR_LEN];
static bool g_ready;
static bool g_rx_on;
static volatile uint32_t g_rx_dropped;
static app_radio154_rx_fn g_rx_fn;

/* the result of the transmission in progress, written by the driver's
 * callbacks (interrupt) and read by app_radio154_tx() (task) */
static SemaphoreHandle_t g_tx_sem;
static volatile int32_t g_tx_result;

/*
 * A frame received (interrupt context, IRAM as the driver's event callbacks
 * must be: esp_ieee802154_types.h, "please locate them in IRAM, see
 * IRAM_ATTR").
 *
 * The buffer the driver hands over (esp_ieee802154.h, esp_ieee802154_receive_done):
 *   | Len | MHR | MAC payload (no FCS) |
 * with "the FCS field ... replaced by RSSI and LQI value of the received
 * frame". frame[0] is the length octet (bit 7 masked in ieee802154_receive_done,
 * dev.c:99): the PSDU length including the FCS, which the driver also reads as
 * its RSSI/LQI index — dev.c:257-258:
 *     rssi = s_rx_frame[s_rx_index][len - 1]; // crc is not written to rx buffer
 *     lqi  = s_rx_frame[s_rx_index][len];
 * The PSDU the callback copies out is frame[1..len]: its last two octets are
 * RSSI and LQI, NOT the FCS. Only copy here; the worker task rebuilds the FCS
 * (app_radio154_rx_fix_fcs) before the binding checks it.
 *
 * The driver's buffer is given back at once (esp_ieee802154_receive_handle_done),
 * as the probe of inputs/probe154 does.
 */
void IRAM_ATTR esp_ieee802154_receive_done(uint8_t *frame,
					   esp_ieee802154_frame_info_t *frame_info)
{
	struct app_radio154_rx f;
	uint8_t len;

	if (frame == NULL) {
		return;
	}
	len = (uint8_t)(frame[0] & 0x7fu);
	if (len > APP_RADIO154_MAX_PSDU) {
		len = (uint8_t)APP_RADIO154_MAX_PSDU;
	}
	memset(&f, 0, sizeof(f));
	f.len = len;
	if (len > 0u) {
		memcpy(f.data, frame + 1, len);
	}
	f.rssi = (frame_info != NULL) ? frame_info->rssi : 0;
	f.uptime_ms = (uint32_t)(esp_timer_get_time() / 1000);
	esp_ieee802154_receive_handle_done(frame);
	if (g_rx_fn != NULL) {
		g_rx_fn(&f);
	} else {
		g_rx_dropped++;
	}
}

/*
 * The transmission succeeded: the frame was sent; when it requested a MAC
 * acknowledgement the acknowledgement arrived (the driver's RX_ACK state,
 * dev.c:523-530, ends here). For an ACK the driver gives the ACK frame in its
 * receive buffer, which is handed back as the header requires ("user must
 * call esp_ieee802154_receive_handle_done() to notify 802.15.4 driver after
 * the ack frame is handled"); the NTL layer has no use for the ACK frame
 * itself (the MAC acknowledgement is the radio's, REQ-I-6).
 */
void IRAM_ATTR esp_ieee802154_transmit_done(const uint8_t *frame,
					    const uint8_t *ack,
					    esp_ieee802154_frame_info_t *ack_frame_info)
{
	BaseType_t woken = pdFALSE;

	(void)frame;
	(void)ack_frame_info;
	if (ack != NULL) {
		esp_ieee802154_receive_handle_done(ack);
	}
	g_tx_result = 0;
	if (g_tx_sem != NULL) {
		xSemaphoreGiveFromISR(g_tx_sem, &woken);
	}
	if (woken == pdTRUE) {
		portYIELD_FROM_ISR();
	}
}

/*
 * The transmission failed. esp_ieee802154_tx_error_t (esp_ieee802154_types.h):
 * CCA busy (the channel was not clear: channel access failure), NO_ACK (the
 * ACK timer expired) and INVALID_ACK (a bad ACK frame) are the two results the
 * NTL binding knows (no acknowledgement), everything else is a radio error.
 */
void IRAM_ATTR esp_ieee802154_transmit_failed(const uint8_t *frame,
					      esp_ieee802154_tx_error_t error)
{
	BaseType_t woken = pdFALSE;

	(void)frame;
	switch (error) {
	case ESP_IEEE802154_TX_ERR_CCA_BUSY:
		g_tx_result = -EBUSY;
		break;
	case ESP_IEEE802154_TX_ERR_NO_ACK:
	case ESP_IEEE802154_TX_ERR_INVALID_ACK:
		g_tx_result = -ENOMSG;
		break;
	default:
		g_tx_result = -EIO;
		break;
	}
	if (g_tx_sem != NULL) {
		xSemaphoreGiveFromISR(g_tx_sem, &woken);
	}
	if (woken == pdTRUE) {
		portYIELD_FROM_ISR();
	}
}

void app_radio154_rx_fix_fcs(struct app_radio154_rx *f)
{
	uint8_t fcs[NTL_154_FCS_LEN];

	if (f == NULL || f->len < NTL_154_FCS_LEN ||
	    f->len > APP_RADIO154_MAX_PSDU) {
		return;
	}
	ntl_frame154_fcs(f->data, (size_t)f->len - NTL_154_FCS_LEN, fcs);
	memcpy(f->data + f->len - NTL_154_FCS_LEN, fcs, NTL_154_FCS_LEN);
}

void app_radio154_set_rx_handler(app_radio154_rx_fn fn)
{
	g_rx_fn = fn;
}

char *app_radio154_hex(char *out, const uint8_t *d, size_t n)
{
	static const char digits[] = "0123456789abcdef";

	for (size_t i = 0; i < n; i++) {
		out[2 * i] = digits[d[i] >> 4];
		out[2 * i + 1] = digits[d[i] & 0x0fu];
	}
	out[2 * n] = '\0';
	return out;
}

uint32_t app_radio154_uptime_ms(void)
{
	return (uint32_t)(esp_timer_get_time() / 1000);
}

/* The chip's own extended address: esp_read_mac(ESP_MAC_IEEE802154) is 8
 * octets (esp_mac.h: "8 bytes for EUI-64(used for IEEE 802.15.4)") built from
 * the MAC_EXT and MAC_FACTORY eFuses. The same 8 octets are given to
 * esp_ieee802154_set_extended_address() and printed in the ready line. */
static void platform_own_addr(uint8_t own[NTL_154_ADDR_LEN])
{
	if (esp_read_mac(own, ESP_MAC_IEEE802154) != ESP_OK) {
		memset(own, 0, NTL_154_ADDR_LEN);
	}
}

int app_radio154_init(uint16_t pan_id, uint16_t channel, int16_t tx_power_dbm,
		      uint8_t own[8])
{
	esp_err_t err;

	if (own != NULL) {
		memcpy(g_own, own, NTL_154_ADDR_LEN);
	} else {
		platform_own_addr(g_own);
	}
	if (g_tx_sem == NULL) {
		g_tx_sem = xSemaphoreCreateBinary();
		if (g_tx_sem == NULL) {
			return -ENOMEM;
		}
	}
	err = esp_ieee802154_enable();
	if (err != ESP_OK) {
		return -EIO;
	}
	/* §9.6/§9.7 check 2: the radio's address filter. Not promiscuous: frames
	 * are accepted only for the PAN ID and the own extended address (or a
	 * broadcast address) and the hardware answers a frame that requests an
	 * acknowledgement (esp_ieee802154_set_promiscuous(false) also sets
	 * auto_ack_rx and auto_ack_tx, esp_ieee802154.c:110-117). */
	err = esp_ieee802154_set_promiscuous(false);
	if (err == ESP_OK) {
		err = esp_ieee802154_set_panid(pan_id);
	}
	if (err == ESP_OK) {
		err = esp_ieee802154_set_extended_address(g_own);
	}
	if (err == ESP_OK) {
		err = esp_ieee802154_set_channel((uint8_t)channel);
	}
	if (err == ESP_OK) {
		err = esp_ieee802154_set_txpower((int8_t)tx_power_dbm);
	}
	if (err != ESP_OK) {
		return -EIO;
	}
	/* rx_when_idle: after a received frame (and after a transmission) the
	 * driver returns to RX by itself (next_operation(), dev.c:488-505);
	 * app_radio154_rx(false) clears it before sleeping, so that a
	 * transmission does not turn the receiver on again. */
	(void)esp_ieee802154_set_rx_when_idle(true);
	err = esp_ieee802154_receive();
	if (err != ESP_OK) {
		return -EIO;
	}
	g_rx_on = true;
	g_ready = true;
	return 0;
}

const uint8_t *app_radio154_own(void)
{
	return g_own;
}

int app_radio154_rx(bool on)
{
	esp_err_t err;

	if (!g_ready) {
		return -ENODEV;
	}
	if (on == g_rx_on) {
		return 0;
	}
	if (on) {
		(void)esp_ieee802154_set_rx_when_idle(true);
		err = esp_ieee802154_receive();
	} else {
		(void)esp_ieee802154_set_rx_when_idle(false);
		err = esp_ieee802154_sleep();
	}
	if (err != ESP_OK) {
		return -EIO;
	}
	g_rx_on = on;
	return 0;
}

bool app_radio154_rx_on(void)
{
	return g_rx_on;
}

/* True while the RF subsystem (the 802.15.4 PHY) is powered: the radio was
 * initialised and not put to sleep. esp_ieee802154_enable() turns the PHY on
 * (ieee802154_rf_enable() -> esp_phy_enable(PHY_MODEM_IEEE802154),
 * esp_ieee802154.c:35-42, esp_ieee802154_dev.c:1201-1207) and
 * esp_ieee802154_sleep() turns it off (app_radio154_rx(false);
 * esp_ieee802154_dev.c:1209-1219, 1193-1199). The platform's random generator
 * needs it: the ESP-IDF RNG gives true random numbers only while the RF
 * subsystem is enabled (esp_random.h; Programming Guide, Random Number
 * Generation; app_random.c). */
bool app_radio154_rf_on(void)
{
	return g_ready && g_rx_on;
}

/* One esp_ieee802154_transmit() with CCA and its result. The callbacks of the
 * driver may run inside esp_ieee802154_transmit() itself when the radio cannot
 * start (dev.c:1033-1044: a frame being received, or an ACK being sent), so
 * the semaphore is drained before the call and the result read after it. */
static int tx_attempt(const uint8_t *frame)
{
	while (xSemaphoreTake(g_tx_sem, 0) == pdTRUE) {
	}
	g_tx_result = -EIO;
	if (esp_ieee802154_transmit(frame, true) != ESP_OK) {
		return -EIO;
	}
	if (xSemaphoreTake(g_tx_sem, pdMS_TO_TICKS(APP_RADIO154_TX_TIMEOUT_MS)) !=
	    pdTRUE) {
		return -EIO;
	}
	return (int)g_tx_result;
}

/* The backoff of the standard is a whole number of unit backoff periods
 * (aUnitBackoffPeriod = 20 symbols of 16 us = 320 us). The wait is the
 * FreeRTOS tick of this firmware (CONFIG_FREERTOS_HZ = 1000, 1 tick = 1 ms):
 * a backoff that is not a whole number of ticks is rounded UP to the next
 * tick (1 unit = 320 us waits 1 ms, 4 units = 1.28 ms waits 2 ms), and a draw
 * of 0 units waits nothing. */
static void backoff_wait(uint32_t units)
{
	uint32_t us;

	if (units == 0u) {
		return;
	}
	us = units * APP_RADIO154_UNIT_BACKOFF_US;
	vTaskDelay(pdMS_TO_TICKS((us + 999u) / 1000u));
}

/* CSMA-CA of one frame (IEEE 802.15.4 7.5.1.4, unslotted; macMinBE 3,
 * macMaxBE 5, macMaxCSMABackoffs 4): NB = 0, BE = macMinBE; a random backoff
 * of 0..2^BE - 1 unit backoff periods BEFORE EVERY CCA, the first one
 * included; then CCA and transmission by the driver
 * (esp_ieee802154_transmit(frame, true)). When the CCA is busy NB++,
 * BE = min(BE + 1, macMaxBE) and the backoff is drawn again, until
 * NB > macMaxCSMABackoffs: channel access failure (-EBUSY). Returns 0,
 * -ENOMSG (no acknowledgement), -EBUSY or another negative code. */
static int tx_csma(const uint8_t *frame)
{
	for (unsigned int nb = 0; nb <= APP_RADIO154_CSMA_BACKOFFS; nb++) {
		unsigned int be = APP_RADIO154_MIN_BE + nb;
		int rc;

		if (be > APP_RADIO154_MAX_BE) {
			be = APP_RADIO154_MAX_BE;
		}
		backoff_wait(esp_random() % (1u << be));
		rc = tx_attempt(frame);
		if (rc == -EBUSY) {
			continue;
		}
		return rc;
	}
	return -EBUSY;
}

int app_radio154_tx(const uint8_t *psdu, size_t len)
{
	/* the driver's frame buffer: the length octet (PSDU length including the
	 * FCS, the hardware calculates and appends the FCS: esp_ieee802154.h,
	 * esp_ieee802154_transmit) followed by the PSDU without its FCS */
	uint8_t frame[APP_RADIO154_MAX_PSDU + 1];

	if (!g_ready || psdu == NULL || len == 0u ||
	    len + NTL_154_FCS_LEN > APP_RADIO154_MAX_PSDU ||
	    len > APP_RADIO154_MAX_PSDU) {
		return -EINVAL;
	}
	frame[0] = (uint8_t)(len + NTL_154_FCS_LEN);
	memcpy(frame + 1, psdu, len);
	for (unsigned int retry = 0; retry <= APP_RADIO154_FRAME_RETRIES;
	     retry++) {
		int rc = tx_csma(frame);

		if (rc != -ENOMSG) {
			/* sent and acknowledged (0), or a result that is not
			 * the loss of the MAC acknowledgement (channel access
			 * failure, radio error): no retransmission */
			return rc;
		}
	}
	return -ENOMSG;
}

uint32_t app_radio154_rx_dropped(void)
{
	return g_rx_dropped;
}

uint8_t app_radio154_first_seq(void)
{
	uint8_t b = 0;

	esp_fill_random(&b, 1);
	return b;
}
