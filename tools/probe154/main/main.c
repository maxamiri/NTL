/* 802.15.4 bench probe: prints every frame heard, sends any frame given as hex. No NTL logic.
 * Out:  RX <us> <rssi> <lqi> <psdu hex, without FCS> | TX ok | TX fail <n> | ERR <text>
 * In:   T <psdu hex, without FCS> (send)  |  C <11..26> (channel)
 *       I <pan, 2 octets hex> <extended address, 8 octets hex, both in the order of the frame>: takes this
 *         address; the radio then acknowledges frames sent to it (the attacker poses as that device)
 *       I  (alone): listens to everything again and acknowledges nothing */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "esp_attr.h"
#include "esp_err.h"
#include "esp_timer.h"
#include "esp_ieee802154.h"
#include "nvs_flash.h"
#include "driver/usb_serial_jtag.h"
enum { EV_RX, EV_TXOK, EV_TXFAIL };
typedef struct { uint8_t kind, err, lqi; int8_t rssi; int64_t t; uint8_t f[128]; } ev_t;
static QueueHandle_t q;
static volatile uint32_t dropped;
static void IRAM_ATTR put(ev_t *e)
{
	BaseType_t w = pdFALSE;
	if (xQueueSendFromISR(q, e, &w) != pdTRUE) dropped++;
	if (w) portYIELD_FROM_ISR();
}
void IRAM_ATTR esp_ieee802154_receive_done(uint8_t *f, esp_ieee802154_frame_info_t *i)
{
	ev_t e = { .kind = EV_RX, .rssi = i->rssi, .lqi = i->lqi, .t = esp_timer_get_time() };
	memcpy(e.f, f, (f[0] & 0x7f) + 1);
	esp_ieee802154_receive_handle_done(f);
	put(&e);
}
void IRAM_ATTR esp_ieee802154_transmit_done(const uint8_t *f, const uint8_t *ack, esp_ieee802154_frame_info_t *i)
{
	ev_t e = { .kind = EV_TXOK };
	if (ack) esp_ieee802154_receive_handle_done(ack);
	put(&e);
}
void IRAM_ATTR esp_ieee802154_transmit_failed(const uint8_t *f, esp_ieee802154_tx_error_t err)
{
	ev_t e = { .kind = EV_TXFAIL, .err = err };
	put(&e);
}
static uint8_t tx[128];
static void out(const char *s, size_t n) { usb_serial_jtag_write_bytes(s, n, pdMS_TO_TICKS(50)); }
static void cmd(char *l)
{
	if (l[0] == 'C') {
		int c = atoi(l + 1);
		if (c < 11 || c > 26) { out("ERR channel\n", 12); return; }
		esp_ieee802154_set_channel(c); esp_ieee802154_receive(); out("CH ok\n", 6); return;
	}
	if (l[0] == 'I') {
		unsigned v[10]; int n = 0; const char *h = l + 1;
		while (n < 10) { while (*h == ' ') h++; if (sscanf(h, "%2x", &v[n]) != 1) break; h += 2; n++; }
		if (n == 0) { esp_ieee802154_set_promiscuous(true); esp_ieee802154_receive(); out("ID off\n", 7); return; }
		if (n != 10) { out("ERR address\n", 12); return; }
		uint8_t x[8]; for (int k = 0; k < 8; k++) x[k] = v[k + 2];
		esp_ieee802154_set_panid(v[0] | v[1] << 8); esp_ieee802154_set_extended_address(x);
		esp_ieee802154_set_promiscuous(false); esp_ieee802154_receive(); out("ID ok\n", 6); return;
	}
	if (l[0] != 'T') { out("ERR command\n", 12); return; }
	const char *p = l + 1; while (*p == ' ') p++;
	size_t n = strlen(p);
	if (n < 2 || n % 2 || n / 2 > 125) { out("ERR length\n", 11); return; }
	for (size_t k = 0; k < n / 2; k++) {
		unsigned v; char h[3] = { p[2 * k], p[2 * k + 1], 0 };
		if (sscanf(h, "%2x", &v) != 1) { out("ERR hex\n", 8); return; }
		tx[k + 1] = v;
	}
	tx[0] = n / 2 + 2; /* the radio appends the FCS */
	if (esp_ieee802154_transmit(tx, false) != ESP_OK) out("ERR transmit\n", 13);
}
void app_main(void)
{
	usb_serial_jtag_driver_config_t uc = { .tx_buffer_size = 8192, .rx_buffer_size = 1024 };
	q = xQueueCreate(32, sizeof(ev_t));
	ESP_ERROR_CHECK(nvs_flash_init());
	ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&uc));
	ESP_ERROR_CHECK(esp_ieee802154_enable());
	esp_ieee802154_set_promiscuous(true);
	esp_ieee802154_set_rx_when_idle(true);
	esp_ieee802154_set_channel(20);
	esp_ieee802154_set_txpower(0);
	esp_ieee802154_receive();
	out("PROBE ready ch=20\n", 18);
	static char line[300], o[340]; size_t len = 0; uint32_t seen = 0; ev_t e;
	while (1) {
		while (xQueueReceive(q, &e, pdMS_TO_TICKS(2)) == pdTRUE) {
			if (e.kind == EV_RX) {
				int n = snprintf(o, sizeof o, "RX %lld %d %u ", e.t, e.rssi, e.lqi), L = (e.f[0] & 0x7f) - 2;
				for (int k = 0; k < L; k++) n += snprintf(o + n, sizeof o - n, "%02x", e.f[k + 1]);
				o[n++] = '\n'; out(o, n);
			} else if (e.kind == EV_TXOK) out("TX ok\n", 6);
			else out(o, snprintf(o, sizeof o, "TX fail %u\n", e.err));
		}
		if (dropped != seen) { seen = dropped; out(o, snprintf(o, sizeof o, "ERR dropped %lu\n", (unsigned long)seen)); }
		char c;
		while (usb_serial_jtag_read_bytes(&c, 1, 0) == 1) {
			if (c == '\n' || c == '\r') { line[len] = 0; if (len) cmd(line); len = 0; }
			else if (len < sizeof line - 1) line[len++] = c;
		}
	}
}
