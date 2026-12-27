/*
 * NTL firmware, ESP32-C6 (ESP-IDF v6.1.1) — the IEEE 802.15.4 radio of
 * both roles (spec 1.0.0, ieee802154.md §9.1). The counterpart of
 * nordic/src/app_radio154.h (Zephyr, nRF boards).
 *
 * The radio is the ESP-IDF driver of components/ieee802154 (esp_ieee802154.h,
 * ESP-IDF v6.1.1): esp_ieee802154_enable(), set_panid(), set_extended_address(),
 * set_promiscuous(false) (address filter and automatic acknowledgement in
 * hardware), set_channel(), set_txpower(), receive() / sleep() and transmit().
 *
 * The receive callback (esp_ieee802154_receive_done) runs in the driver's
 * interrupt: it only copies the frame, gives the driver's buffer back and
 * hands the copy to the handler the adapter registered (which puts it into
 * the role's queue). The binding runs in the role's worker task.
 *
 * The driver hands over a PSDU whose last two octets are NOT the FCS: the
 * header says "the FCS field is replaced by RSSI and LQI value of the received
 * frame" and the driver reads rssi = frame[len - 1], lqi = frame[len]
 * (esp_ieee802154_dev.c:257-258). app_radio154_rx_fix_fcs() rebuilds the two
 * octets from the MHR and MSDU (ntl_frame154_fcs) before the binding sees the
 * frame — the same trap as the nRF driver's "LQI or FCS" pair.
 *
 * A transmission blocks until the driver reports its result:
 * esp_ieee802154_transmit_done() (the frame was sent; when it requested a MAC
 * acknowledgement the acknowledgement arrived) or esp_ieee802154_transmit_failed()
 * (CCA busy, no acknowledgement, an error). The driver does one CCA and one
 * transmission per call; the CSMA-CA of the standard (macMaxCSMABackoffs,
 * macMaxFrameRetries) is run here around it.
 */
#ifndef APP_RADIO154_H
#define APP_RADIO154_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define APP_RADIO154_MAX_PSDU 127u /* aMaxPHYPacketSize */
#define APP_RADIO154_RXQ 16u

struct app_radio154_rx {
	uint8_t len; /* the PSDU length: the last two octets are included */
	uint8_t data[APP_RADIO154_MAX_PSDU];
	int8_t rssi;
	uint32_t uptime_ms;
};

/* Turns the radio on: esp_ieee802154_enable(), the PAN ID and own extended
 * address filters (not promiscuous: address filter and automatic
 * acknowledgement in hardware), the channel, the transmit power, and the
 * receiver on. `own` is 8 octets in transmission order (the 8 octets given to
 * esp_ieee802154_set_extended_address() and printed in the ready line);
 * NULL takes the chip's EUI-64 (esp_read_mac(ESP_MAC_IEEE802154)).
 * Returns 0 on success, a negative code on error. */
int app_radio154_init(uint16_t pan_id, uint16_t channel, int16_t tx_power_dbm,
		      uint8_t own[8]);

/* The device's own extended address, in transmission order (§9.4). */
const uint8_t *app_radio154_own(void);

/* The receiver on (esp_ieee802154_receive()) / off (esp_ieee802154_sleep());
 * the driver's result as 0 or -EIO. */
int app_radio154_rx(bool on);
bool app_radio154_rx_on(void);
/* True while the RF subsystem (the 802.15.4 PHY) is powered: the radio was
 * initialised and not put to sleep. app_random.c draws from the hardware RNG
 * only when this holds (the RNG gives true random numbers only while the RF
 * subsystem is enabled). */
bool app_radio154_rf_on(void);

/* Sends one PSDU (the FCS is not in `psdu`: the radio appends it) and waits
 * for the result. The frame goes with CSMA-CA: a CCA before each attempt
 * (up to APP_RADIO154_CSMA_BACKOFFS+1 attempts, random backoff between them),
 * and up to APP_RADIO154_FRAME_RETRIES retransmissions after a lost MAC
 * acknowledgement. 0: transmitted (and MAC-acknowledged when the frame
 * requested one); -ENOMSG: macMaxFrameRetries used up, no MAC acknowledgement;
 * -EBUSY: channel access failure; -EIO or another negative code: radio error. */
int app_radio154_tx(const uint8_t *psdu, size_t len);

/* The handler of a received frame, called from the driver's interrupt
 * (esp_ieee802154_receive_done) with the frame already copied out of the
 * driver's buffer; it must only copy the frame further (the adapter puts it
 * into its event queue with xQueueSendFromISR) and return — the protocol core
 * runs in the role's worker task. */
typedef void (*app_radio154_rx_fn)(const struct app_radio154_rx *f);
void app_radio154_set_rx_handler(app_radio154_rx_fn fn);

/* Rebuilds the FCS of a received frame (the driver's last two octets are RSSI
 * and LQI, not the FCS). Called by the worker task before the frame goes to
 * the binding; not in the interrupt. */
void app_radio154_rx_fix_fcs(struct app_radio154_rx *f);

/* Frames that arrived before a handler was set (counted, no console line: the
 * counter is not printable from the interrupt). */
uint32_t app_radio154_rx_dropped(void);

/* Writes the hex of n octets into out (2n + 1 octets) and returns out. */
char *app_radio154_hex(char *out, const uint8_t *d, size_t n);

/* REQ-I-16: the first sequence number after a start, drawn uniformly from
 * 0..255 (esp_fill_random, the chip's hardware random source). */
uint8_t app_radio154_first_seq(void);

/* Milliseconds since boot (esp_timer_get_time() / 1000). */
uint32_t app_radio154_uptime_ms(void);

#endif /* APP_RADIO154_H */
