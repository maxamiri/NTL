/*
 * Host test stand-in for the ESP-IDF v6.1.1 IEEE 802.15.4 driver
 * (components/ieee802154) and for the FreeRTOS / esp_timer primitives the
 * ESP-IDF adapters use (app_radio154.c, app_battery154.c,
 * app_wired154.c).
 *
 * What the stand-in does the way the real driver does:
 *  - receive: shim_rx() hands a PSDU to esp_ieee802154_receive_done() in the
 *    driver's buffer layout (esp_ieee802154.h: "the FCS field is replaced by
 *    RSSI and LQI value of the received frame"; esp_ieee802154_dev.c:257-258:
 *    rssi = frame[len - 1], lqi = frame[len], len = frame[0] & 0x7f). The
 *    last two octets of the PSDU the callback copies out are therefore NOT the
 *    FCS; the real radio drops a frame with a wrong FCS (the abort reason
 *    IEEE802154_RX_ABORT_BY_CRC_ERROR) and never hands it over.
 *  - the receiver: a frame is delivered only while the radio receives
 *    (esp_ieee802154_receive() has been called, esp_ieee802154_sleep() has
 *    not); the driver drops a frame that arrives in another state.
 *  - transmit: esp_ieee802154_transmit(frame, cca) gets the driver's frame
 *    buffer ([0] the PSDU length including the FCS, then the PSDU without its
 *    FCS: the hardware appends the FCS). The stand-in puts the FCS on the air
 *    with ntl_frame154_fcs(), records the frame, calls the peer callback (the
 *    wired device of the test) BEFORE it reports the result, then calls
 *    esp_ieee802154_transmit_done() (ack pointer when the frame requested an
 *    acknowledgement, NULL otherwise) or esp_ieee802154_transmit_failed().
 */
#ifndef SHIM_H
#define SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SHIM_MAX_TX 16

/* the driver's calls the test may count */
enum {
	SHIM_CALL_ENABLE = 0,
	SHIM_CALL_PROMISCUOUS,
	SHIM_CALL_PANID,
	SHIM_CALL_EXT_ADDR,
	SHIM_CALL_CHANNEL,
	SHIM_CALL_TXPOWER,
	SHIM_CALL_RX_WHEN_IDLE,
	SHIM_CALL_RECEIVE,
	SHIM_CALL_SLEEP,
	SHIM_CALL_TX,
	SHIM_CALL_N
};

/* the chip's own extended address esp_read_mac(ESP_MAC_IEEE802154) returns
 * (default: the battery device of ieee802154.md 9.2) */
void shim_set_mac(const uint8_t mac[8]);

/* One frame on the air (PSDU with its FCS) handed to the driver's receive
 * callback the way the radio and the driver do: the last two octets of the
 * buffer are RSSI and LQI, not the FCS. */
void shim_rx(const uint8_t *psdu, size_t len);

/* the wired device of the test: called with each frame the stand-in
 * transmits (on air, FCS included), before the result is reported */
typedef void (*shim_peer_fn)(const uint8_t *onair, size_t len);
void shim_set_peer(shim_peer_fn fn);

/* the result of the next transmissions: 0 = transmitted (and acknowledged
 * when requested), or an esp_ieee802154_tx_error_t value */
void shim_set_tx_error(int err);

/* what the stand-in transmitted */
int shim_tx_count(void);
const uint8_t *shim_tx_frame(int i); /* the PSDU on the air, FCS included */
size_t shim_tx_len(int i);
bool shim_tx_cca(int i);

int shim_calls(int which);
bool shim_rx_on(void);
int shim_rx_radio_dropped(void); /* frames that arrived while the radio was off */

/* the console of the firmware: printf of the firmware objects is compiled to
 * shim_printf (run.sh: -Dprintf=shim_printf) */
const char *shim_console(void);
void shim_console_clear(void);

#endif /* SHIM_H */
