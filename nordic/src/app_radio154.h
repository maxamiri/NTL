/*
 * NTL firmware — the IEEE 802.15.4 radio of both roles (spec 1.0.0,
 * ieee802154.md §9.1): the raw mode of the Zephyr nrf5 driver, (CONFIG_IEEE802154_RAW_MODE, CONFIG_NETWORKING).
 *
 * The receive callback (net_recv_data, raw mode) only copies the frame into a
 * queue; every frame is handled by the role's worker thread (app_wired154.c,
 * app_battery154.c). A transmission blocks until the driver reports its
 * result (the MAC acknowledgement or its loss), so the frames that arrive
 * meanwhile wait in the queue and are handled before the confirm — the order
 * ieee802154.md §9.7 needs (the ACK frame before the DATA frame's confirm).
 *
 * In raw mode the driver's CONFIG_IEEE802154_L2_PKT_INCL_FCS is set: the
 * received PSDU has its full length, but its last two octets are not the FCS;
 * net_recv_data() puts the FCS back (a frame with a wrong FCS is dropped by
 * the radio and never arrives, REQ-I-7); the transmitter expects
 * the PSDU without its FCS and appends the FCS itself.
 */
#ifndef APP_RADIO154_H
#define APP_RADIO154_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>

#define APP_RADIO154_MAX_PSDU 127u /* aMaxPHYPacketSize */
#define APP_RADIO154_RXQ 8u

struct app_radio154_rx {
	uint8_t len; /* the PSDU length, FCS included */
	uint8_t data[APP_RADIO154_MAX_PSDU];
	int8_t rssi;
	uint32_t uptime_ms;
};

/* Finds the radio (DT_CHOSEN(zephyr_ieee802154)), applies the address filter
 * (PAN ID and the device's own extended address, §9.6/§9.7 check 2), sets the
 * channel and the transmit power and starts the radio. `own` is 8 octets in
 * transmission order; NULL takes the platform's (the driver's EUI-64 from
 * FICR). Returns 0 on success, a negative code otherwise. */
int app_radio154_init(uint16_t pan_id, uint16_t channel, int16_t tx_power_dbm,
		      uint8_t own[8]);

/* The device's own extended address, in transmission order (§9.4). */
const uint8_t *app_radio154_own(void);

/* The receiver on / off (api->start / api->stop); the driver's return code. */
int app_radio154_rx(bool on);
bool app_radio154_rx_on(void);

/* Sends one PSDU (the FCS is not in `psdu`: the driver appends it) and waits
 * for the result. 0: transmitted (and MAC-acknowledged when the frame
 * requested one); -ENOMSG: macMaxFrameRetries used up, no MAC
 * acknowledgement; -EBUSY: channel access failure; -EIO or another negative
 * code: radio error. */
int app_radio154_tx(const uint8_t *psdu, size_t len);

/* The handler of a received frame: called from the driver's receive path
 * (net_recv_data) with the frame already copied out of the net_pkt; it must
 * only copy the frame further (the adapter puts it into its event queue) and
 * return — the protocol core runs in the role's worker thread. */
typedef void (*app_radio154_rx_fn)(const struct app_radio154_rx *f);
void app_radio154_set_rx_handler(app_radio154_rx_fn fn);

/* Frames that arrived before a handler was set, or that the handler could not
 * take (counted, one console line each). */
uint32_t app_radio154_rx_dropped(void);

/* One console line with the number of repeated frames, when it has changed. */
void app_radio154_print_repeats(void);

/* Writes the hex of n octets into out (2n + 1 octets) and returns out. */
char *app_radio154_hex(char *out, const uint8_t *d, size_t n);

/* REQ-I-16: the first sequence number after a start, drawn uniformly from
 * 0..255 (psa_generate_random). If the draw fails the value is mixed from
 * the own address and the uptime and that is said on the console. */
uint8_t app_radio154_first_seq(void);

#endif /* APP_RADIO154_H */
