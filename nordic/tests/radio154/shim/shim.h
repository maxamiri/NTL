/*
 * Host stand-in for the nRF 802.15.4 driver (ieee802154_nrf5.c) and the
 * Zephyr kernel that app_radio154.c and app_battery154.c use: the test of the
 * whole path from net_recv_data() to the outcome .
 *
 * What the stand-in does the way the real driver does:
 *  - receive: one frame handed to net_recv_data() has the length of the PSDU
 *    as the driver counts it (CONFIG_IEEE802154_L2_PKT_INCL_FCS: pkt_len =
 *    psdu[0]) and its LAST TWO OCTETS ARE NOT THE FCS: with automatic CRC
 *    handling they are the driver's "LQI or FCS" pair (ieee802154_nrf5.c
 *    line 170-174). The real radio drops a frame with a wrong FCS as an RX
 *    failure (nrf_802154_receive_failed, INVALID_FCS, lines 1176-1177) and
 *    never hands it over; this stand-in only hands over frames it is given.
 *  - transmit: api->tx() receives the PSDU WITHOUT its FCS (the driver appends
 *    it: tx_psdu[0] = payload_len + IEEE802154_FCS_LENGTH, line 602) and is
 *    given a net_buf to read; the stand-in appends the FCS with
 *    ntl_frame154_fcs(), records the frame on the air and calls the peer
 *    callback (the wired device of the test) BEFORE it returns its result —
 *    the ordering of a real transmission, where the answer of the peer can
 *    arrive while api->tx() blocks (REQ-S-11).
 */
#ifndef RADIO154_SHIM_H
#define RADIO154_SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SHIM_MAX_TX 16

/* the driver's calls the test may count */
enum {
	SHIM_CALL_FILTER_PAN = 0,
	SHIM_CALL_FILTER_ADDR,
	SHIM_CALL_CHANNEL,
	SHIM_CALL_TXPOWER,
	SHIM_CALL_START,
	SHIM_CALL_STOP,
	SHIM_CALL_TX,
	SHIM_CALL_N
};

/* One frame on the air (PSDU with its FCS) handed to net_recv_data() the way
 * the driver's RX thread does: psdu[0..len-3] then two octets that are not
 * the FCS. */
void shim_rx(const uint8_t *psdu, size_t len);

/* the wired device of the test: called with each frame the stand-in
 * transmits (on air, FCS included), before api->tx() returns */
typedef void (*shim_peer_fn)(const uint8_t *onair, size_t len);
void shim_set_peer(shim_peer_fn fn);

/* the result api->tx() returns (0: transmitted and MAC-acknowledged) */
void shim_set_tx_result(int rc);
/* the next n transmissions return rc, the ones after them the result above */
void shim_set_tx_fail_first(int n, int rc);
void shim_set_tx_mode_unavailable(bool direct_only);

/* what the stand-in transmitted */
int shim_tx_count(void);
size_t shim_tx_len(int i); /* octets on the air, FCS included */
const uint8_t *shim_tx_frame(int i);
uint8_t shim_tx_mode(int i);

int shim_calls(int which);
bool shim_rx_on(void);

#endif /* RADIO154_SHIM_H */
