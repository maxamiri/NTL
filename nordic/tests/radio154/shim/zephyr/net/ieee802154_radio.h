/* Host stand-in for <zephyr/net/ieee802154_radio.h>: the radio API the
 * adapter calls and the driver stand-in implements. */
#ifndef SHIM_ZEPHYR_NET_IEEE802154_RADIO_H
#define SHIM_ZEPHYR_NET_IEEE802154_RADIO_H

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/net/ieee802154.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_pkt.h>

enum ieee802154_tx_mode {
	IEEE802154_TX_MODE_DIRECT = 0,
	IEEE802154_TX_MODE_CCA,
	IEEE802154_TX_MODE_CSMA_CA,
	IEEE802154_TX_MODE_TXTIME,
	IEEE802154_TX_MODE_TXTIME_CCA,
};

enum ieee802154_filter_type {
	IEEE802154_FILTER_TYPE_PAN_ID = 0,
	IEEE802154_FILTER_TYPE_IEEE_ADDR,
};

struct ieee802154_filter {
	uint16_t pan_id;
	const uint8_t *ieee_addr;
};

struct ieee802154_radio_api {
	int (*tx)(const struct device *dev, enum ieee802154_tx_mode mode,
		  struct net_pkt *pkt, struct net_buf *buf);
	int (*filter)(const struct device *dev, bool set,
		      enum ieee802154_filter_type type,
		      const struct ieee802154_filter *filter);
	int (*set_channel)(const struct device *dev, uint16_t channel);
	int (*set_txpower)(const struct device *dev, int16_t dbm);
	int (*start)(const struct device *dev);
	int (*stop)(const struct device *dev);
};

/* the driver stand-in of shim.c */
extern const struct ieee802154_radio_api shim_radio_api;

#endif /* SHIM_ZEPHYR_NET_IEEE802154_RADIO_H */
