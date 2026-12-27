/*
 * Host test stand-in for <esp_ieee802154.h> of ESP-IDF v6.1.1: the calls
 * app_radio154.c makes, and the two event callbacks it defines (the driver
 * calls them from its interrupt: esp_ieee802154_types.h, "The callbacks to
 * process ... events ... are in ISR context, please locate them in IRAM").
 */
#ifndef SHIM_ESP_IEEE802154_H
#define SHIM_ESP_IEEE802154_H

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

/* esp_ieee802154_types.h of ESP-IDF v6.1.1 (the values are its enum) */
typedef enum {
	ESP_IEEE802154_TX_ERR_NONE = 0,
	ESP_IEEE802154_TX_ERR_CCA_BUSY,
	ESP_IEEE802154_TX_ERR_ABORT,
	ESP_IEEE802154_TX_ERR_NO_ACK,
	ESP_IEEE802154_TX_ERR_INVALID_ACK,
	ESP_IEEE802154_TX_ERR_COEXIST,
	ESP_IEEE802154_TX_ERR_SECURITY,
} esp_ieee802154_tx_error_t;

/* esp_ieee802154_types.h: the fields the adapter reads (rssi) */
typedef struct {
	bool pending;
	bool process;
	uint8_t channel;
	int8_t rssi;
	uint8_t lqi;
	uint64_t timestamp;
} esp_ieee802154_frame_info_t;

esp_err_t esp_ieee802154_enable(void);
esp_err_t esp_ieee802154_set_promiscuous(bool enable);
esp_err_t esp_ieee802154_set_panid(uint16_t panid);
esp_err_t esp_ieee802154_set_extended_address(const uint8_t *ext_addr);
esp_err_t esp_ieee802154_set_channel(uint8_t channel);
esp_err_t esp_ieee802154_set_txpower(int8_t power);
esp_err_t esp_ieee802154_set_rx_when_idle(bool enable);
esp_err_t esp_ieee802154_receive(void);
esp_err_t esp_ieee802154_sleep(void);
esp_err_t esp_ieee802154_transmit(const uint8_t *frame, bool cca);
esp_err_t esp_ieee802154_receive_handle_done(const uint8_t *frame);

/* the driver's event callbacks, defined by the firmware (app_radio154.c) */
extern void esp_ieee802154_receive_done(uint8_t *frame,
					esp_ieee802154_frame_info_t *frame_info);
extern void esp_ieee802154_transmit_done(const uint8_t *frame,
					 const uint8_t *ack,
					 esp_ieee802154_frame_info_t *ack_frame_info);
extern void esp_ieee802154_transmit_failed(const uint8_t *frame,
					   esp_ieee802154_tx_error_t error);

#endif /* SHIM_ESP_IEEE802154_H */
