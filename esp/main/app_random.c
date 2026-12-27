/*
 * NTL firmware, ESP32-C6 — the platform's cryptographic random generator
 * (int ntl_random(uint8_t *out, size_t len), 0 = filled).
 *
 * The protocol core (core/ntl/) names ntl_random() (ntl_types.h) and
 * never uses a fixed or a partly filled value: a non-zero return and an
 * all-zero W or B are both a failure of the generator. The
 * generator of ESP-IDF is esp_fill_random() (esp_random.h):
 *
 *   "Fill a buffer with random bytes from hardware RNG"
 *   "This function is implemented via calls to esp_random(), so the same
 *    constraints apply."
 *   esp_random(): "If Wi-Fi or Bluetooth are enabled, this function returns
 *    true random numbers. In other situations, if true random numbers are
 *    required then consult the ESP-IDF Programming Guide 'Random Number
 *    Generation' section for necessary prerequisites."
 *
 * The Programming Guide (ESP32-C6, ESP-IDF v6.1.1, Random Number Generation)
 * names the conditions: "The hardware RNG produces true random numbers so
 * long as one or more of the following conditions are met: RF subsystem is
 * enabled, i.e., Wi-Fi or Bluetooth or 802.15.4 Thread/Zigbee are enabled.
 * When enabled, the RF subsystem internally enables the High Speed ADC that
 * can be used as the entropy source. The High Speed ADC may only be available
 * when the respective RF subsystem is active (e.g., not in sleep mode); [...]
 * The internal entropy source SAR ADC has been enabled by calling
 * bootloader_random_enable() and not yet disabled by calling
 * bootloader_random_disable(); [...] While the ESP-IDF Second Stage Bootloader
 * is running." - and: "If none of the above conditions are true, the output of
 * the RNG should be considered as pseudo-random only."
 *
 * This firmware does not use Wi-Fi, Bluetooth or OpenThread: its RF subsystem
 * is the 802.15.4 PHY of the radio layer, which esp_ieee802154_enable() turns
 * on (ieee802154_rf_enable() -> esp_phy_enable(PHY_MODEM_IEEE802154),
 * esp_ieee802154.c:35-42, esp_ieee802154_dev.c:1201-1207) and
 * esp_ieee802154_sleep() turns off (app_radio154_rx(false): the battery role
 * sleeps the radio when it is idle). bootloader_random_enable() is not used:
 * the Guide requires bootloader_random_disable() "before using any of the
 * following features: ADC, Wi-Fi or Bluetooth or 802.15.4 Thread/Zigbee" and
 * warns that the ADC entropy source "is not safe if any other subsystem is
 * accessing the RF subsystem or the ADC at the same time".
 *
 * So the condition that holds here is the first one, and this function makes
 * sure of it before every value: the radio layer reports whether the RF
 * subsystem is on (app_radio154_rf_on()). When it is not, no value is drawn
 * and the call fails (-1): the core answers the wired role with no nonce frame
 * and Refuse(NOT_NOW) and the battery role with no DATA message and outcome
 * PROTOCOL. The failure is passed on, never hidden.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "esp_random.h"

#include "app_radio154.h"
#include "ntl/ntl_types.h"

int ntl_random(uint8_t *out, size_t len)
{
	if (out == NULL || len == 0u) {
		return -1;
	}
	if (!app_radio154_rf_on()) {
		printf("NTL: the RF subsystem is off, the RNG would be pseudo-random only; no value drawn\n");
		return -1;
	}
	esp_fill_random(out, len);
	return 0;
}
