/*
 * NTL firmware — the IEEE 802.15.4 radio of both roles. See app_radio154.h.
 *
 * The same calls on the nRF5340 DK and the nRF54L15 DK: DEVICE_DT_GET(DT_CHOSEN(zephyr_ieee802154)), api->filter() with
 * IEEE802154_FILTER_TYPE_PAN_ID and IEEE802154_FILTER_TYPE_IEEE_ADDR,
 * api->set_channel(), api->set_txpower(), api->start(), and api->tx() with
 * IEEE802154_TX_MODE_CSMA_CA (IEEE802154_TX_MODE_DIRECT where the driver
 * does not offer CSMA-CA).
 */
#include "app_radio154.h"

#include <string.h>

#include <zephyr/device.h>
#include <zephyr/net/ieee802154_radio.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_pkt.h>
#include <zephyr/sys/printk.h>

#include <hal/nrf_ficr.h>

#include <psa/crypto.h>

#include "ntl/ntl_frame154.h"

/* The 802.15.4 images carry no Bluetooth code:
 * CONFIG_BT must be off; CMakeLists.txt also refuses the combination. */
BUILD_ASSERT(!IS_ENABLED(CONFIG_BT),
	     "an IEEE 802.15.4 image must not build the Bluetooth stack");

static const struct device *const g_dev =
	DEVICE_DT_GET(DT_CHOSEN(zephyr_ieee802154));
static const struct ieee802154_radio_api *g_api;
static uint8_t g_own[NTL_154_ADDR_LEN];
static bool g_ready;
static bool g_rx_on;
static bool g_csma_ca = true;
static uint32_t g_rx_dropped;

static app_radio154_rx_fn g_rx_fn;

/*
 * The raw-mode receive hook (net_recv_data; CONFIG_IEEE802154_L2_PKT_INCL_FCS
 * is set in raw mode, so the length the driver gives is the PSDU length as it
 * counts the last two octets).
 *
 * The FCS is put back before the frame goes any further. The Nordic driver
 * hands over only frames whose FCS the radio has checked: a frame with a
 * wrong FCS is an RX failure of the radio and is never delivered — Zephyr
 * v4.4.2 drivers/ieee802154/ieee802154_nrf5.c, nrf_802154_receive_failed():
 * `case NRF_802154_RX_ERROR_INVALID_FCS: reason = IEEE802154_RX_FAIL_INVALID_FCS;`
 * (lines 1176-1177); the delivered frames are the ones nrf_802154_received_raw()
 * puts into the RX fifo (`k_fifo_put(&nrf5_data.rx_fifo, ...)`, line 1142).
 * With automatic CRC handling the last two octets of the frame the driver
 * copies out are not the FCS ("The last 2 bytes contain LQI or FCS, depending
 * if automatic CRC handling is enabled or not, respectively",
 * ieee802154_nrf5.c:170-174). The binding layers check the FCS over the PSDU
 * (ntl_frame154_decode; check 1 of §9.6/§9.7, "FCS correct (the radio)"), so
 * the two octets are rebuilt with ntl_frame154_fcs() from the MHR and MSDU the
 * frame carries: the check then stands for the radio's check, and not for a
 * second check of two octets that are not an FCS .
 *
 * The callback only copies the frame; the worker thread runs the core.
 */
int net_recv_data(struct net_if *iface, struct net_pkt *pkt)
{
	struct app_radio154_rx f;
	size_t len;

	ARG_UNUSED(iface);
	if (pkt == NULL) {
		return -EINVAL;
	}
	memset(&f, 0, sizeof(f));
	len = net_pkt_get_len(pkt);
	if (len > APP_RADIO154_MAX_PSDU) {
		len = APP_RADIO154_MAX_PSDU;
	}
	f.len = (uint8_t)len;
	net_pkt_cursor_init(pkt);
	if (net_pkt_read(pkt, f.data, len) < 0) {
		net_pkt_unref(pkt);
		return 0;
	}
	if (len >= IEEE802154_FCS_LENGTH) {
		uint8_t fcs[IEEE802154_FCS_LENGTH];

		ntl_frame154_fcs(f.data, len - IEEE802154_FCS_LENGTH, fcs);
		memcpy(f.data + len - IEEE802154_FCS_LENGTH, fcs,
		       IEEE802154_FCS_LENGTH);
	}
	f.rssi = net_pkt_ieee802154_rssi_dbm(pkt);
	f.uptime_ms = k_uptime_get_32();
	if (g_rx_fn != NULL) {
		g_rx_fn(&f);
	} else {
		g_rx_dropped++;
	}
	net_pkt_unref(pkt);
	return 0;
}

void app_radio154_set_rx_handler(app_radio154_rx_fn fn)
{
	g_rx_fn = fn;
}

/* Raw mode: the MAC acknowledgement frames are consumed by the driver (the
 * result of api->tx()), the application has no use for them. */
enum net_verdict ieee802154_handle_ack(struct net_if *iface, struct net_pkt *pkt)
{
	ARG_UNUSED(iface);
	ARG_UNUSED(pkt);
	return NET_CONTINUE;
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

/*
 * The platform's own extended address: the EUI-64 the nrf5 driver gives a
 * device without a UICR value (nrf5_get_eui64 of ieee802154_nrf5.c): the
 * vendor OUI 0xF4CE36 (the driver's default, CONFIG_IEEE802154_VENDOR_OUI)
 * followed by the five low octets of the factory device id, little-endian.
 * The driver's link-layer address is those eight octets; on air the extended
 * address is their byte-reverse (ieee802154_init swaps the link address).
 */
static void platform_own_addr(uint8_t own[NTL_154_ADDR_LEN])
{
	uint8_t mac[NTL_154_ADDR_LEN];
	const uint32_t oui = 0xF4CE36u;
	uint32_t d0 = nrf_ficr_deviceid_get(NRF_FICR, 0);
	uint32_t d1 = nrf_ficr_deviceid_get(NRF_FICR, 1);
	uint64_t factory = ((uint64_t)d0 << 32) | (uint64_t)d1;

	mac[0] = (uint8_t)((oui >> 16) & 0xffu);
	mac[1] = (uint8_t)((oui >> 8) & 0xffu);
	mac[2] = (uint8_t)(oui & 0xffu);
	memcpy(mac + 3, &factory, 5);
	for (size_t i = 0; i < NTL_154_ADDR_LEN; i++) {
		own[i] = mac[NTL_154_ADDR_LEN - 1u - i];
	}
}

int app_radio154_init(uint16_t pan_id, uint16_t channel, int16_t tx_power_dbm,
		      uint8_t own[8])
{
	struct ieee802154_filter flt;
	int rc;

	if (!device_is_ready(g_dev)) {
		return -ENODEV;
	}
	g_api = (const struct ieee802154_radio_api *)g_dev->api;
	if (g_api == NULL) {
		return -ENODEV;
	}
	if (own != NULL) {
		memcpy(g_own, own, NTL_154_ADDR_LEN);
	} else {
		platform_own_addr(g_own);
	}

	/* §9.6/§9.7 check 2: the radio's address filter. */
	memset(&flt, 0, sizeof(flt));
	flt.pan_id = pan_id;
	rc = g_api->filter(g_dev, true, IEEE802154_FILTER_TYPE_PAN_ID, &flt);
	if (rc != 0) {
		return rc;
	}
	flt.ieee_addr = g_own;
	rc = g_api->filter(g_dev, true, IEEE802154_FILTER_TYPE_IEEE_ADDR,
			   &flt);
	if (rc != 0) {
		return rc;
	}
	rc = g_api->set_channel(g_dev, channel);
	if (rc != 0) {
		return rc;
	}
	(void)g_api->set_txpower(g_dev, tx_power_dbm);
	rc = g_api->start(g_dev);
	if (rc != 0 && rc != -EALREADY) {
		return rc;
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
	int rc = 0;

	if (!g_ready) {
		return -ENODEV;
	}
	if (on == g_rx_on) {
		return 0;
	}
	if (on) {
		rc = g_api->start(g_dev);
		if (rc == -EALREADY) {
			rc = 0;
		}
	} else {
		rc = g_api->stop(g_dev);
		if (rc == -EALREADY) {
			rc = 0;
		}
	}
	if (rc == 0) {
		g_rx_on = on;
	}
	return rc;
}

bool app_radio154_rx_on(void)
{
	return g_rx_on;
}

/* One transmission with CSMA-CA and its result (0, -ENOMSG, -EBUSY, other). */
static int tx_once(const uint8_t *psdu, size_t len)
{
	struct net_pkt *pkt;
	int rc;

	if (!g_ready || psdu == NULL || len == 0u || len + 2u > APP_RADIO154_MAX_PSDU) {
		return -EINVAL;
	}
	pkt = net_pkt_alloc_with_buffer(NULL, len, AF_UNSPEC, 0, K_MSEC(100));
	if (pkt == NULL) {
		return -ENOMEM;
	}
	if (net_pkt_write(pkt, psdu, len) < 0) {
		net_pkt_unref(pkt);
		return -ENOMEM;
	}
	if (g_csma_ca) {
		rc = g_api->tx(g_dev, IEEE802154_TX_MODE_CSMA_CA, pkt,
			       pkt->buffer);
		if (rc == -ENOTSUP) {
			/* the driver has no CSMA-CA: straight transmission */
			g_csma_ca = false;
		}
	} else {
		rc = -ENOTSUP;
	}
	if (rc == -ENOTSUP) {
		rc = g_api->tx(g_dev, IEEE802154_TX_MODE_DIRECT, pkt,
			       pkt->buffer);
	}
	net_pkt_unref(pkt);
	return rc;
}

/* spec ieee802154.md 9.4: macMaxFrameRetries = 3 (the default of the MAC
 * attribute). The nRF driver does the CSMA-CA and waits for the MAC
 * acknowledgement, but it does not send a frame again (it does not report
 * IEEE802154_HW_RETRANSMISSION), so the repeats are made here: the same PSDU
 * with the same sequence number, which the receiver drops as a duplicate when
 * only the acknowledgement was lost. */
#define APP_RADIO154_FRAME_RETRIES 3u

static uint32_t g_tx_repeats;

int app_radio154_tx(const uint8_t *psdu, size_t len)
{
	int rc = -ENOMSG;

	for (unsigned int n = 0; n <= APP_RADIO154_FRAME_RETRIES; n++) {
		if (n > 0u) {
			g_tx_repeats++;
		}
		rc = tx_once(psdu, len);
		if (rc != -ENOMSG) {
			break; /* acknowledged, or not a lost acknowledgement */
		}
	}
	return rc;
}

void app_radio154_print_repeats(void)
{
	static uint32_t printed;

	if (g_tx_repeats != printed) {
		printed = g_tx_repeats;
		printk("NTL RADIO: frames sent again after a missing MAC acknowledgement: %u\r\n",
		       (unsigned int)printed);
	}
}

uint32_t app_radio154_rx_dropped(void)
{
	return g_rx_dropped;
}

uint8_t app_radio154_first_seq(void)
{
	uint8_t b = 0;
	psa_status_t st = psa_generate_random(&b, 1);

	if (st != PSA_SUCCESS) {
		uint32_t t = k_uptime_get_32();

		/* REQ-I-16 wants a draw 0..255; without one take what the
		 * platform has and say so (the value still differs from the
		 * fixed 0 of a counter start). */
		b = (uint8_t)(t ^ (t >> 8) ^ (t >> 16) ^ (t >> 24));
		for (size_t i = 0; i < NTL_154_ADDR_LEN; i++) {
			b ^= g_own[i];
		}
		printk("NTL RADIO: psa_generate_random failed (%d); first sequence number 0x%02x from the address and the uptime\r\n",
		       (int)st, (unsigned int)b);
	}
	return b;
}
