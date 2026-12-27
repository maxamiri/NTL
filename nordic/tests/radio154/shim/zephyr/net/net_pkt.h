/* Host stand-in for <zephyr/net/net_pkt.h>: the few net_pkt calls of the
 * receive hook and of the transmit path of app_radio154.c. */
#ifndef SHIM_ZEPHYR_NET_NET_PKT_H
#define SHIM_ZEPHYR_NET_NET_PKT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <zephyr/kernel.h>

#define AF_UNSPEC 0

struct net_buf {
	uint8_t *data;
	size_t len;
};

struct net_pkt {
	uint8_t data[160];
	size_t len;
	size_t rpos;
	int8_t rssi;
	struct net_buf frag;   /* the buffer of the packet */
	struct net_buf *buffer; /* points at frag, as in Zephyr */
	bool used;
};

enum net_verdict {
	NET_CONTINUE = 0,
	NET_OK,
	NET_DROP,
};

struct net_pkt *net_pkt_alloc_with_buffer(struct net_if *iface, size_t len,
					  uint16_t af, uint8_t proto,
					  k_timeout_t timeout);
int net_pkt_write(struct net_pkt *pkt, const void *data, size_t len);
int net_pkt_read(struct net_pkt *pkt, void *dst, size_t len);
void net_pkt_cursor_init(struct net_pkt *pkt);
size_t net_pkt_get_len(struct net_pkt *pkt);
void net_pkt_unref(struct net_pkt *pkt);
int8_t net_pkt_ieee802154_rssi_dbm(struct net_pkt *pkt);

/* the receive hook of app_radio154.c, called by the driver stand-in */
int net_recv_data(struct net_if *iface, struct net_pkt *pkt);
enum net_verdict ieee802154_handle_ack(struct net_if *iface,
				       struct net_pkt *pkt);

#endif /* SHIM_ZEPHYR_NET_NET_PKT_H */
