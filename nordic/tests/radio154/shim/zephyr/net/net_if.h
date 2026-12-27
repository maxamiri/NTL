/* Host stand-in for <zephyr/net/net_if.h>. */
#ifndef SHIM_ZEPHYR_NET_NET_IF_H
#define SHIM_ZEPHYR_NET_NET_IF_H

struct net_if {
	int index;
};

extern struct net_if shim_iface;

#endif /* SHIM_ZEPHYR_NET_NET_IF_H */
