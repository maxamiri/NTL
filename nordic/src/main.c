/* NTL firmware — the protocol core, the registry codec, the role of the
 * device (spec 1.0.0) over Bluetooth LE (gatt.md 5: the wired advertiser with
 * its GATT server and the battery scanner with its GATT client) or over
 * IEEE 802.15.4 (ieee802154.md 9: the two adapters app_wired154.c and
 * app_battery154.c). The radio is CONFIG_NTL_RADIO_BLE (default) or
 * CONFIG_NTL_RADIO_802154. */

#include <zephyr/kernel.h>

#include "ntl/ntl_types.h"
#include "ntl/ntl_crypto.h"
#include "ntl/ntl_vectors.h"

#if IS_ENABLED(CONFIG_NTL_ROLE_WIRED) && IS_ENABLED(CONFIG_NTL_RADIO_BLE)
#include <zephyr/bluetooth/bluetooth.h>

#include "app_wired.h"
#elif IS_ENABLED(CONFIG_NTL_ROLE_BATTERY) && IS_ENABLED(CONFIG_NTL_RADIO_BLE)
#include <zephyr/bluetooth/bluetooth.h>

#include "app_battery.h"
#elif IS_ENABLED(CONFIG_NTL_ROLE_WIRED) && IS_ENABLED(CONFIG_NTL_RADIO_802154)
#include "app_wired154.h"
#elif IS_ENABLED(CONFIG_NTL_ROLE_BATTERY) && IS_ENABLED(CONFIG_NTL_RADIO_802154)
#include "app_battery154.h"
#endif

#ifdef CONFIG_NTL_SELFTEST
static int run_selftest(void)
{
	size_t count = 0;
	const ntl_vector_t *table = ntl_vectors_table(&count);
	size_t pass = 0;

	for (size_t i = 0; i < count; i++) {
		if (table[i].fn() == 0) {
			pass++;
			printk("NTL SELFTEST %s PASS\r\n", table[i].name);
		} else {
			printk("NTL SELFTEST %s FAIL (%s)\r\n", table[i].name,
			       ntl_vector_fail_reason());
		}
	}
	if (pass == count) {
		printk("NTL SELFTEST PASS %u/%u\r\n", (unsigned int)pass,
		       (unsigned int)count);
		return 0;
	}
	printk("NTL SELFTEST FAIL %u/%u\r\n", (unsigned int)pass,
	       (unsigned int)count);
	return -1;
}

/*
 * The self-test runs in its own thread with a Kconfig-sized stack
 * (CONFIG_NTL_SELFTEST_STACK_SIZE), not in the main thread: the PSA Crypto
 * calls of the vectors (P-256 ECDH, AES-GCM, AES-CMAC, HKDF) need more than
 * the 1024-byte default main stack of the nRF boards (the first on-target
 * run faulted with "Stack overflow (context area not valid)" in the main
 * thread during TC-1). The default main stack is left untouched.
 */
K_THREAD_STACK_DEFINE(ntl_selftest_stack, CONFIG_NTL_SELFTEST_STACK_SIZE);
static struct k_thread ntl_selftest_thread;

static void ntl_selftest_entry(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	(void)run_selftest();
}
#endif /* CONFIG_NTL_SELFTEST */

int main(void)
{
	int rc;
#ifdef CONFIG_NTL_SELFTEST
	k_tid_t tid;
#endif

#if IS_ENABLED(CONFIG_NTL_RADIO_802154)
	printk("NTL firmware (spec 1.0.0, IEEE 802.15.4)\r\n");
#else
	printk("NTL firmware (spec 1.0.0, BLE: GATT exchange)\r\n");
#endif

#if IS_ENABLED(CONFIG_NTL_RADIO_802154)
#if IS_ENABLED(CONFIG_NTL_ROLE_WIRED)
	printk("NTL role: wired device (ieee802154.md 9.6)\r\n");
#elif IS_ENABLED(CONFIG_NTL_ROLE_BATTERY)
	printk("NTL role: battery device (ieee802154.md 9.7)\r\n");
#else
	printk("NTL role: none\r\n");
#endif
#else
#if IS_ENABLED(CONFIG_NTL_ROLE_WIRED)
	printk("NTL role: wired device (gatt.md 5: advertiser and GATT server)\r\n");
#elif IS_ENABLED(CONFIG_NTL_ROLE_BATTERY)
	printk("NTL role: battery device (gatt.md 5: scanner and GATT client)\r\n");
#else
	printk("NTL role: none\r\n");
#endif
#endif

	rc = ntl_crypto_init();
	if (rc != NTL_OK) {
		printk("NTL: PSA Crypto init failed (%d)\r\n", rc);
		return 0;
	}
#ifdef CONFIG_NTL_SELFTEST
	tid = k_thread_create(&ntl_selftest_thread, ntl_selftest_stack,
			      K_THREAD_STACK_SIZEOF(ntl_selftest_stack),
			      ntl_selftest_entry, NULL, NULL, NULL,
			      K_PRIO_PREEMPT(0), 0, K_NO_WAIT);

	(void)k_thread_join(tid, K_FOREVER);
#else
	printk("NTL: no boot self-test (CONFIG_NTL_SELFTEST=n)\r\n");
#endif

#if IS_ENABLED(CONFIG_NTL_RADIO_802154)
#if IS_ENABLED(CONFIG_NTL_ROLE_WIRED)
	(void)app_wired154_start();
#elif IS_ENABLED(CONFIG_NTL_ROLE_BATTERY)
	(void)app_battery154_start();
#endif
#else /* the BLE binding */
#if IS_ENABLED(CONFIG_NTL_ROLE_WIRED) || IS_ENABLED(CONFIG_NTL_ROLE_BATTERY)
#if IS_ENABLED(CONFIG_NTL_ROLE_WIRED)
	/* The wired GATT service is registered before the stack is enabled
	 * (bt_gatt_service_register's documented "before bt_init()" case), so
	 * the attribute table and its Database Hash include it from the first
	 * connection and no Service Changed is produced for a database no
	 * client has seen. */
	rc = app_wired_prepare();
	if (rc != 0) {
		printk("NTL: wired role preparation failed (%d); not starting\r\n", rc);
		return 0;
	}
#endif
	rc = bt_enable(NULL);
	if (rc != 0) {
		printk("NTL: Bluetooth init failed (%d)\r\n", rc);
		return 0;
	}
#endif

#if IS_ENABLED(CONFIG_NTL_ROLE_WIRED)
	(void)app_wired_start();
#elif IS_ENABLED(CONFIG_NTL_ROLE_BATTERY)
	(void)app_battery_start();
#endif
#endif /* CONFIG_NTL_RADIO_802154 */
	return 0;
}
