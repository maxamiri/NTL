/*
 * NTL firmware, ESP32-C6 (ESP-IDF v6.1.1) — the protocol core, the registry
 * codec, the role of the device (spec 1.0.0) over IEEE 802.15.4 (ieee802154.md
 * 9: the two adapters app_wired154.c and app_battery154.c). the
 * counterpart of nordic/src/main.c; the banner, the self-test lines
 * and the start order are the same.
 *
 * The protocol core, the registry codec, the frame codec and the two binding
 * layers are the ONE copy of core/ntl/ (the CMakeList of this
 * directory compiles those files in place): nothing of them is copied here.
 */
#include <stdio.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "ntl/ntl_crypto.h"
#include "ntl/ntl_types.h"
#include "ntl/ntl_vectors.h"

#if defined(CONFIG_NTL_ROLE_WIRED)
#include "app_wired154.h"
#elif defined(CONFIG_NTL_ROLE_BATTERY)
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
			printf("NTL SELFTEST %s PASS\n", table[i].name);
		} else {
			printf("NTL SELFTEST %s FAIL (%s)\n", table[i].name,
			       ntl_vector_fail_reason());
		}
	}
	if (pass == count) {
		printf("NTL SELFTEST PASS %u/%u\n", (unsigned int)pass,
		       (unsigned int)count);
		return 0;
	}
	printf("NTL SELFTEST FAIL %u/%u\n", (unsigned int)pass,
	       (unsigned int)count);
	return -1;
}

/*
 * The self-test runs in its own task with a Kconfig-sized stack
 * (CONFIG_NTL_SELFTEST_STACK_SIZE), not in the main task: the PSA Crypto
 * calls of the vectors (P-256 ECDH, AES-GCM, AES-CMAC, HKDF) need a large
 * stack (the nRF boards' main stack overflowed in TC-1).
 */
static SemaphoreHandle_t g_selftest_done;

static void selftest_task(void *arg)
{
	(void)arg;
	(void)run_selftest();
	xSemaphoreGive(g_selftest_done);
	vTaskDelete(NULL);
}
#endif /* CONFIG_NTL_SELFTEST */

void app_main(void)
{
	int rc;

	printf("NTL firmware (spec 1.0.0, IEEE 802.15.4)\n");
#if defined(CONFIG_NTL_ROLE_WIRED)
	printf("NTL role: wired device (ieee802154.md 9.6)\n");
#elif defined(CONFIG_NTL_ROLE_BATTERY)
	printf("NTL role: battery device (ieee802154.md 9.7)\n");
#else
	printf("NTL role: none\n");
#endif

	rc = ntl_crypto_init();
	if (rc != NTL_OK) {
		printf("NTL: PSA Crypto init failed (%d)\n", rc);
		return;
	}
#ifdef CONFIG_NTL_SELFTEST
	g_selftest_done = xSemaphoreCreateBinary();
	if (g_selftest_done != NULL &&
	    xTaskCreate(selftest_task, "ntl_selftest",
			CONFIG_NTL_SELFTEST_STACK_SIZE, NULL, 1,
			NULL) == pdPASS) {
		(void)xSemaphoreTake(g_selftest_done, portMAX_DELAY);
	} else {
		printf("NTL: no self-test task; no boot self-test\n");
	}
#else
	printf("NTL: no boot self-test (CONFIG_NTL_SELFTEST=n)\n");
#endif

#if defined(CONFIG_NTL_ROLE_WIRED)
	(void)app_wired154_start();
#elif defined(CONFIG_NTL_ROLE_BATTERY)
	(void)app_battery154_start();
#endif
}
