/*
 * Host test stand-in: the Kconfig values of the ESP32-C6 images that the
 * adapters and the shim read (the sdkconfig.h of an ESP-IDF build defines the
 * same names).
 */
#ifndef SHIM_SDKCONFIG_H
#define SHIM_SDKCONFIG_H

#define CONFIG_NTL_DEVICE_ID 202
#define CONFIG_NTL_EPOCH_START_S 1767225600
#define CONFIG_NTL_WIRED_LATITUDE_E4 (-458712)
#define CONFIG_NTL_WIRED_LONGITUDE_E4 1705043
#define CONFIG_NTL_ADV_PERIOD_MS 1000
#define CONFIG_NTL_ADV_RESTART_AFTER_DISCONNECT_MS 2000
#define CONFIG_NTL_SETUP_TIMEOUT_MS 30000
#define CONFIG_NTL_IDLE_TIMEOUT_MS 10000
#define CONFIG_NTL_SCAN_WINDOW_MS 1000
#define CONFIG_NTL_SCAN_PERIOD_MS 10000
#define CONFIG_NTL_READ_TIMEOUT_MS 5000
#define CONFIG_NTL_WRITE_TIMEOUT_MS 5000
#define CONFIG_NTL_ACK_TIMEOUT_MS 5000
#define CONFIG_NTL_NOTREADY_MAX 2
#define CONFIG_NTL_NOTREADY_WAIT_MS 2000
#define CONFIG_NTL_COOLDOWN_MS 8000
#define CONFIG_NTL_RETRY_MAX 2
#define CONFIG_NTL_BACKOFF_1_MS 2000
#define CONFIG_NTL_BACKOFF_2_MS 4000
#define CONFIG_NTL_BATTERY_INTERVAL_S 1
#define CONFIG_NTL_BENCH_REPEAT 1
#define CONFIG_NTL_BENCH_PAYLOAD_LEN 12
#define CONFIG_NTL_BENCH_COUNTS_MS 5000
#define CONFIG_NTL_WIRED_WORK_STACK_SIZE 8192
#define CONFIG_NTL_BATTERY_WORK_STACK_SIZE 8192
#define CONFIG_NTL_154_CHANNEL 20
#define CONFIG_NTL_154_PAN_ID 0x4E54
#define CONFIG_NTL_154_TX_POWER_DBM 0
#define CONFIG_NTL_154_EXT_ADDR ""

/* the demo registry is the default of the 1.0.0 images
 * (CONFIG_NTL_DEMO_REGISTRY, default y): the 134-octet registry of TC-21 and
 * the demo platform key of the vectors (app_demo_registry.c). */
#define CONFIG_NTL_DEMO_REGISTRY 1

/* NTL_SELFTEST, NTL_BENCH, NTL_BENCH_TRACE: not defined, as in
 * the default sdkconfig of the images (n). The role (CONFIG_NTL_ROLE_WIRED or
 * CONFIG_NTL_ROLE_BATTERY) is given on the compiler command line: a host test
 * builds one role at a time (sdkconfig.wired / sdkconfig.battery). */

#endif /* SHIM_SDKCONFIG_H */
