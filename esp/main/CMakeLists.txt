# NTL firmware, ESP32-C6 (ESP-IDF v6.1.1).
#
# One copy of the protocol core: the sources of core/ntl/ are compiled
# in place from this directory (`../core/ntl/`), not copied. The
# ESP-IDF adapters (app_radio154.c, app_wired154.c, app_battery154.c, ...) are
# the files of this directory.

set(NTL_SRC_DIR "${CMAKE_CURRENT_LIST_DIR}/../../core")
set(NTL_CORE_DIR "${NTL_SRC_DIR}/ntl")

if(NOT EXISTS "${NTL_CORE_DIR}/ntl_frame154.c")
  message(FATAL_ERROR "NTL: no protocol core at ${NTL_CORE_DIR} (core/ntl/ of the repository)")
endif()

# The shared core: pure C (portability list), no Zephyr type, no
# radio header. ntl_154_wired.c and ntl_154_battery.c are the binding layers
# (the same files the Zephyr adapters use); ntl_ble.c is the pure-C
# helper of the BLE binding (the payload limits and the UUIDs the vectors of
# ntl_vectors.c call), not the Bluetooth stack.
set(ntl_core_srcs
  "${NTL_CORE_DIR}/ntl_bytes.c"
  "${NTL_CORE_DIR}/ntl_crypto.c"
  "${NTL_CORE_DIR}/ntl_codec.c"
  "${NTL_CORE_DIR}/ntl_frame154.c"
  "${NTL_CORE_DIR}/ntl_p256.c"
  "${NTL_CORE_DIR}/ntl_registry.c"
  "${NTL_CORE_DIR}/ntl_accept.c"
  "${NTL_CORE_DIR}/ntl_store.c"
  "${NTL_CORE_DIR}/ntl_wired_session.c"
  "${NTL_CORE_DIR}/ntl_battery_session.c"
  "${NTL_CORE_DIR}/ntl_vectors.c"
  "${NTL_CORE_DIR}/ntl_ble.c"
  "${NTL_CORE_DIR}/ntl_ble_adv.c"
  "${NTL_CORE_DIR}/ntl_154_wired.c"
  "${NTL_CORE_DIR}/ntl_154_battery.c"
)

set(ntl_srcs
  "main.c"
  "app_time.c"
  "app_random.c"
  "app_radio154.c"
  "app_store.c"
  "app_keys.c"
  "app_demo_registry.c"
)

if(CONFIG_NTL_ROLE_WIRED)
  list(APPEND ntl_srcs "app_wired154.c")
  message(STATUS "NTL: role wired device over IEEE 802.15.4 (ieee802154.md 9.6)")
elseif(CONFIG_NTL_ROLE_BATTERY)
  list(APPEND ntl_srcs "app_battery154.c")
  message(STATUS "NTL: role battery device over IEEE 802.15.4 (ieee802154.md 9.7)")
else()
  message(STATUS "NTL: role none (protocol core and the boot self-test only)")
endif()

if(CONFIG_NTL_BENCH)
  list(APPEND ntl_srcs "app_bench.c")
  message(STATUS "NTL: bench commands over the serial console (CONFIG_NTL_BENCH=y)")
endif()

if(CONFIG_NTL_SELFTEST)
  message(STATUS "NTL: boot self-test enabled (CONFIG_NTL_SELFTEST=y)")
endif()

idf_component_register(
  SRCS ${ntl_srcs} ${ntl_core_srcs}
  INCLUDE_DIRS "." "${NTL_SRC_DIR}"
  PRIV_REQUIRES esp_driver_usb_serial_jtag ieee802154 nvs_flash esp_timer mbedtls esp_hw_support
)
