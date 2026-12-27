cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(ntl_protocol_tests)

# The protocol core of the application, unchanged (src/ntl/), plus the ztest
# wrapper. The vectors are the same functions the boot self-test runs.
set(NTL_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../../../core)

target_sources(app PRIVATE
  src/main.c
  ${NTL_SRC}/ntl/ntl_bytes.c
  ${NTL_SRC}/ntl/ntl_crypto.c
  ${NTL_SRC}/ntl/ntl_codec.c
  ${NTL_SRC}/ntl/ntl_ble.c
  ${NTL_SRC}/ntl/ntl_ble_adv.c
  ${NTL_SRC}/ntl/ntl_ble_bat.c
  ${NTL_SRC}/ntl/ntl_ble_wired.c
  ${NTL_SRC}/ntl/ntl_frame154.c
  ${NTL_SRC}/ntl/ntl_p256.c
  ${NTL_SRC}/ntl/ntl_registry.c
  ${NTL_SRC}/ntl/ntl_accept.c
  ${NTL_SRC}/ntl/ntl_store.c
  ${NTL_SRC}/ntl/ntl_wired_session.c
  ${NTL_SRC}/ntl/ntl_battery_session.c
  ${NTL_SRC}/ntl/ntl_154_wired.c
  ${NTL_SRC}/ntl/ntl_154_battery.c
  ${NTL_SRC}/ntl/ntl_vectors.c
)

target_include_directories(app PRIVATE ${NTL_SRC})

# The largest payload is a build option (REQ-M-26; ntl_types.h: "ifndef
# NTL_MAX_PAYLOAD defaults to 65535"). The two sessions of the S- cases are
# static data of 36 + NTL_MAX_PAYLOAD octets each: qemu_cortex_m3 has 64 kB of
# RAM (see prj.conf at the end of its note on the RAM budget), so the qemu
# test image sets 512. The host tests (tests/protocol/host) run the default,
# and the large test image (CONFIG_NTL_TEST_LARGE, native_sim) runs the
# default with TC-105: its 65 608 octets of signed changes do not fit 512.
if(CONFIG_NTL_TEST_LARGE)
  target_sources(app PRIVATE src/tc105.c)
  target_compile_definitions(app PRIVATE NTL_TEST_TC105=1)
else()
  target_compile_definitions(app PRIVATE NTL_MAX_PAYLOAD=512)
endif()
