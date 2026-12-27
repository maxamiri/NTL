cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(ntl_tc105_board)

# TC-105 on the nRF5340 board. The large
# image of tests/protocol (ntl.protocol.large) does not fit the 448 kB of RAM
# of the nRF5340 application core: it links every vector and every probe. This
# app has TC-105 only: src/tc105.c (its 65 608 octets of signed changes and
# the 66 kB wired session) and the core, without the vectors and without the
# probes.
set(NTL_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../../../../core)

target_sources(app PRIVATE
  src/main.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../src/tc105.c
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
)

target_include_directories(app PRIVATE ${NTL_SRC})
