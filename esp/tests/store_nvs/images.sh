#!/bin/sh
# The two dumps of the board's default NVS partition (images/*.bin) on the real
# ESP-IDF v6.1.1 NVS sources and the real main/app_store.c. Both start (nothing in
# the namespace stops the store): there is no registry, no key and no kept change,
# then a registry commit reads back and the starts after it too. The radio
# driver's calibration (namespace "phy") is accepted and left alone.
# An image directory may be given: sh images.sh <dir>.
# Needs gcc / g++ and the ESP-IDF NVS sources (IDF); no ESP-IDF install.
# Runs from any folder.
set -e
cd "$(dirname "$0")"
IDF=${IDF:-$IDF_PATH/components/nvs_flash}
STORE=${STORE:-../../main/app_store.c}
OUT=${OUT:-${TMPDIR:-/tmp}/ntl_store_esp_images}
CC=${CC:-gcc}
CXX=${CXX:-g++}
CFLAGS="-w -std=gnu11 -O0 -g"
CXXFLAGS="-w -std=gnu++17 -O0 -g -DLINUX_TARGET=1 -DNO_DEBUG_STORAGE"
INC="-I shim -I . -I ../../main -I ../../../core -I $IDF/include -I $IDF/src -I $IDF/private_include"
NVS_SRCS="nvs_api nvs_storage nvs_page nvs_pagemanager nvs_partition nvs_partition_lookup nvs_partition_manager nvs_types nvs_item_hash_list nvs_handle_simple nvs_platform"

mkdir -p "$OUT"
rm -f "$OUT"/*.o "$OUT/images"
for s in $NVS_SRCS; do
	$CXX $CXXFLAGS $INC -c "$IDF/src/$s.cpp" -o "$OUT/$s.o"
done
$CXX $CXXFLAGS $INC -c stub.cpp -o "$OUT/stub.o"
$CC $CFLAGS $INC -c sim.c -o "$OUT/sim.o"
$CC $CFLAGS $INC -Dprintf=sim_printf -c "$STORE" -o "$OUT/app_store.o"
$CC $CFLAGS $INC -c images.c -o "$OUT/images.o"
$CC $CFLAGS $INC -c ../../../core/ntl/ntl_bytes.c -o "$OUT/ntl_bytes.o"
$CC $CFLAGS $INC -c ../../../core/ntl/ntl_store.c -o "$OUT/ntl_store.o"
$CXX -o "$OUT/images" "$OUT"/*.o
"$OUT/images" "${1:-images}"
