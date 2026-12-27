#!/bin/sh
# point 4: the fault injection with the real NVS sources of ESP-IDF
# v6.1.1 (components/nvs_flash/src) and the real main/app_store.c on a RAM
# partition (tests/store_nvs/sim.c), 6 pages of 4096 octets.
#
#   sh tests/store_nvs/run.sh            the app_store.c of the tree
#   sh tests/store_nvs/old_fails.sh      a deliberately wrong store (wrong_store.c)
#
# the harness runs the sweeps of the Nordic one (registry in two
# slots, the platform key, the kept changes in two regions of chunks). The store
# writes blobs (nvs_set_blob); the ESP-IDF v6.1.1 NVS sources are needed (IDF).
#
# INC0 names a folder put first in the include path
# and COREDIR the folder of ntl_bytes.c / ntl_store.c, for a store built against another copy of them.
#
# Needs gcc / g++ (no ESP-IDF). Runs from any folder.
set -e
cd "$(dirname "$0")"
IDF=${IDF:-$IDF_PATH/components/nvs_flash}
STORE=${STORE:-../../main/app_store.c}
OUT=${OUT:-${TMPDIR:-/tmp}/ntl_store_esp}
CC=${CC:-gcc}
CXX=${CXX:-g++}
INC0=${INC0:-}
COREDIR=${COREDIR:-../../../core/ntl}
CFLAGS="-w -std=gnu11 -O0 -g"
CXXFLAGS="-w -std=gnu++17 -O0 -g -DLINUX_TARGET=1 -DNO_DEBUG_STORAGE"
INC="-I shim -I . -I ../../main -I ../../../core -I $IDF/include -I $IDF/src -I $IDF/private_include"
if [ -n "$INC0" ]; then
	INC="-I $INC0 $INC"
fi
NVS_SRCS="nvs_api nvs_storage nvs_page nvs_pagemanager nvs_partition nvs_partition_lookup nvs_partition_manager nvs_types nvs_item_hash_list nvs_handle_simple nvs_platform"

mkdir -p "$OUT"
rm -f "$OUT"/*.o "$OUT/harness"
for s in $NVS_SRCS; do
	$CXX $CXXFLAGS $INC -c "$IDF/src/$s.cpp" -o "$OUT/$s.o"
done
$CXX $CXXFLAGS $INC -c stub.cpp -o "$OUT/stub.o"
$CC $CFLAGS $INC -c sim.c -o "$OUT/sim.o"
$CC $CFLAGS $INC -Dprintf=sim_printf -c "$STORE" -o "$OUT/app_store.o"
$CC $CFLAGS $INC -c harness.c -o "$OUT/harness.o"
$CC $CFLAGS $INC -c "$COREDIR/ntl_bytes.c" -o "$OUT/ntl_bytes.o"
$CC $CFLAGS $INC -c "$COREDIR/ntl_store.c" -o "$OUT/ntl_store.o"
$CXX -o "$OUT/harness" "$OUT"/*.o
"$OUT/harness"
