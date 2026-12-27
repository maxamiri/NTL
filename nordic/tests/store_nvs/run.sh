#!/bin/sh
# The fault injection with the real code.
#
#   sh tests/store_nvs/run.sh            the app_store.c of the tree, all geometries
#   sh tests/store_nvs/old_fails.sh      a deliberately wrong store (wrong_store.c)
#
# Builds the harness against the real Zephyr sources (TREE: nvs.c, settings_nvs.c,
# settings.c, settings_store.c, settings_init.c), the real
# nordic/src/app_store.c and the RAM flash of sim.c, and runs it for the
# geometries GEOS (default "4:4 8:4 4:16" = nRF52840dongle, nRF5340dk, the
# nRF54L15 write block): SIM_SECTORS:SIM_WRITE_BLOCK.
#
# INC0 names a folder put first in the include path
# and COREDIR the folder of ntl_bytes.c / ntl_store.c, for a store built against another copy of them.
set -e
cd "$(dirname "$0")"
TREE=${TREE:-../../../toolchain/ncs/v3.4.3/zephyr}
STORE=${STORE:-../../src/app_store.c}
OUT=${OUT:-/tmp/ntl_store_nvs}
GEOS=${GEOS:-"4:4 8:4 4:16"}
INC0=${INC0:-}
COREDIR=${COREDIR:-../../../core/ntl}
CFLAGS="-w -std=gnu11 -DCONFIG_NVS_DATA_CRC=1 -DCONFIG_SETTINGS_NVS_SECTOR_COUNT=8 -DCONFIG_SETTINGS_NVS_SECTOR_SIZE_MULT=1 -DCONFIG_SETTINGS_LOG_LEVEL=0 -DCONFIG_NVS_LOG_LEVEL=0"
if [ -n "$INC0" ]; then
	INC="-I $INC0"
else
	INC=""
fi
rc=0
for g in $GEOS; do
	sec=${g%%:*}
	wb=${g##*:}
	bin="$OUT.$sec.$wb"
	gcc $CFLAGS -DSIM_SECTORS=$sec -DSIM_WRITE_BLOCK=$wb $INC -I shim -I ../../src -I ../../../core \
	    -I "$TREE/include" -I "$TREE/subsys/settings/include" -o "$bin" \
	    harness.c sim.c "$STORE" "$COREDIR/ntl_bytes.c" "$COREDIR/ntl_store.c" \
	    "$TREE/subsys/kvss/nvs/nvs.c" "$TREE/subsys/settings/src/settings_nvs.c" \
	    "$TREE/subsys/settings/src/settings.c" \
	    "$TREE/subsys/settings/src/settings_store.c" \
	    "$TREE/subsys/settings/src/settings_init.c"
	echo "=== SIM_SECTORS=$sec SIM_WRITE_BLOCK=$wb ==="
	"$bin" || rc=$?
done
exit $rc
