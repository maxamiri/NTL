#!/bin/sh
# Host tests of the ESP32-C6 firmware: the path from the ESP-IDF
# driver's receive callback (esp_ieee802154_receive_done) through the real
# adapters and radio layer to the binding modules and the cores, and the store
# in NVS with the NVS stand-in of shim/nvs_shim.c. The store scans the partition itself (the stand-in
# answers esp_partition_read_raw()). It holds the registry file in two slots with its
# version, the platform key in two copies and the kept signed changes in two
# regions of chunks.
# Both roles use the same store. The STORE case is built without the
# adapters (main/app_battery154.c, main/app_wired154.c) and without
# tests/radio154/fake_crypto.c: it needs main/app_radio154.c, main/app_store.c,
# shim/shim.c, shim/nvs_shim.c and ntl_bytes.c, ntl_store.c, ntl_frame154.c
# (the FCS the driver stand-in calls). The three PATH cases build the
# adapters.
#
# Compiled: main/app_radio154.c, main/app_battery154.c or app_wired154.c,
# main/app_time.c, main/app_store.c (the store test), the shared
# core/ntl/ (the one copy) and the stand-in of the ESP-IDF driver,
# FreeRTOS, esp_timer, esp_mac and NVS in shim/.
# Runs from any folder. Needs gcc with pthreads; no ESP-IDF.
set -e
cd "$(dirname "$0")"
S=../../../core                 # the one copy of the core (nordic/src)
N=$S/ntl
T=../../../nordic/tests/radio154      # air154.c, fake_crypto.c
OUT=${TMPDIR:-/tmp}

CFLAGS="-Wall -Wextra -O0 -g -pthread"
INC="-I shim -I ../../main -I $S -I $N -I $T"
# the firmware objects: printf becomes the console buffer of the shim
FWFLAGS="$CFLAGS -Dprintf=shim_printf"
CORE="\
	$N/ntl_154_wired.c $N/ntl_154_battery.c $N/ntl_frame154.c \
	$N/ntl_wired_session.c $N/ntl_battery_session.c $N/ntl_codec.c \
	$N/ntl_registry.c $N/ntl_bytes.c $N/ntl_store.c $N/ntl_accept.c"

build() { # build <exe> <test.c> <adapter.c>
	rm -rf "$OUT/ntl_host_objs"
	mkdir -p "$OUT/ntl_host_objs"
	for f in ../../main/app_radio154.c ../../main/app_time.c "$3"; do
		base=$(basename "$f" .c)
		gcc $FWFLAGS $INC -c "$f" -o "$OUT/ntl_host_objs/$base.o"
	done
	for f in $CORE "$T/air154.c" "$T/fake_crypto.c" shim/shim.c "$2"; do
		base=$(basename "$f" .c)
		gcc $CFLAGS $INC -c "$f" -o "$OUT/ntl_host_objs/$base.o"
	done
	gcc $CFLAGS $INC -o "$1" "$OUT"/ntl_host_objs/*.o
}

# the store test: the real main/app_store.c and the NVS stand-in. The store is
# driven directly; there is no role gating any more (both roles use the
# same store). No adapter and no fake_crypto.c: app_radio154.c for the symbols
# the stand-in refers to (esp_ieee802154_transmit_done ...), ntl_frame154.c for
# the FCS; no radio is started.
build_store() { # build_store <exe> <test.c> [extra cflags]
	rm -rf "$OUT/ntl_host_objs"
	mkdir -p "$OUT/ntl_host_objs"
	for f in ../../main/app_radio154.c ../../main/app_store.c; do
		base=$(basename "$f" .c)
		gcc $FWFLAGS $INC $3 -c "$f" -o "$OUT/ntl_host_objs/$base.o"
	done
	for f in "$N/ntl_bytes.c" "$N/ntl_store.c" "$N/ntl_frame154.c" \
		shim/shim.c shim/nvs_shim.c "$2"; do
		base=$(basename "$f" .c)
		gcc $CFLAGS $INC $3 -c "$f" -o "$OUT/ntl_host_objs/$base.o"
	done
	gcc $CFLAGS $INC $3 -o "$1" "$OUT"/ntl_host_objs/*.o
}

echo "case: the store in NVS (stand-in): first start, restart, NO_FREE_PAGES, NEW_VERSION_FOUND, read error, unknown key, write error, commit error, the store itself, a damaged slot, the capacity, the full store"
build_store "$OUT/test_ntl_store" test_store_path.c
NVS="$OUT/ntl_store_nvs"
run_store() { # run_store <scenario> [NAME=VALUE ...]
	sc=$1
	shift
	env SHIM_NVS_FILE="$NVS" "$@" "$OUT/test_ntl_store" "$sc"
}
rm -f "$NVS"
run_store first
run_store restart
rm -f "$NVS"
run_store nofree SHIM_NVS_INIT_ERR=nofree
rm -f "$NVS"
run_store newver SHIM_NVS_INIT_ERR=newver
rm -f "$NVS"
run_store readerr SHIM_NVS_GET_ERR=0x1107
rm -f "$NVS"
run_store unknown
rm -f "$NVS"
run_store writeerr
rm -f "$NVS"
run_store commit
rm -f "$NVS"
run_store store
rm -f "$NVS"
run_store damage
rm -f "$NVS"
run_store capacity
rm -f "$NVS"
run_store full
rm -f "$NVS"

# the path cases: the real adapters (main/app_battery154.c, main/app_wired154.c)
# and tests/radio154/fake_crypto.c. A failure to build one is reported, not
# hidden: the script then exits 1.
NOT_RUN=0
path() { # path <exe> <test.c> <adapter.c> <label>
	if build "$1" "$2" "$3" 2>"$OUT/ntl_host_build.err"; then
		"$1"
	else
		echo "NOT RUN: $4"
		echo "  $3 or tests/radio154/fake_crypto.c does not build against the 1.0.0 core:"
		grep -m3 "error:" "$OUT/ntl_host_build.err" | sed 's/^/  /'
		NOT_RUN=1
	fi
}

echo "case: the battery path from esp_ieee802154_receive_done() to the outcome (ESP driver stand-in)"
path "$OUT/test_ntl_battery_path" test_radio154_path.c ../../main/app_battery154.c "the battery path (adapter main/app_battery154.c)"

echo "case: the wired path from esp_ieee802154_receive_done() to the exchange (ESP driver stand-in)"
path "$OUT/test_ntl_wired_path" test_radio154_wired_path.c ../../main/app_wired154.c "the wired path (adapter main/app_wired154.c)"

echo "case: a whole exchange, wired (the ESP adapter) against battery (binding and core), over the host radio paths, with the 12-octet payload of TC-13"
path "$OUT/test_ntl_exchange_path" test_exchange_path.c ../../main/app_wired154.c "the exchange path (adapters)"

if [ "$NOT_RUN" = 1 ]; then
	echo "the store case passed; the path cases were NOT RUN (the adapters did not build)"
	exit 1
fi
