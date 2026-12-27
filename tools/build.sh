#!/bin/sh
# Builds one firmware image with the Docker toolchains (doc/toolchain.md).
#   tools/build.sh nordic <nrf5340|nrf54l15> <wired|battery> <ble|154> [bench]
#   tools/build.sh esp <wired|battery> [bench]
set -e
cd "$(dirname "$0")/.."
ROOT=$PWD
usage() { sed -n '2,4p' "$ROOT/tools/build.sh"; exit 2; }
mkdir -p build
GIT="git config --global --add safe.directory '*'"
run() { docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$ROOT:/ntl" "$@"; }
case "$1" in
nordic)
	[ $# -ge 4 ] || usage
	case "$2" in
	nrf5340) B=nrf5340dk/nrf5340/cpuapp; O="-DSB_CONFIG_NETCORE_IPC_RADIO=y" ;;
	nrf54l15) B=nrf54l15dk/nrf54l15/cpuapp; O="" ;;
	*) usage ;;
	esac
	case "$3" in
	wired) O="$O -DCONFIG_NTL_ROLE_WIRED=y" ;;
	battery) O="$O -DCONFIG_NTL_ROLE_BATTERY=y" ;;
	*) usage ;;
	esac
	case "$4" in
	ble) N=-DSB_CONFIG_NETCORE_IPC_RADIO_BT_HCI_IPC=y ;;
	154) N=-DSB_CONFIG_NETCORE_IPC_RADIO_IEEE802154=y; O="$O -DCONFIG_NTL_RADIO_802154=y" ;;
	*) usage ;;
	esac
	[ "$2" = nrf5340 ] && O="$O $N"
	NAME=$2-$3-$4
	[ "$5" = bench ] && { O="$O -DCONFIG_NTL_BENCH=y"; NAME=$NAME-bench; }
	run -v "$ROOT/toolchain/ncs:/workdir" -w /workdir/v3.4.3 ncs-toolchain:v3.4.3 \
		"$GIT; west build -p always -b $B -d /ntl/build/$NAME /ntl/nordic -- $O"
	;;
esp)
	case "$2" in wired | battery) ;; *) usage ;; esac
	D="sdkconfig.defaults;sdkconfig.$2"
	NAME=esp32c6-$2-154
	[ "$3" = bench ] && { D="$D;sdkconfig.bench"; NAME=$NAME-bench; }
	run -e IDF_COMPONENT_MANAGER=0 -w /ntl/esp espressif/idf:v6.1.1 bash -c \
		"$GIT; idf.py -B /ntl/build/$NAME -D SDKCONFIG=/ntl/build/$NAME/sdkconfig -D 'SDKCONFIG_DEFAULTS=$D' -D IDF_TARGET=esp32c6 build"
	;;
*) usage ;;
esac
echo "image: build/$NAME"
