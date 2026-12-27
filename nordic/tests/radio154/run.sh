#!/bin/sh
# Host test of the IEEE 802.15.4 binding layer of both roles, spec 1.0.0
# (core/ntl/ntl_154_wired.c, core/ntl/ntl_154_battery.c) with the real cores and
# a fake air (air154.c), and the path test of the battery role through the
# real adapter and radio layer (test_radio154_path.c, shim/).
# Runs from any folder. Address and undefined-behaviour checks are on.
# Every test runs even when one fails; the script exits 1 when one did.
set -e
cd "$(dirname "$0")/.."
N=../../core/ntl
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all"
OUT="${TMPDIR:-/tmp}"
rc=0
for t in wired battery; do
  echo "case: the $t device on 802.15.4"
  gcc -Wall -Wextra -g $SAN -I radio154 -I "$N" \
      -o "$OUT/test_radio154_$t" \
      radio154/test_radio154_$t.c radio154/air154.c radio154/fake_crypto.c \
      "$N/ntl_154_wired.c" "$N/ntl_154_battery.c" "$N/ntl_frame154.c" \
      "$N/ntl_wired_session.c" "$N/ntl_battery_session.c" "$N/ntl_codec.c" \
      "$N/ntl_registry.c" "$N/ntl_bytes.c" "$N/ntl_store.c" "$N/ntl_accept.c"
  "$OUT/test_radio154_$t" || rc=1
done
echo "case: the battery path from net_recv_data() to the outcome (driver stand-in)"
gcc -Wall -Wextra -g $SAN -pthread -I radio154/shim -I ../src -I ../../core -I "$N" \
    -o "$OUT/test_radio154_path" \
    radio154/test_radio154_path.c radio154/air154.c radio154/fake_crypto.c \
    radio154/shim/shim.c \
    ../src/app_radio154.c ../src/app_battery154.c \
    "$N/ntl_154_wired.c" "$N/ntl_154_battery.c" "$N/ntl_frame154.c" \
    "$N/ntl_wired_session.c" "$N/ntl_battery_session.c" "$N/ntl_codec.c" \
    "$N/ntl_registry.c" "$N/ntl_bytes.c" "$N/ntl_store.c" "$N/ntl_accept.c"
ASAN_OPTIONS=detect_leaks=0 "$OUT/test_radio154_path" || rc=1
exit $rc
