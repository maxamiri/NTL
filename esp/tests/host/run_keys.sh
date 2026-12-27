#!/bin/sh
# Host test of the provisioned values in the store and the key provider of the
# ESP32-C6 firmware: the
# REAL main/app_keys.c and main/app_demo_registry.c with the real registry
# codec (core/ntl) and an in-memory store. The test source, the fake
# crypto and the in-memory store are the Nordic test's
# (nordic/tests/keys/test_app_keys.c): one test, both platforms, both roles.
#   battery device 202 (the peer is the wired device 101 of the demo registry)
#   wired device 101   (the peer is the battery device 202)
# Runs from any folder. Address and undefined-behaviour checks are on.
# Every test runs even when one fails; the script exits 1 when one did.
set -e
cd "$(dirname "$0")"
S=../../../core
N=$S/ntl
K=../../../nordic/tests/keys
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all"
OUT="${TMPDIR:-/tmp}"
rc=0
for r in battery wired; do
  case $r in
  battery) id=202; m=CONFIG_NTL_ROLE_BATTERY ;;
  wired)   id=101; m=CONFIG_NTL_ROLE_WIRED ;;
  esac
  echo "case: the provisioned values and the key provider, ESP32-C6, $r role (device $id)"
  gcc -Wall -Wextra -g $SAN -I ../../main -I "$S" -I "$N" \
      -DCONFIG_NTL_DEMO_REGISTRY=1 -DCONFIG_NTL_DEVICE_ID=$id -D$m=1 \
      -o "$OUT/test_esp_app_keys_$r" \
      "$K/test_app_keys.c" "$K/fake_crypto.c" "$K/console.c" \
      ../../main/app_keys.c ../../main/app_demo_registry.c \
      "$N/ntl_registry.c" "$N/ntl_bytes.c" "$N/ntl_store.c"
  "$OUT/test_esp_app_keys_$r" || rc=1
done
exit $rc
