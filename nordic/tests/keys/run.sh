#!/bin/sh
# Host test of the provisioned values in the store and the key provider of
# NTL 1.0.0: the REAL
# src/app_keys.c and src/app_demo_registry.c with the real registry codec and
# an in-memory store (test_app_keys.c), for both roles:
#   battery device 202 (the peer is the wired device 101 of the demo registry)
#   wired device 101   (the peer is the battery device 202)
# Runs from any folder. Address and undefined-behaviour checks are on.
# Every test runs even when one fails; the script exits 1 when one did.
set -e
cd "$(dirname "$0")/.."
N=../../core/ntl
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all"
OUT="${TMPDIR:-/tmp}"
rc=0
for r in battery wired; do
  case $r in
  battery) id=202; m=CONFIG_NTL_ROLE_BATTERY ;;
  wired)   id=101; m=CONFIG_NTL_ROLE_WIRED ;;
  esac
  echo "case: the provisioned values and the key provider, $r role (device $id)"
  gcc -Wall -Wextra -g $SAN -I keys/shim -I ../src -I ../../core -I "$N" \
      -DCONFIG_NTL_DEMO_REGISTRY=1 -DCONFIG_NTL_DEVICE_ID=$id -D$m=1 \
      -o "$OUT/test_app_keys_$r" \
      keys/test_app_keys.c keys/fake_crypto.c keys/console.c \
      ../src/app_keys.c ../src/app_demo_registry.c \
      "$N/ntl_registry.c" "$N/ntl_bytes.c" "$N/ntl_store.c"
  "$OUT/test_app_keys_$r" || rc=1
done
exit $rc
