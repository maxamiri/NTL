#!/bin/sh
# Host test of the BLE wired device's request path (core/ntl/ntl_ble_wired.c).
# Runs from any folder. Built with the address and undefined-behaviour checks
#.
set -e
cd "$(dirname "$0")/.."
N=../../core/ntl
gcc -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer -g \
    -I "$N" -o /tmp/test_ble_wired ble_wired/test_ble_wired.c ble_wired/fake_crypto.c \
    "$N/ntl_ble_wired.c" "$N/ntl_wired_session.c" "$N/ntl_ble.c" "$N/ntl_codec.c" \
    "$N/ntl_registry.c" "$N/ntl_bytes.c" "$N/ntl_store.c" "$N/ntl_accept.c"
/tmp/test_ble_wired
