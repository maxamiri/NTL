#!/bin/sh
# Host test of the BLE battery's event queue and binding state machine
# (core/ntl/ntl_ble_bat.c). Runs from any folder.
# Built with the address and undefined-behaviour checks.
set -e
cd "$(dirname "$0")/.."
N=../../core/ntl
gcc -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer -g \
    -I "$N" -o /tmp/test_ble_bat ble_bat/test_ble_bat.c ble_bat/fake_crypto.c \
    "$N/ntl_ble_bat.c" "$N/ntl_battery_session.c" "$N/ntl_ble.c" "$N/ntl_codec.c" \
    "$N/ntl_registry.c" "$N/ntl_bytes.c" "$N/ntl_store.c" "$N/ntl_accept.c" "$N/ntl_frame154.c"
/tmp/test_ble_bat
