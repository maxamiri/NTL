#!/bin/sh
# Host test of the NTL 1.0.0 core (the S-* cases of core/ntl/ntl_vectors.c)
# with address and undefined-behaviour checks. Runs from any folder.
#
#   sh tests/protocol/host/run.sh
#
# The crypto primitives are the deterministic stand-ins of the host tests
# (tests/protocol/host/fake_crypto.c), so this build does not need PSA; the
# octet vectors and the ECDSA cases run in the ztest suite (tests/protocol).
set -e
cd "$(dirname "$0")/../../.."
N=../core/ntl
gcc -std=c11 -g -O1 -Wall -Wextra -Werror \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I "$N" -o /tmp/test_ntl_host \
    tests/protocol/host/host_main.c tests/protocol/host/fake_crypto.c \
    "$N/ntl_vectors.c" "$N/ntl_wired_session.c" "$N/ntl_battery_session.c" \
    "$N/ntl_codec.c" "$N/ntl_registry.c" "$N/ntl_bytes.c" "$N/ntl_store.c" \
    "$N/ntl_accept.c" "$N/ntl_ble.c" "$N/ntl_ble_adv.c" "$N/ntl_ble_bat.c" \
    "$N/ntl_ble_wired.c" "$N/ntl_frame154.c" "$N/ntl_154_wired.c" \
    "$N/ntl_154_battery.c"
/tmp/test_ntl_host
