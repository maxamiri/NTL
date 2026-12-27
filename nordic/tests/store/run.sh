#!/bin/sh
# Host test of the persistent store (src/app_store.c) on the stand-in of the
# Zephyr settings subsystem (tests/store/shim/).
#   The registry file in two slots with its version
#   (REQ-R-18), the platform key in two copies (REQ-R-14), the kept signed
#   changes in two regions of chunks (REQ-R-19). Both roles use the
#   same store.
# Runs from any folder.
set -e
cd "$(dirname "$0")/.."
N=../../core/ntl
gcc -Wall -Wextra -I store -I store/shim -I ../src -I ../../core -I "$N" \
    -o /tmp/test_app_store \
    store/test_app_store.c store/shim/settings_shim.c ../src/app_store.c \
    "$N/ntl_bytes.c" "$N/ntl_store.c"
/tmp/test_app_store
