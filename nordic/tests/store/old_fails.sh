#!/bin/sh
# the control test of the host test (test_app_store.c): the same test
# against a deliberately wrong store — tests/store_nvs/wrong_store.c, one
# place per value, no CRC, no version stored with the file (the rules of
# REQ-R-18, REQ-R-19, REQ-R-14 not kept). A test that passes with such a store
# proves nothing: this test is green only when the checks FAIL (exit 0) and
# red when the wrong store passes the test (exit 1).
# Run from anywhere. The file of the working tree is not touched.
cd "$(dirname "$0")/.."
N=../../core/ntl
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
gcc -w -I store -I store/shim -I ../src -I ../../core -I "$N" \
    -o "$T/test_app_store_wrong" \
    store/test_app_store.c store/shim/settings_shim.c \
    ../tests/store_nvs/wrong_store.c "$N/ntl_bytes.c" "$N/ntl_store.c"
echo "--- the test on the deliberately wrong store ---"
OUTPUT=$("$T/test_app_store_wrong" 2>&1 || true)
echo "$OUTPUT" | tail -20
echo "$OUTPUT" | tail -1
if echo "$OUTPUT" | tail -1 | grep -q "check(s) failed"; then
	echo "ok: the test fails on the deliberately wrong store"
	exit 0
fi
echo "FAIL: the test passes on the deliberately wrong store"
exit 1
