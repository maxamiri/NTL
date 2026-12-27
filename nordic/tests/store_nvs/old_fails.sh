#!/bin/sh
# the control test of the fault injection (the sweeps of run.sh): the
# same sweeps with a deliberately wrong store — tests/store_nvs/wrong_store.c,
# one place per value, no CRC, no version stored with the file (the rules of
# REQ-R-18 not kept). A sweep that cannot tell such a store from the real one
# proves nothing: this test is green only when the SUMMARY line shows breaches
# above 0 (exit 0), and red when the wrong store shows no breach (exit 1).
# The geometry of the nRF52840dongle (4 sectors, write block 4) unless GEOS
# names another.
cd "$(dirname "$0")"
OUTPUT=$(GEOS="${GEOS:-4:4}" STORE="$PWD/wrong_store.c" \
	OUT=${OUT:-/tmp/ntl_store_nvs_wrong} sh ./run.sh 2>&1)
RC=$?
echo "$OUTPUT" | sed 's/^/wrong: /'
if echo "$OUTPUT" | grep -q "^SUMMARY .*breaches=[1-9]"; then
	echo "ok: the deliberately wrong store shows breaches ($(echo "$OUTPUT" | grep "^SUMMARY"))"
	exit 0
fi
echo "FAIL: the deliberately wrong store shows no breach (rc=$RC)"
exit 1
