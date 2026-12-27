#!/bin/sh
# the control test of the fault injection (the sweeps of run.sh): the
# same sweeps with a deliberately wrong store — tests/store_nvs/wrong_store.c
# (one place per value, no CRC, no version stored with the file: the rules of
# REQ-R-18 not kept). Green only when the SUMMARY line shows breaches above 0
# (exit 0), red when the wrong store shows no breach (exit 1).
# Needs gcc / g++ (no ESP-IDF). Runs from any folder.
cd "$(dirname "$0")"
OUTPUT=$(STORE="$PWD/wrong_store.c" OUT=${OUT:-${TMPDIR:-/tmp}/ntl_store_esp_wrong} \
	sh ./run.sh 2>&1)
RC=$?
echo "$OUTPUT" | sed 's/^/wrong: /'
if echo "$OUTPUT" | grep -q "^SUMMARY .*breaches=[1-9]"; then
	echo "ok: the deliberately wrong store shows breaches ($(echo "$OUTPUT" | grep "^SUMMARY"))"
	exit 0
fi
echo "FAIL: the deliberately wrong store shows no breach (rc=$RC)"
exit 1
