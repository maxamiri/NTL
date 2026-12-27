#!/bin/sh
# Runs the checks of the specification and the tests of the C code on the computer, side by side.
# Exit 0 only if every one passed. Needs gcc and Python 3 with the package cryptography.
cd "$(dirname "$0")/.." || exit 2
L=$(mktemp -d)
trap 'rm -rf "$L"' EXIT
export PYTHONDONTWRITEBYTECODE=1
run() { n=$1; shift; "$@" > "$L/$n.log" 2>&1; echo $? > "$L/$n.rc"; }
for t in ble_bat ble_wired ble_trace radio154 keys store; do run "nordic-$t" sh nordic/tests/$t/run.sh & done
run core sh nordic/tests/protocol/host/run.sh &
run control-trace sh nordic/tests/ble_trace/changed_core_fails.sh &
run control-store sh nordic/tests/store/old_fails.sh &
run bench-commands python3 nordic/tests/benchlist/check_bench_list.py &
run esp-radio sh esp/tests/host/run.sh &
run esp-keys sh esp/tests/host/run_keys.sh &
run specification python3 spec/scripts/check_spec.py &
run vectors-c python3 nordic/tests/protocol/gen_ntl_vectors.py --check &
run vectors-registry python3 nordic/tests/protocol/gen_registry_vectors.py --check &
run vectors-android cmp spec/scripts/ntl-vectors.json android/protocol/src/test/resources/ntl-vectors.json &
wait
bad=0
for r in "$L"/*.rc; do
	n=$(basename "$r" .rc)
	if [ "$(cat "$r")" = 0 ]; then echo "pass  $n"; else echo "FAIL  $n"; tail -15 "$L/$n.log"; bad=1; fi
done
exit $bad
