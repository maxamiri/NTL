#!/bin/sh
# The BLE trace regression: fixed sequences of BLE events through the protocol
# core. The commands the core gives must equal tests/ble_trace/expected_trace.txt.
#
# NEW_CORE_DIR names another copy of the core to test (used by
# tests/ble_trace/changed_core_fails.sh). Runs from any folder. The core is
# built with the address and undefined-behaviour checks.
set -e
cd "$(dirname "$0")/../.."
N=${NEW_CORE_DIR:-../core/ntl}
KNOWN=tests/ble_trace/expected_trace.txt
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
gcc -fsanitize=address,undefined -fno-omit-frame-pointer -g -I "$N" -o "$T/trace" \
    tests/ble_trace/trace.c tests/ble_trace/stubs.c \
    "$N/ntl_wired_session.c" "$N/ntl_battery_session.c" "$N/ntl_codec.c" \
    "$N/ntl_registry.c" "$N/ntl_bytes.c" "$N/ntl_store.c" "$N/ntl_accept.c" \
    "$N/ntl_frame154.c" "$N/ntl_ble.c"
"$T/trace" > "$T/raw.txt"
python3 - "$T" <<'PY'
import re, sys
T = sys.argv[1]
out = []
for line in open(f"{T}/raw.txt"):
    line = line.rstrip('\n')
    if line.startswith('#'):
        out.append(line)
        continue
    m = re.match(r'^([WB])\s+(\S+)\s+\[(.*)\]$', line)
    if m and m.group(3).strip():
        out.append('%s [%s]' % (m.group(1), m.group(3).strip()))
open(f"{T}/trace.txt", 'w').write('\n'.join(out) + '\n')
PY
if diff -u "$KNOWN" "$T/trace.txt"; then
    echo "ok: the trace of the core equals $KNOWN ($(wc -l < "$KNOWN" | tr -d ' ') lines)"
else
    echo "FAIL: the trace of the core differs from $KNOWN"
    exit 1
fi
