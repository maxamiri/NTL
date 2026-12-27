#!/bin/sh
# shows that
# tests/ble_trace/run.sh fails when the core is changed. A COPY of
# the working-tree core (not the source) with one line changed — the kind of
# the command that carries the nonce message of the exchange, NONCE_MESSAGE ->
# ACK (core/ntl/ntl_wired_session.c, REQ-G-23) — is built as the new core and
# compared with the core of the base commit: the diff is not the known one,
# so run.sh must fail. Run from any folder.
set -e
cd "$(dirname "$0")/../.."
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cp -r ../core/ntl "$T/ntl"
python3 - "$T/ntl/ntl_wired_session.c" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old = "\t\t\tc->kind = (uint8_t)NTL_KIND_NONCE_MESSAGE;\n"
new = "\t\t\tc->kind = (uint8_t)NTL_KIND_ACK;\n"
assert s.count(old) == 1, s.count(old)
open(p, 'w').write(s.replace(old, new, 1))
PY
echo "--- the trace regression on a copy of the core with the kind of the nonce message command changed (NONCE_MESSAGE -> ACK) ---"
if NEW_CORE_DIR="$T/ntl" sh tests/ble_trace/run.sh; then
    echo "UNEXPECTED: tests/ble_trace/run.sh passed on the changed core"
    exit 1
fi
echo "ok: tests/ble_trace/run.sh failed on the changed core"
