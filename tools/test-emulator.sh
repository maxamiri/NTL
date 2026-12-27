#!/bin/sh
# Runs the C tests with real signatures on an emulated board (doc/toolchain.md).
set -e
cd "$(dirname "$0")/.."
mkdir -p build
docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD/toolchain/ncs:/workdir" \
	-v "$PWD:/ntl" -w /workdir/v3.4.3 ncs-toolchain:v3.4.3 "git config --global --add safe.directory '*'; \
	west twister -p qemu_cortex_m3 -T /ntl/nordic/tests/protocol --outdir /ntl/build/emulator --clobber-output --inline-logs"
