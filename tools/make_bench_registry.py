#!/usr/bin/env python3
"""Bench registry generator for the NTL bench.

The demo registry of conformance.md 3 (TC-21) has one wired device (101) and
one battery device (202), so only one device of each role can be on the air.
This script writes a *bench registry* with one identity per device, in the
format of spec registry.md 4 (DEF-R-1, DEF-R-2), and one private scalar per
device, so that the DK firmware, the Android apps and the host peers can all be
provisioned from the same set:

    <bench>/registry.bin      the registry file (10-octet header + entries); it
                              holds the wired devices' broadcast keys (SEC-2),
                              so it is a secret file: mode 0600
    <bench>/keys/<id>.key     the private scalar of device <id>, 64 hex chars,
                              file mode 0600 (one file per device)
    <bench>/devices.json      the device list WITHOUT any key: role, device ID,
                              name, key file, service UUID (wired only); 0600

The folder is 0700 and every file in it 0600: the set holds keys — the private
scalars in keys/ and the broadcast keys inside registry.bin (SEC-2, SEC-9).

Default identity set (the bench):

    wired   101 DK        102 Motorola   103 host
    battery 201 DK        202 Huawei     203 Motorola   204 host

Fresh random keys (P-256 private scalars) and fresh random broadcast keys and
service UUIDs are generated on every run.  The script refuses to overwrite an
existing set unless --force is given; with --force the old set (registry.bin,
devices.json, keys/*.key) is removed first so that no stale key is left in the
folder.

Nothing this script prints contains a key — no private scalar, no broadcast
key: the key files are named, never quoted, and the broadcast keys are not
printed (they are in registry.bin, which is not echoed either).

Use (paths relative to nordic/):

    python3 tools/make_bench_registry.py                  # the default set, in nordic/bench/
    python3 tools/make_bench_registry.py --force          # a fresh set (new keys) in the same folder
    python3 tools/make_bench_registry.py --out /tmp/ntl-bench --registry-version 2 \
        --device wired:101:DK --device wired:103:host \
        --device battery:201:DK --device battery:204:host

The output folder is git-ignored (nordic/.gitignore: bench/) and holds test
credentials only: REQ-R-11, SEC-14 say they MUST NOT be provisioned in a
deployment.

Exit code 0 on success, 1 on a refused overwrite or a bad input.
"""

import argparse
import json
import os
import secrets
import sys

ROLE_WIRED = "wired"
ROLE_BATTERY = "battery"
ROLE_OCTET = {ROLE_WIRED: 0, ROLE_BATTERY: 1}

NTLR_MAGIC = b"NTLR"
FORMAT_VERSION = 0x02
RESERVED_OCTET = 0x00
HEADER_LEN = 10
BATTERY_ENTRY_LEN = 54
WIRED_ENTRY_LEN = 70
SERVICE_UUID_LEN = 16
BROADCAST_KEY_LEN = 16
SCALAR_LEN = 32
MAX_DEVICE_ID = 0xFFFFFFFF

# The order of P-256 (FIPS 186-4 D.1.2.3): a private scalar is in [1, n - 1].
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# REQ-R-5: octet 15 of a service UUID is never 0xF1, 0xF2 or 0xF3 (the three
# characteristic UUIDs are derived from it by that octet).
FORBIDDEN_SERVICE_UUID_LAST_OCTET = (0xF1, 0xF2, 0xF3)

# The default identity set of the bench (step 1).
DEFAULT_DEVICES = (
    (ROLE_WIRED, 101, "DK"),
    (ROLE_WIRED, 102, "Motorola"),
    (ROLE_WIRED, 103, "host"),
    (ROLE_BATTERY, 201, "DK"),
    (ROLE_BATTERY, 202, "Huawei"),
    (ROLE_BATTERY, 203, "Motorola"),
    (ROLE_BATTERY, 204, "host"),
)

BENCH_DIR_NAME = "bench"
KEYS_DIR_NAME = "keys"
REGISTRY_FILE_NAME = "registry.bin"
DEVICES_FILE_NAME = "devices.json"


class BenchError(Exception):
    """A refused input: the script prints the reason and exits 1."""


def default_bench_dir() -> str:
    """<firmware>/bench: the script lives in <firmware>/tools/."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), BENCH_DIR_NAME)


# --------------------------------------------------------------------------
# The keys: P-256 (FIPS 186-4); only the public key goes into the registry.
# --------------------------------------------------------------------------


def new_scalar() -> bytes:
    """A fresh private scalar, 32 octets big-endian, in [1, n - 1]."""
    while True:
        candidate = secrets.token_bytes(SCALAR_LEN)
        value = int.from_bytes(candidate, "big")
        if 1 <= value < P256_ORDER:
            return candidate


def public_key_compressed(scalar: bytes) -> bytes:
    """The SEC1 compressed P-256 point of a scalar (REQ-R-6: 0x02/0x03 || X)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    if len(scalar) != SCALAR_LEN:
        raise BenchError("a private scalar is 32 octets")
    key = ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1())
    point = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    if len(point) != 33 or point[0] not in (0x02, 0x03):
        raise BenchError("the public key is not a 33-octet compressed P-256 point")
    return point


def new_service_uuid(used):
    """A fresh 16-octet service UUID (RFC 4122 byte order), REQ-R-5 respected."""
    while True:
        value = bytearray(secrets.token_bytes(SERVICE_UUID_LEN))
        if value[15] in FORBIDDEN_SERVICE_UUID_LAST_OCTET:
            continue
        if bytes(value) in used:
            continue
        used.add(bytes(value))
        return bytes(value)


def new_broadcast_key() -> bytes:
    return secrets.token_bytes(BROADCAST_KEY_LEN)


# --------------------------------------------------------------------------
# The registry file (registry.md 4, DEF-R-1, DEF-R-2).
# --------------------------------------------------------------------------


def build_registry(devices, registry_version: int) -> bytes:
    """The registry file of DEF-R-1: big-endian header, entries by device ID.

    `devices` is a list of dicts with: id, role, public_key (33 octets),
    service_uuid (16, wired) and broadcast_key (16, wired).
    """
    if not 0 <= registry_version <= 0xFFFF:
        raise BenchError("the registry version is a u16 (0..65535)")
    ordered = sorted(devices, key=lambda d: d["id"])
    body = bytearray()
    for device in ordered:
        device_id = device["id"]
        if device_id < 1 or device_id > MAX_DEVICE_ID:
            raise BenchError("a device ID is a u32 and never 0 (DEF-3)")
        role = ROLE_OCTET[device["role"]]
        public_key = device["public_key"]
        if len(public_key) != 33 or public_key[0] not in (0x02, 0x03):
            raise BenchError("the public key of device %d is not a compressed point" % device_id)
        if role == ROLE_OCTET[ROLE_WIRED]:
            service_uuid = device["service_uuid"]
            broadcast_key = device["broadcast_key"]
            if len(service_uuid) != SERVICE_UUID_LEN or len(broadcast_key) != BROADCAST_KEY_LEN:
                raise BenchError("device %d: wired entry fields of the wrong length" % device_id)
            if service_uuid[15] in FORBIDDEN_SERVICE_UUID_LAST_OCTET:
                raise BenchError("device %d: service UUID octet 15 is 0xF1..0xF3 (REQ-R-5)" % device_id)
            body += device_id.to_bytes(4, "big")
            body += bytes([role])
            body += public_key
            body += service_uuid
            body += broadcast_key
        else:
            # REQ-R-4: the gattServiceUUID of a battery entry is 16 zero octets and
            # the entry has no broadcast key (54 octets).
            body += device_id.to_bytes(4, "big")
            body += bytes([role])
            body += public_key
            body += bytes(SERVICE_UUID_LEN)
    header = NTLR_MAGIC
    header += bytes([FORMAT_VERSION, RESERVED_OCTET])
    header += registry_version.to_bytes(2, "big")
    header += len(ordered).to_bytes(2, "big")
    return header + bytes(body)


# --------------------------------------------------------------------------
# The identity set and the files on disk.
# --------------------------------------------------------------------------


def parse_device_spec(spec: str):
    """'role:id:name' -> (role, id, name)."""
    parts = spec.split(":", 2)
    if len(parts) != 3:
        raise BenchError("--device wants role:id:name, e.g. wired:101:DK, got %r" % spec)
    role, id_text, name = parts[0].strip().lower(), parts[1].strip(), parts[2].strip()
    if role not in (ROLE_WIRED, ROLE_BATTERY):
        raise BenchError("--device %r: the role is wired or battery" % spec)
    try:
        device_id = int(id_text, 10)
    except ValueError:
        raise BenchError("--device %r: the device ID is a decimal u32" % spec) from None
    if not 1 <= device_id <= MAX_DEVICE_ID:
        raise BenchError("--device %r: the device ID is a u32 and never 0 (DEF-3)" % spec)
    if not name:
        raise BenchError("--device %r: no name" % spec)
    return role, device_id, name


def resolve_devices(args):
    """The (role, id, name) list: --device options, or the default set."""
    if not args.device:
        return list(DEFAULT_DEVICES)
    devices = [parse_device_spec(spec) for spec in args.device]
    seen = {}
    for role, device_id, name in devices:
        if device_id in seen:
            raise BenchError("device ID %d appears twice (REQ-R-2: one entry per ID)" % device_id)
        seen[device_id] = (role, name)
    return devices


def make_identities(device_list):
    """(role, id, name) -> the device records with fresh keys and UUIDs."""
    used_uuids = set()
    records = []
    for role, device_id, name in device_list:
        scalar = new_scalar()
        record = {
            "role": role,
            "id": device_id,
            "name": name,
            "scalar": scalar,
            "public_key": public_key_compressed(scalar),
        }
        if role == ROLE_WIRED:
            record["service_uuid"] = new_service_uuid(used_uuids)
            record["broadcast_key"] = new_broadcast_key()
        records.append(record)
    return records


def existing_set(bench_dir: str):
    """The files of a previous set in `bench_dir` (empty when there is none)."""
    files = []
    for name in (REGISTRY_FILE_NAME, DEVICES_FILE_NAME):
        path = os.path.join(bench_dir, name)
        if os.path.exists(path):
            files.append(path)
    keys_dir = os.path.join(bench_dir, KEYS_DIR_NAME)
    if os.path.isdir(keys_dir):
        for name in sorted(os.listdir(keys_dir)):
            if name.endswith(".key"):
                files.append(os.path.join(keys_dir, name))
    return files


def write_private(path: str, content: bytes):
    """Write a file with mode 0600 and no window in which it is readable wider."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def write_set(bench_dir: str, records, registry_version: int, force: bool):
    stale = existing_set(bench_dir)
    if stale and not force:
        raise BenchError(
            "a set already exists in %s (%d file(s)); it is not overwritten without --force"
            % (bench_dir, len(stale))
        )
    # Build first: a refused input (bad version, bad field) writes nothing.
    registry = build_registry(records, registry_version)

    keys_dir = os.path.join(bench_dir, KEYS_DIR_NAME)
    if force:
        for path in stale:
            os.remove(path)
    # The folder is 0700 and every file in it 0600: the set holds keys — the
    # private scalars in keys/ and the broadcast keys inside registry.bin
    # (SEC-2, SEC-9). os.makedirs' mode is masked by the umask and does not
    # touch an existing directory, so the mode is set with chmod as well.
    os.makedirs(bench_dir, mode=0o700, exist_ok=True)
    os.chmod(bench_dir, 0o700)
    os.makedirs(keys_dir, mode=0o700, exist_ok=True)
    os.chmod(keys_dir, 0o700)

    registry_path = os.path.join(bench_dir, REGISTRY_FILE_NAME)
    write_private(registry_path, registry)

    devices_json = {
        "note": "bench identity set; test credentials (SEC-14, REQ-R-11): do not deploy. "
        "No key is in this file: the private scalars are in keys/<id>.key and the wired "
        "devices' broadcast keys are in registry.bin (both mode 600).",
        "format": FORMAT_VERSION,
        "registry": REGISTRY_FILE_NAME,
        "registry_version": registry_version,
        "devices": [],
    }
    for record in sorted(records, key=lambda r: r["id"]):
        key_name = "%d.key" % record["id"]
        write_private(os.path.join(keys_dir, key_name), record["scalar"].hex().encode("ascii") + b"\n")
        entry = {
            "role": record["role"],
            "id": record["id"],
            "name": record["name"],
            "key_file": "%s/%s" % (KEYS_DIR_NAME, key_name),
        }
        if record["role"] == ROLE_WIRED:
            entry["service_uuid"] = record["service_uuid"].hex()
        devices_json["devices"].append(entry)
    write_private(
        os.path.join(bench_dir, DEVICES_FILE_NAME),
        (json.dumps(devices_json, indent=2) + "\n").encode("utf-8"),
    )
    return registry, registry_path


def print_summary(bench_dir: str, records, registry, registry_path: str, registry_version: int):
    wired = [r for r in records if r["role"] == ROLE_WIRED]
    battery = [r for r in records if r["role"] == ROLE_BATTERY]
    print(
        "bench registry in %s: %d wired, %d battery, %d octets (DEF-R-4: 10 + 70*%d + 54*%d), "
        "registry version %d"
        % (
            bench_dir,
            len(wired),
            len(battery),
            len(registry),
            len(wired),
            len(battery),
            registry_version,
        )
    )
    print("  %s (mode 600; holds the broadcast keys: SEC-2)" % registry_path)
    print("  %s (mode 600, no key)" % os.path.join(bench_dir, DEVICES_FILE_NAME))
    for record in sorted(records, key=lambda r: r["id"]):
        if record["role"] == ROLE_WIRED:
            print(
                "  wired   %4d  %-10s  keys/%d.key (mode 600)  service UUID %s"
                % (
                    record["id"],
                    record["name"],
                    record["id"],
                    record["service_uuid"].hex(),
                )
            )
        else:
            print("  battery %4d  %-10s  keys/%d.key (mode 600)" % (record["id"], record["name"], record["id"]))
    print(
        "keys: test credentials only (SEC-14, REQ-R-11). The folder is 700 and its files 600 "
        "(the private scalars under keys/, the broadcast keys inside registry.bin); it is "
        "git-ignored (nordic/.gitignore: bench/) and must not be committed or deployed. "
        "No key is printed: no private scalar, no broadcast key."
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Write a bench registry (registry.bin, keys/<id>.key, devices.json) in the format of spec registry.md 4"
    )
    parser.add_argument(
        "--device",
        action="append",
        default=None,
        metavar="ROLE:ID:NAME",
        help="a device of the set: wired:101:DK, battery:204:host (repeatable; default: the bench set)",
    )
    parser.add_argument("--out", default=None, help="output folder (default: <firmware>/bench)")
    parser.add_argument("--registry-version", type=int, default=1, help="registryVersion, u16 (default 1, DEF-R-3)")
    parser.add_argument("--force", action="store_true", help="replace an existing set (new keys)")
    args = parser.parse_args(argv)

    bench_dir = os.path.abspath(args.out) if args.out else default_bench_dir()
    try:
        device_list = resolve_devices(args)
        records = make_identities(device_list)
        registry, registry_path = write_set(bench_dir, records, args.registry_version, args.force)
    except BenchError as exc:
        print("make_bench_registry: %s" % exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print("make_bench_registry: %s" % exc, file=sys.stderr)
        return 1
    print_summary(bench_dir, records, registry, registry_path, args.registry_version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
