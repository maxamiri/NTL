#!/usr/bin/env python3
"""Start the NTL Android app on one phone with the identity of a bench device.

The bench registry of tools/make_bench_registry.py gives every device its own
identity: registry.bin, keys/<id>.key (the private scalar, mode 600) and
devices.json (role, id, name, key file; no secret). This script starts the app
of the role of one device of that set on one adb serial, through the intent
extras of a debug build (step 7; Common/NtlProvisioning.kt,
NtlExtras):

    ntl.deviceId    the own device ID (decimal)
    ntl.registry    the registry file, hex (registry.md 4)
    ntl.privateKey  the own private scalar, hex, 32 octets
    ntl.payload     battery app only: the payload text (optional here)
    ntl.send        battery app only: the number of submissions (optional here)

The private scalar is never printed: the command line the script would run is
shown with the scalar redacted, and the output of adb is passed through the
same redaction before it is printed (a debug aid must not become the leak the
extras are). The scalar is read from the key file and passed to adb as an
argument only.

Use (paths relative to nordic/):

    python3 tools/bench_android.py --serial R58M12ABCDE --device-id 203
    python3 tools/bench_android.py --serial R58M12ABCDE --device-id 204 --dry-run
    python3 tools/bench_android.py --serial R58M12ABCDE --device-id 204 --send 3 --payload B204-1
    python3 tools/bench_android.py --serial R58M12ABCDE --device-id 102 --adb /usr/bin/adb

--dry-run prints the two commands (force-stop, am start) and runs nothing.
Exit code 0 when adb succeeded, 1 otherwise (including a refused input).
"""

import argparse
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

BENCH_DIR_NAME = "bench"
REGISTRY_FILE_NAME = "registry.bin"
DEVICES_FILE_NAME = "devices.json"

# The role -> (application id, launcher activity) of the two apps.
PACKAGES = {
    "wired": ("io.github.maxamiri.link.wired", ".MainActivity"),
    "battery": ("io.github.maxamiri.link.battery", ".MainActivity"),
}

EXTRA_DEVICE_ID = "ntl.deviceId"
EXTRA_REGISTRY = "ntl.registry"
EXTRA_PRIVATE_KEY = "ntl.privateKey"
EXTRA_PAYLOAD = "ntl.payload"
EXTRA_SEND = "ntl.send"

SCALAR_LEN = 32


class BenchAndroidError(Exception):
    """A refused input: the script prints the reason and exits 1."""


def default_bench_dir() -> str:
    return os.path.join(os.path.dirname(HERE), BENCH_DIR_NAME)


def load_devices(bench_dir: str):
    path = os.path.join(bench_dir, DEVICES_FILE_NAME)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except OSError as exc:
        raise BenchAndroidError(f"cannot read {path}: {exc} (run tools/make_bench_registry.py)") from exc
    except ValueError as exc:
        raise BenchAndroidError(f"{path} is not JSON: {exc}") from exc
    devices = data.get("devices")
    if not isinstance(devices, list) or not devices:
        raise BenchAndroidError(f"{path} has no device list")
    return devices


def find_device(devices, device_id: int):
    for device in devices:
        if int(device.get("id", -1)) == device_id:
            return device
    known = ", ".join("%s %s" % (d.get("role"), d.get("id")) for d in devices)
    raise BenchAndroidError(f"device {device_id} is not in {DEVICES_FILE_NAME} (devices: {known})")


def read_registry(bench_dir: str) -> bytes:
    path = os.path.join(bench_dir, REGISTRY_FILE_NAME)
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise BenchAndroidError(f"cannot read {path}: {exc} (run tools/make_bench_registry.py)") from exc
    return data


def read_scalar(path: str) -> bytes:
    """The private scalar of a key file (hex, 32 octets). The value is never printed."""
    try:
        with open(path, "r", encoding="ascii") as fh:
            text = fh.read()
    except OSError as exc:
        raise BenchAndroidError(f"cannot read the key file {path}: {exc}") from exc
    cleaned = "".join(text.split())
    try:
        scalar = bytes.fromhex(cleaned)
    except ValueError:
        raise BenchAndroidError(f"the key file {path} is not hex (64 hex characters expected)") from None
    if len(scalar) != SCALAR_LEN:
        raise BenchAndroidError(f"the key file {path} is not {SCALAR_LEN} octets ({len(scalar)} octets read)")
    return scalar


def check_identity(registry: bytes, device, scalar: bytes):
    """The registry entry of the device, its role, and scalar <-> public key.

    the peers are 1.0.0; the registry file is parsed by ntl_protocol (registry.md 4).
    """
    try:
        import ntl_protocol
    except ImportError as exc:  # pragma: no cover - the tools live side by side
        raise BenchAndroidError(f"cannot import the protocol module ntl_protocol: {exc}") from exc
    try:
        reg = ntl_protocol.Registry.parse(registry)
    except ntl_protocol.RegistryError as exc:
        raise BenchAndroidError(f"registry.bin: {exc}") from exc
    device_id = int(device["id"])
    role = str(device["role"])
    entry = reg.lookup(device_id)
    if entry is None:
        raise BenchAndroidError(f"registry.bin has no entry {device_id} (devices.json and registry.bin differ)")
    want = 0 if role == "wired" else 1
    if entry.role != want:
        raise BenchAndroidError(f"registry.bin: device {device_id} is not a {role} entry (REQ-R-3)")
    try:
        public = ntl_protocol.public_compressed(ntl_protocol.private_from_scalar(scalar))
    except ValueError as exc:
        raise BenchAndroidError(f"the key file is not a P-256 scalar: {exc}") from exc
    if public != entry.public_key:
        raise BenchAndroidError(f"the key file does not match the registry public key of device {device_id}")
    return {"role": entry.role, "public_key": entry.public_key,
            "service_uuid": entry.binding_record.hex(), "broadcast_key": entry.broadcast_key}


def redact(text: str, secrets) -> str:
    """Replace any occurrence of a secret (lower or upper case) with a marker."""
    for secret in secrets:
        for form in (secret, secret.upper()):
            text = text.replace(form, "<redacted>")
    return text


def render(argv, redactions) -> str:
    """The command line as it is shown: secrets replaced by their marker."""
    parts = []
    for token in argv:
        for needle, marker in redactions:
            if token == needle:
                token = marker
                break
        parts.append(token if token and not any(c in token for c in " \t") else "'%s'" % token)
    return " ".join(parts)


def build_commands(adb: str, serial: str, role: str, device_id: int, registry_hex: str,
                   scalar_hex: str, payload, send, force_stop: bool):
    package, activity = PACKAGES[role]
    commands = []
    if force_stop:
        commands.append(
            {"label": "force-stop", "argv": [adb, "-s", serial, "shell", "am", "force-stop", package], "redactions": []}
        )
    start = [
        adb,
        "-s",
        serial,
        "shell",
        "am",
        "start",
        "-n",
        f"{package}/{activity}",
        "--es",
        EXTRA_DEVICE_ID,
        str(device_id),
        "--es",
        EXTRA_REGISTRY,
        registry_hex,
        "--es",
        EXTRA_PRIVATE_KEY,
        scalar_hex,
    ]
    if payload is not None:
        start += ["--es", EXTRA_PAYLOAD, payload]
    if send is not None:
        start += ["--es", EXTRA_SEND, str(send)]
    redactions = [
        (scalar_hex, "<redacted: the private scalar, %d octets>" % SCALAR_LEN),
        (registry_hex, "<the registry, %d octets>" % (len(registry_hex) // 2)),
    ]
    commands.append({"label": "am start", "argv": start, "redactions": redactions})
    return package, commands


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Start the NTL Android app on one adb serial with the identity of one bench device; the private scalar is never printed"
    )
    parser.add_argument("--serial", required=True, help="adb serial of the phone (adb devices)")
    parser.add_argument("--device-id", type=int, required=True, help="the device ID in devices.json (DEF-3)")
    parser.add_argument("--bench-dir", default=None, help="the bench folder (default: <firmware>/bench)")
    parser.add_argument("--adb", default="adb", help="the adb executable (default: adb)")
    parser.add_argument("--send", type=int, default=None,
                        help="battery app only: the number of submissions (ntl.send)")
    parser.add_argument("--payload", default=None,
                        help="battery app only: the payload text (ntl.payload)")
    parser.add_argument("--no-force-stop", action="store_true", help="do not force-stop the app first")
    parser.add_argument("--dry-run", action="store_true", help="print the commands and run nothing")
    args = parser.parse_args(argv)

    bench_dir = os.path.abspath(args.bench_dir) if args.bench_dir else default_bench_dir()
    try:
        devices = load_devices(bench_dir)
        device = find_device(devices, args.device_id)
        role = str(device.get("role"))
        if role not in PACKAGES:
            raise BenchAndroidError(f"device {args.device_id}: role {role!r} is neither wired nor battery")
        if (args.send is not None or args.payload is not None) and role != "battery":
            raise BenchAndroidError("--send and --payload are the battery app's extras (ntl.send, ntl.payload)")
        registry = read_registry(bench_dir)
        key_file = os.path.join(bench_dir, str(device.get("key_file", os.path.join("keys", "%d.key" % args.device_id))))
        scalar = read_scalar(key_file)
        check_identity(registry, device, scalar)
        try:
            mode = os.stat(key_file).st_mode & 0o777
            if mode & 0o077:
                print(f"[bench_android] WARNING: {key_file} is mode {mode:o}, not 600 (chmod 600 {key_file})")
        except OSError:
            pass
    except BenchAndroidError as exc:
        print(f"bench_android: {exc}", file=sys.stderr)
        return 1

    registry_hex = registry.hex()
    scalar_hex = scalar.hex()
    package, commands = build_commands(
        args.adb,
        str(args.serial),
        role,
        int(device["id"]),
        registry_hex,
        scalar_hex,
        args.payload,
        args.send,
        not args.no_force_stop,
    )
    print(f"[bench_android] device {device['id']} ({role}), {device.get('name', '?')}, {package}, serial {args.serial}")

    if not args.dry_run and shutil.which(args.adb) is None:
        print(f"bench_android: adb not found: {args.adb} (or use --dry-run)", file=sys.stderr)
        return 1

    for command in commands:
        print("[bench_android] " + render(command["argv"], command["redactions"]))
        if args.dry_run:
            continue
        try:
            result = subprocess.run(command["argv"], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"bench_android: {command['label']}: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        secrets = [scalar_hex]
        output = redact((result.stdout or "") + (result.stderr or ""), secrets).strip()
        if output:
            for line in output.splitlines():
                print("[adb] " + line)
        if result.returncode != 0:
            print(f"bench_android: {command['label']} failed (adb exit {result.returncode})", file=sys.stderr)
            return 1
    if args.dry_run:
        print("[bench_android] dry run: nothing was run")
    else:
        print("[bench_android] started; the app reads the extras of a debug build (a release build ignores them)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
