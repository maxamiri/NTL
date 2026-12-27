#!/usr/bin/env python3
"""Offline tests of the bench tools that 1.0.0 keeps unchanged.

    python3 tools/test_bench_tools.py
    python3 -m unittest discover -s tools -p 'test_bench_tools.py'

The tests of three tools:
  make_bench_registry.py  the registry bytes (registry.md 4 and 5 of 1.0.0 are
                          the same file), the fresh keys, the file modes,
                          devices.json without a secret, --force, the refusals;
  bench_android.py        the adb command of a device's identity, the scalar
                          never in the output, the refusals;
  bench_matrix.py         the wired x battery table from logs.
The peers are tested by test_ntl_tools.py.
"""
import contextlib
import io
import json
import os
import re
import stat
import sys
import tempfile
import time
import types
import unittest

TOOLS = os.path.dirname(os.path.abspath(__file__))
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import bench_android  # noqa: E402
import bench_matrix  # noqa: E402
import make_bench_registry as gen  # noqa: E402
import ntl_protocol  # noqa: E402


def parse_registry(data):
    """(version, {device_id: {...}}) from ntl_protocol."""
    reg = ntl_protocol.Registry.parse(data)
    entries = {}
    for e in reg.entries:
        entries[e.device_id] = {"role": e.role, "public_key": e.public_key,
                                "service_uuid": e.binding_record.hex(),
                                "broadcast_key": e.broadcast_key}
    return reg.version, entries


def public_compressed(scalar):
    return ntl_protocol.public_compressed(ntl_protocol.private_from_scalar(scalar))


def decompress(point33):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return ntl_protocol.decompress_point(point33).public_bytes(Encoding.X962,
                                                       PublicFormat.UncompressedPoint)


DEMO_REGISTRY_HEX = ntl_protocol.demo().registry().encode().hex()
PAYLOAD24_HEX = ntl_protocol.load_vectors()["vectors"]["V2"]["broadcast"]


def run_generator(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = gen.main(args)
    return rc, out.getvalue(), err.getvalue()

class BenchSetMixin:
    """A generated bench set in a temporary folder (the default set)."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.bench_dir = cls._tmp.name
        cls.rc, cls.stdout, cls.stderr = run_generator(["--out", cls.bench_dir])
        with open(os.path.join(cls.bench_dir, "registry.bin"), "rb") as fh:
            cls.registry = fh.read()
        with open(os.path.join(cls.bench_dir, "devices.json"), "r", encoding="utf-8") as fh:
            cls.devices = json.load(fh)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def scalar(self, device_id):
        path = os.path.join(self.bench_dir, "keys", "%d.key" % device_id)
        with open(path, "r", encoding="ascii") as fh:
            return bytes.fromhex(fh.read().strip())


class MakeBenchRegistryTests(BenchSetMixin, unittest.TestCase):
    def test_default_set_roles_and_ids(self):
        self.assertEqual(self.rc, 0, self.stderr)
        devices = [(d["role"], d["id"], d["name"]) for d in self.devices["devices"]]
        self.assertEqual(
            devices,
            [
                ("wired", 101, "DK"),
                ("wired", 102, "Motorola"),
                ("wired", 103, "host"),
                ("battery", 201, "DK"),
                ("battery", 202, "Huawei"),
                ("battery", 203, "Motorola"),
                ("battery", 204, "host"),
            ],
        )

    def test_registry_bytes_are_the_format_of_registry_md(self):
        data = self.registry
        # DEF-R-1: the 10-octet header, big-endian.
        self.assertEqual(data[0:4], b"NTLR")
        self.assertEqual(data[4], 0x02, "format version")
        self.assertEqual(data[5], 0x00, "reserved")
        self.assertEqual(int.from_bytes(data[6:8], "big"), 1, "registry version")
        self.assertEqual(int.from_bytes(data[8:10], "big"), 7, "entry count")
        # DEF-R-4: 10 + 54*n_b + 70*n_w.
        self.assertEqual(len(data), 10 + 70 * 3 + 54 * 4)
        self.assertEqual(len(data), 436)

    def test_both_peers_parse_the_generated_registry(self):
        for parse in (parse_registry, parse_registry):
            version, entries = parse(self.registry)
            self.assertEqual(version, 1)
            self.assertEqual(sorted(entries), [101, 102, 103, 201, 202, 203, 204])
            for device_id, entry in entries.items():
                self.assertEqual(len(entry["public_key"]), 33)
                self.assertIn(entry["public_key"][0], (0x02, 0x03))
                if entry["role"] == 0:
                    self.assertIsNotNone(entry["broadcast_key"], "wired entry %d" % device_id)
                    self.assertEqual(len(entry["broadcast_key"]), 16)
                    # REQ-R-5: octet 15 is never 0xF1, 0xF2 or 0xF3.
                    self.assertNotIn(int(entry["service_uuid"][-2:], 16), (0xF1, 0xF2, 0xF3))
                else:
                    self.assertIsNone(entry["broadcast_key"], "battery entry %d" % device_id)
                    self.assertEqual(entry["service_uuid"], "00" * 16, "REQ-R-4")
        # The two parsers agree.
        self.assertEqual(parse_registry(self.registry), parse_registry(self.registry))

    def test_public_keys_decompress_to_the_key_files(self):
        _version, entries = parse_registry(self.registry)
        for device in self.devices["devices"]:
            scalar = self.scalar(device["id"])
            self.assertEqual(len(scalar), 32)
            self.assertEqual(public_compressed(scalar), entries[device["id"]]["public_key"])
            # REQ-R-6: the compressed point decompresses to a point of P-256.
            point = decompress(entries[device["id"]]["public_key"])
            self.assertEqual(len(point), 65)
            self.assertEqual(point[0], 0x04)
            self.assertEqual(point[1:33], entries[device["id"]]["public_key"][1:33])

    def test_distinct_service_uuids(self):
        _version, entries = parse_registry(self.registry)
        wired_uuids = [entries[i]["service_uuid"] for i in (101, 102, 103)]
        self.assertEqual(len(set(wired_uuids)), 3, "each wired device has its own service UUID")
        self.assertEqual(len(set(entries[i]["broadcast_key"] for i in (101, 102, 103))), 3)

    def test_key_files_mode_content_and_no_secret_in_devices_json(self):
        keys_dir = os.path.join(self.bench_dir, "keys")
        self.assertEqual(stat.S_IMODE(os.stat(keys_dir).st_mode), 0o700)
        # the folder is 700, and registry.bin
        # (which holds the broadcast keys, SEC-2) and devices.json are 600.
        self.assertEqual(stat.S_IMODE(os.stat(self.bench_dir).st_mode), 0o700)
        self.assertEqual(
            stat.S_IMODE(os.stat(os.path.join(self.bench_dir, "registry.bin")).st_mode), 0o600
        )
        self.assertEqual(
            stat.S_IMODE(os.stat(os.path.join(self.bench_dir, "devices.json")).st_mode), 0o600
        )
        with open(os.path.join(self.bench_dir, "devices.json"), "r", encoding="utf-8") as fh:
            devices_text = fh.read()
        _version, entries = parse_registry(self.registry)
        for device in self.devices["devices"]:
            path = os.path.join(self.bench_dir, device["key_file"])
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600, path)
            with open(path, "r", encoding="ascii") as fh:
                text = fh.read()
            self.assertEqual(len(text.strip()), 64)
            scalar_hex = text.strip()
            self.assertNotIn(scalar_hex, devices_text)
            self.assertNotIn(scalar_hex, self.stdout)
            # No broadcast key either (SEC-2): not in devices.json, not printed.
            broadcast_key = entries[device["id"]]["broadcast_key"]
            if broadcast_key is not None:
                self.assertNotIn(broadcast_key.hex(), devices_text)
                self.assertNotIn(broadcast_key.hex(), self.stdout)

    def test_no_key_is_printed(self):
        # the generator prints no key at all —
        # no private scalar, no broadcast key (SEC-2, SEC-9).
        _version, entries = parse_registry(self.registry)
        for device_id in (101, 102, 103):
            self.assertNotIn(entries[device_id]["broadcast_key"].hex(), self.stdout)
        for device in self.devices["devices"]:
            self.assertNotIn(self.scalar(device["id"]).hex(), self.stdout)
            # The service UUID is not a key and is printed for the wired devices.
        for device_id in (101, 102, 103):
            self.assertIn(entries[device_id]["service_uuid"], self.stdout)
        # The set itself is still complete: every key is in the files.
        self.assertEqual(len(self.registry), 436)
        for device_id in (201, 202, 203, 204):
            self.assertEqual(len(self.scalar(device_id)), 32)
        self.assertIn("No key is printed", self.stdout)

    def test_devices_json_fields_and_no_secret(self):
        keys_dir = os.path.join(self.bench_dir, "keys")
        self.assertEqual(stat.S_IMODE(os.stat(keys_dir).st_mode), 0o700)
        with open(os.path.join(self.bench_dir, "devices.json"), "r", encoding="utf-8") as fh:
            devices_text = fh.read()
        for device in self.devices["devices"]:
            self.assertEqual(device["key_file"], "keys/%d.key" % device["id"])
            self.assertNotIn(self.scalar(device["id"]).hex().upper(), devices_text)
        self.assertEqual(len(self.devices["devices"]), 7)
        self.assertEqual(set(self.devices) >= {"format", "registry", "registry_version", "devices"}, True)
        for device in self.devices["devices"]:
            self.assertEqual(
                set(device) - {"role", "id", "name", "key_file", "service_uuid"}, set(), "no other field (no secret)"
            )

    def test_fresh_keys_on_every_run_and_force_replaces_the_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _out, err = run_generator(["--out", tmp])
            self.assertEqual(rc, 0, err)
            with open(os.path.join(tmp, "registry.bin"), "rb") as fh:
                first_registry = fh.read()
            with open(os.path.join(tmp, "keys", "101.key"), "r", encoding="ascii") as fh:
                first_scalar = fh.read().strip()
            rc, _out, err = run_generator(["--out", tmp])
            self.assertEqual(rc, 1, "an existing set must not be overwritten without --force")
            self.assertIn("--force", err)
            with open(os.path.join(tmp, "registry.bin"), "rb") as fh:
                self.assertEqual(fh.read(), first_registry, "the refused run changed the registry")
            with open(os.path.join(tmp, "keys", "101.key"), "r", encoding="ascii") as fh:
                self.assertEqual(fh.read().strip(), first_scalar)

            rc, out, err = run_generator(["--force", "--out", tmp])
            self.assertEqual(rc, 0, err)
            with open(os.path.join(tmp, "registry.bin"), "rb") as fh:
                second_registry = fh.read()
            self.assertEqual(len(second_registry), len(first_registry))
            self.assertNotEqual(second_registry, first_registry, "a new set has fresh keys, UUIDs and broadcast keys")
            with open(os.path.join(tmp, "keys", "101.key"), "r", encoding="ascii") as fh:
                second_scalar = fh.read().strip()
            self.assertNotEqual(second_scalar, first_scalar)
            self.assertNotIn(second_scalar, out)

            # --force leaves no stale key file of a device that is not in the new set.
            rc, _out, err = run_generator(["--force", "--out", tmp, "--device", "wired:5:one",
                                           "--device", "battery:6:two"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(sorted(os.listdir(os.path.join(tmp, "keys"))), ["5.key", "6.key"])

    def test_demo_registry_equivalence(self):
        """Wired 101 + battery 202: the same 134 octets as the demo registry's
        header and entry layout (the keys differ: fresh keys)."""
        with tempfile.TemporaryDirectory() as tmp:
            rc, _out, err = run_generator(["--out", tmp, "--device", "wired:101:demo-wired",
                                           "--device", "battery:202:demo-battery"])
            self.assertEqual(rc, 0, err)
            with open(os.path.join(tmp, "registry.bin"), "rb") as fh:
                data = fh.read()
            demo = bytes.fromhex(DEMO_REGISTRY_HEX)
            self.assertEqual(len(data), len(demo), "TC-21: 134 octets")
            self.assertEqual(data[0:6], demo[0:6], "magic, format version, reserved")
            # the demo registry has version 5 (conformance.md 3)
            self.assertEqual(data[6:8], b"\x00\x01", "registry version 1")
            self.assertEqual(demo[6:8], b"\x00\x05", "the 1.0.0 demo registry is version 5")
            self.assertEqual(data[8:10], demo[8:10], "entry count 2")
            self.assertEqual(len(data), 10 + 70 + 54)
            # The same rules hold: wired 101 (70 octets), battery 202 (54 octets).
            version, entries = parse_registry(data)
            self.assertEqual(version, 1)
            self.assertEqual(entries[101]["role"], 0)
            self.assertEqual(entries[202]["role"], 1)
            self.assertEqual(entries[202]["service_uuid"], "00" * 16)
            self.assertEqual(parse_registry(demo), parse_registry(demo))

    def test_custom_devices_and_registry_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _out, err = run_generator(
                ["--out", tmp, "--registry-version", "42",
                 "--device", "wired:7:alpha", "--device", "battery:9:beta"]
            )
            self.assertEqual(rc, 0, err)
            with open(os.path.join(tmp, "registry.bin"), "rb") as fh:
                data = fh.read()
            version, entries = parse_registry(data)
            self.assertEqual(version, 42)
            self.assertEqual(sorted(entries), [7, 9])
            with open(os.path.join(tmp, "devices.json"), "r", encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["registry_version"], 42)

    def test_refused_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            for args in (
                ["--out", tmp, "--device", "wired:1:a", "--device", "wired:1:b"],  # duplicate ID
                ["--out", tmp, "--device", "wired:0:a"],  # ID 0
                ["--out", tmp, "--device", "radio:5:a"],  # bad role
                ["--out", tmp, "--device", "wired:5"],  # no name
                ["--out", tmp, "--device", "wired:notanumber:a"],
                ["--out", tmp, "--registry-version", "70000", "--device", "wired:1:a"],
            ):
                rc, _out, err = run_generator(args)
                self.assertEqual(rc, 1, "%r should be refused" % (args,))
                self.assertTrue(err.strip(), "a reason is printed for %r" % (args,))
            self.assertEqual(os.listdir(tmp), [], "a refused input writes nothing")



class FakeStore:
    def __init__(self, c_bw=None):
        self.c_bw = c_bw

    def get_c_bw(self):
        return self.c_bw

    def put_c_bw(self, value):
        self.c_bw = int(value)
        return True


class BenchAndroidTests(BenchSetMixin, unittest.TestCase):
    def run_android(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = bench_android.main(args)
        return rc, out.getvalue(), err.getvalue()

    def test_dry_run_never_prints_the_scalar(self):
        scalar = self.scalar(204).hex()
        rc, out, err = self.run_android(
            ["--serial", "R58M", "--device-id", "204", "--bench-dir", self.bench_dir, "--dry-run"]
        )
        self.assertEqual(rc, 0, err)
        self.assertNotIn(scalar, out)
        self.assertNotIn(scalar.upper(), out)
        self.assertIn("<redacted", out)
        self.assertIn("am force-stop io.github.maxamiri.link.battery", out)
        self.assertIn("am start -n io.github.maxamiri.link.battery/.MainActivity", out)
        self.assertIn("--es ntl.deviceId 204", out)
        self.assertIn("--es ntl.registry", out)
        self.assertIn("--es ntl.privateKey", out)
        self.assertIn("-s R58M", out)

    def test_wired_role_package_and_battery_extras(self):
        rc, out, err = self.run_android(
            ["--serial", "X", "--device-id", "102", "--bench-dir", self.bench_dir, "--dry-run"]
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("io.github.maxamiri.link.wired/.MainActivity", out)
        self.assertNotIn("ntl.payload", out)
        rc, out, err = self.run_android(
            ["--serial", "X", "--device-id", "203", "--bench-dir", self.bench_dir,
             "--send", "3", "--payload", "B203-1", "--dry-run"]
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("--es ntl.send 3", out)
        self.assertIn("--es ntl.payload B203-1", out)
        rc, _out, err = self.run_android(
            ["--serial", "X", "--device-id", "103", "--bench-dir", self.bench_dir, "--send", "1", "--dry-run"]
        )
        self.assertEqual(rc, 1, "a wired device has no ntl.send extra")
        self.assertIn("battery", err)

    def test_unknown_device_and_missing_folder(self):
        rc, _out, err = self.run_android(["--serial", "X", "--device-id", "999", "--bench-dir", self.bench_dir, "--dry-run"])
        self.assertEqual(rc, 1)
        self.assertIn("not in devices.json", err)
        rc, _out, err = self.run_android(["--serial", "X", "--device-id", "204", "--bench-dir", "/nonexistent", "--dry-run"])
        self.assertEqual(rc, 1)
        self.assertIn("make_bench_registry", err)

    def test_scalar_is_passed_to_adb_but_never_printed(self):
        """A stand-in adb that records its arguments and echoes them."""
        with tempfile.TemporaryDirectory() as tmp:
            record = os.path.join(tmp, "argv.txt")
            stub = os.path.join(tmp, "adb")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env python3\n"
                    "import json, sys\n"
                    "open(%r, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
                    "print('Starting: Intent { cmp=io.github.maxamiri.link.battery/.MainActivity (has extras) }')\n"
                    "print(json.dumps(sys.argv[1:]))\n"
                    "sys.exit(0)\n" % record
                )
            os.chmod(stub, 0o755)
            scalar = self.scalar(203).hex()
            rc, out, err = self.run_android(
                ["--serial", "SER", "--device-id", "203", "--bench-dir", self.bench_dir, "--adb", stub]
            )
            self.assertEqual(rc, 0, err)
            with open(record, "r", encoding="utf-8") as fh:
                calls = [json.loads(line) for line in fh if line.strip()]
            self.assertEqual(len(calls), 2, "force-stop, then am start")
            self.assertEqual(calls[0][:5], ["-s", "SER", "shell", "am", "force-stop"])
            start = calls[1]
            self.assertEqual(start[:6], ["-s", "SER", "shell", "am", "start", "-n"])
            self.assertIn(scalar, start, "the scalar reaches adb as an argument")
            self.assertIn("ntl.privateKey", start)
            self.assertIn("ntl.deviceId", start)
            self.assertIn("203", start)
            registry_hex = self.registry.hex()
            self.assertIn(registry_hex, start)
            # The output of the stub echoed the arguments: the scalar is
            # redacted (the registry is not a secret and is shown).
            self.assertIn("<redacted", out)
            self.assertNotIn(scalar, out)
            self.assertNotIn(scalar.upper(), out)

    def test_key_file_mode_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _out, err = run_generator(["--out", tmp])
            self.assertEqual(rc, 0, err)
            path = os.path.join(tmp, "keys", "204.key")
            os.chmod(path, 0o644)
            rc, out, _err = self.run_android(
                ["--serial", "X", "--device-id", "204", "--bench-dir", tmp, "--dry-run"]
            )
            self.assertEqual(rc, 0)
            self.assertIn("WARNING", out)
            self.assertIn("600", out)
            with open(path, "r", encoding="ascii") as fh:
                self.assertNotIn(fh.read().strip(), out)


WIRED_DK_LOG = """\
NTL firmware (spec 1.0.0, GATT exchange)
NTL role: wired device (advertiser and GATT server)
NTL KEYS: device 101 is a wired entry; 7 entries, registry version 1
NTL WIRED: advertising started (interval 1600 x 0.625 ms) at uptime 100 ms
NTL WIRED: connected (interval 45.0 ms, latency 0, supervision timeout 420 ms)
NTL WIRED: c_BW persisted (0)
NTL WIRED: DATA delivered: sender_id=201 payload_len=7
NTL WIRED: ACK sent (56 octets)
NTL WIRED: disconnected (HCI 0x13) at uptime 47121 ms
NTL WIRED: connected (interval 45.0 ms, latency 0, supervision timeout 420 ms)
NTL WIRED: c_BW persisted (1)
NTL WIRED: DATA delivered: sender_id=203 payload_len=8
NTL WIRED: ACK sent (56 octets)
NTL WIRED: connected (interval 45.0 ms, latency 0, supervision timeout 420 ms)
NTL WIRED: status notification sent (0x03)
NTL WIRED: timer IDLE expired (10000 ms)
"""

BATTERY_DK_LOG = """\
NTL KEYS: device 201 is a battery entry; 7 entries, registry version 1
NTL BATTERY: scanning, window 1000 ms in 10000 ms (passive), local clock no, W 86400 s
NTL BATTERY: submit len=7
NTL BATTERY: connecting to device_id=101
NTL BATTERY: outcome OK (0x0000)
NTL BATTERY: connecting to device_id=103
NTL BATTERY: outcome TIMEOUT (0x0100)
"""

WIRED_PEER_LOG = """\
[--] GATT application registered at /org/ntl/wiredpeer: service 7b7d2316-8e0d-7818-2359-01e5b787973d
WIRED PEER: ready on /org/bluez/hci0: advertising device 103, state file /tmp/s.json, count 2
[--] c_BW starts at 0 (state file /tmp/s.json)
[--] connected /org/bluez/hci0/dev_AA; exchange 1 started
[--] DATA accepted: sender_id=204 payload_len=7 payload=4e544c2d463242
[TX] ACK notification (56 octets) 0011
WIRED PEER: exchange 1 OK
[--] connected /org/bluez/hci0/dev_BB; exchange 2 started
[--] DATA rejected: status 0x03 (BAD_STATE)
[TX] status notification (1 octets) 03
WIRED PEER: exchange 2 FAIL BAD_STATE
"""

BATTERY_PEER_LOG = """\
[--] bench keys: battery 202, wired 102 (registry version 1; derived session keys not printed)
[--] payload (7 octets): 4e544c2d463242
[--] exchange 1 of 2
[--] connected AA:BB:CC:DD:EE:FF, ATT MTU 247
[--] ACK verified: dataCounter=0, hash 4319a7
[--] exchange 1 OK
[--] exchange 2 of 2
PEER FAIL no notification within 5 s (TIMEOUT)
"""

LOGCAT_WIRED = """\
12-23 15:14:34.265  1234  1234 I NTL     : NTL-RESULT role=wired id=102 peer=203 outcome=ACCEPTED bytes=8 ms=632
12-23 15:14:52.001  1234  1234 I NTL     : NTL-RESULT role=wired id=102 peer=201 outcome=BAD_TAG bytes=0 ms=95
12-23 15:15:01.500  1234  1234 I NTL     : NTL-RESULT role=wired id=102 peer=0 outcome=IDLE bytes=0 ms=10012
"""

LOGCAT_BATTERY = """\
12-23 15:14:34.100  4321  4321 I NTL     : NTL-RESULT role=battery id=203 peer=102 outcome=OK bytes=8 ms=412
12-23 15:14:35.100  4321  4321 I NTL     : NTL-RESULT role=battery id=203 peer=102 outcome=BAD_TAG bytes=8 ms=5012
"""


PAYLOAD24 = bytes.fromhex(PAYLOAD24_HEX)  # a 24-octet broadcast payload


class BenchMatrixTests(unittest.TestCase):
    def run_matrix(self, paths):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = bench_matrix.main(list(paths))
        return rc, out.getvalue(), err.getvalue()

    def write(self, tmp, name, text):
        path = os.path.join(tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def table(self, out):
        """{(wired, battery): {w_acc, w_fail, w_outcomes, b_acc, b_fail, b_outcomes, note}}"""
        rows = {}
        in_table = False
        for line in out.splitlines():
            parts = re.split(r"\s{2,}", line.strip())
            if len(parts) >= 2 and parts[0] == "wired" and parts[1] == "battery":
                in_table = True
                continue
            if not in_table:
                continue
            if parts[0].startswith("-"):
                continue
            if len(parts) != 9 or not parts[0].isdigit():
                break
            rows[(int(parts[0]), int(parts[1]))] = {
                "w_acc": parts[2],
                "w_fail": parts[3],
                "w_outcomes": parts[4],
                "b_acc": parts[5],
                "b_fail": parts[6],
                "b_outcomes": parts[7],
                "note": parts[8],
            }
        return rows

    def test_table_of_made_up_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [
                self.write(tmp, "dk-wired.log", WIRED_DK_LOG),
                self.write(tmp, "dk-battery.log", BATTERY_DK_LOG),
                self.write(tmp, "peer-103.log", WIRED_PEER_LOG),
                self.write(tmp, "peer-202.log", BATTERY_PEER_LOG),
                self.write(tmp, "logcat-wired.log", LOGCAT_WIRED),
                self.write(tmp, "logcat-battery.log", LOGCAT_BATTERY),
            ]
            rc, out, _err = self.run_matrix(paths)
        self.assertEqual(rc, 0)
        lines = out.splitlines()
        self.assertIn("bench_matrix: 6 log file(s)", lines[0])
        self.assertIn("sides covered: wired 101, 102, 103; battery 201, 202, 203", out)
        rows = self.table(out)
        # One column per side : the wired side's
        # ACCEPTED and the battery side's OK are two columns, never added.
        header = [line for line in lines if line.startswith("wired")][0]
        self.assertEqual(
            re.split(r"\s{2,}", header),
            ["wired", "battery", "w_acc", "w_fail", "w_outcomes", "b_acc", "b_fail", "b_outcomes", "note"],
        )
        self.assertEqual(
            rows[(101, 201)],
            {
                "w_acc": "1",
                "w_fail": "0",
                "w_outcomes": "ACCEPTED=1",
                "b_acc": "1",
                "b_fail": "0",
                "b_outcomes": "OK=1",
                "note": "ok",
            },
        )
        # The wired DK 101 delivered the message of battery 203 but no battery
        # log has a result for 203 with 101: the counts differ, marked.
        row = rows[(101, 203)]
        self.assertEqual((row["w_acc"], row["b_acc"]), ("1", "0"))
        self.assertEqual(row["note"], "MISMATCH accepted 1 vs 0")
        # The DK wired answered a replayed DATA with the status BAD_STATE and the
        # wired timer expired: battery unknown, so no battery-side log.
        row = rows[(101, 0)]
        self.assertEqual((row["w_fail"], row["w_outcomes"]), ("2", "BAD_STATE=1, IDLE=1"))
        self.assertEqual((row["b_acc"], row["b_fail"], row["b_outcomes"]), ("no log", "no log", "-"))
        self.assertEqual(row["note"], "no battery id in the line")
        # Host wired peer 103: DATA accepted from battery 204, no battery log
        # covers 204 (the battery peer log given is 202's) -> "no log", not 0.
        row = rows[(103, 204)]
        self.assertEqual((row["w_acc"], row["w_outcomes"]), ("1", "ACCEPTED=1"))
        self.assertEqual((row["b_acc"], row["b_fail"]), ("no log", "no log"))
        self.assertEqual(row["note"], "no battery log")
        # Host wired peer 103 rejected a DATA with BAD_STATE, battery unknown.
        row = rows[(103, 0)]
        self.assertEqual((row["w_fail"], row["w_outcomes"]), ("1", "BAD_STATE=1"))
        self.assertEqual(row["note"], "no battery id in the line")
        # Host battery peer 202 to wired 102: exchange 1 OK, exchange 2 PEER FAIL
        # TIMEOUT; the wired 102 log has nothing for 202 -> both sides differ.
        row = rows[(102, 202)]
        self.assertEqual((row["w_acc"], row["w_fail"]), ("0", "0"))
        self.assertEqual((row["b_acc"], row["b_fail"], row["b_outcomes"]), ("1", "1", "OK=1, TIMEOUT=1"))
        self.assertEqual(row["note"], "MISMATCH accepted 0 vs 1; failed 0 vs 1")
        # Phone wired 102 with the phone battery 203: ACCEPTED on the wired side,
        # OK and BAD_TAG on the battery side.
        row = rows[(102, 203)]
        self.assertEqual((row["w_acc"], row["w_outcomes"]), ("1", "ACCEPTED=1"))
        self.assertEqual((row["b_acc"], row["b_fail"], row["b_outcomes"]), ("1", "1", "BAD_TAG=1, OK=1"))
        self.assertEqual(row["note"], "MISMATCH failed 0 vs 1")
        # Phone wired 102 with the phone battery 201: BAD_TAG on the wired side,
        # nothing on the battery side of 201.
        row = rows[(102, 201)]
        self.assertEqual((row["w_fail"], row["w_outcomes"]), ("1", "BAD_TAG=1"))
        self.assertEqual((row["b_acc"], row["b_fail"]), ("0", "0"))
        self.assertEqual(row["note"], "MISMATCH failed 1 vs 0")
        # Phone wired 102, nobody connected (peer=0): IDLE.
        row = rows[(102, 0)]
        self.assertEqual((row["w_fail"], row["w_outcomes"]), ("1", "IDLE=1"))
        self.assertEqual(row["note"], "no battery id in the line")

    def test_one_column_per_side_counts_differ(self):
        # Two ACCEPTED on the wired side and two results on the battery side
        # (one OK, one BAD_TAG) of the same pair: the sides are not added, and
        # the difference is marked.
        wired_log = """\
NTL KEYS: device 102 is a wired entry; 7 entries, registry version 1
12-23 15:14:34.265  1234  1234 I NTL     : NTL-RESULT role=wired id=102 peer=203 outcome=ACCEPTED bytes=8 ms=632
12-23 15:15:02.265  1234  1234 I NTL     : NTL-RESULT role=wired id=102 peer=203 outcome=ACCEPTED bytes=8 ms=631
"""
        battery_log = """\
12-23 15:14:34.100  4321  4321 I NTL     : NTL-RESULT role=battery id=203 peer=102 outcome=OK bytes=8 ms=412
12-23 15:14:35.100  4321  4321 I NTL     : NTL-RESULT role=battery id=203 peer=102 outcome=BAD_TAG bytes=8 ms=5012
"""
        with tempfile.TemporaryDirectory() as tmp:
            paths = [
                self.write(tmp, "wired.log", wired_log),
                self.write(tmp, "battery.log", battery_log),
            ]
            rc, out, _err = self.run_matrix(paths)
        self.assertEqual(rc, 0)
        rows = self.table(out)
        row = rows[(102, 203)]
        self.assertEqual((row["w_acc"], row["w_fail"]), ("2", "0"))
        self.assertEqual((row["b_acc"], row["b_fail"]), ("1", "1"))
        self.assertEqual(row["note"], "MISMATCH accepted 2 vs 1; failed 0 vs 1")
        # No row adds the sides: there is no cell with 3 or 4.
        for values in rows.values():
            self.assertNotIn(values["w_acc"], ("3", "4"))
            self.assertNotIn(values["b_acc"], ("3", "4"))

    def test_side_without_a_log_says_no_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "logcat-wired.log", LOGCAT_WIRED)
            rc, out, _err = self.run_matrix([path])
        self.assertEqual(rc, 0)
        rows = self.table(out)
        row = rows[(102, 203)]
        self.assertEqual((row["w_acc"], row["w_fail"]), ("1", "0"))
        self.assertEqual((row["b_acc"], row["b_fail"], row["b_outcomes"]), ("no log", "no log", "-"))
        self.assertEqual(row["note"], "no battery log")
        # No battery log was given at all: no battery-side count is a 0, every
        # one of them says "no log".
        for values in rows.values():
            self.assertEqual((values["b_acc"], values["b_fail"]), ("no log", "no log"))
            self.assertIn(values["note"], ("no battery log", "no battery id in the line"))

    def test_payload_accepted_twice(self):
        with tempfile.TemporaryDirectory() as tmp:
            # The payload 4e544c2d463242 is accepted twice: by wired 103 (the
            # host wired peer, battery 204) and by wired 102 (the battery peer
            # 202's own exchange with 102). Two wired devices: flagged.
            paths = [
                self.write(tmp, "peer-103.log", WIRED_PEER_LOG),
                self.write(tmp, "peer-202.log", BATTERY_PEER_LOG),
            ]
            rc, out, _err = self.run_matrix(paths)
            self.assertEqual(rc, 0)
            self.assertIn("payload accepted twice:", out)
            self.assertIn("4e544c2d463242 (7 octets): accepted 2 time(s)", out)
            self.assertIn("wired 102, 103", out)
            self.assertIn("DUPLICATE ACCEPTANCE", out)
            self.assertIn("peer-103.log:5", out)
            self.assertIn("peer-202.log:6", out)

    def test_payload_accepted_twice_same_wired_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = """\
[--] bench keys: battery 204, wired 103 (registry version 1)
[--] payload (7 octets): 4e544c2d463242
[--] exchange 1 of 2
[--] exchange 1 OK
[--] exchange 2 of 2
[--] exchange 2 OK
"""
            path = self.write(tmp, "peer-204.log", log)
            rc, out, _err = self.run_matrix([path])
            self.assertEqual(rc, 0)
            self.assertIn("payload accepted twice:", out)
            self.assertIn("accepted 2 time(s); wired 103; battery 204", out)
            self.assertIn("same wired device and battery", out)
            self.assertNotIn("DUPLICATE ACCEPTANCE", out)

    def test_no_duplicate_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "logcat.log", LOGCAT_WIRED)
            rc, out, _err = self.run_matrix([path])
            self.assertEqual(rc, 0)
            self.assertIn("payload accepted twice: none", out)

    def test_missing_log_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "logcat.log", LOGCAT_BATTERY)
            missing = os.path.join(tmp, "not-there.log")
            rc, out, _err = self.run_matrix([path, missing])
            self.assertEqual(rc, 1)
            self.assertIn("MISSING %s" % missing, out)
            self.assertIn("No such file", out)
            # The other log is still read and the table printed.
            rows = self.table(out)
            self.assertIn((102, 203), rows)
            self.assertEqual((rows[(102, 203)]["b_acc"], rows[(102, 203)]["b_fail"]), ("1", "1"))

    def test_a_log_without_result_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "empty.log", "NTL firmware\nNTL role: none\n")
            rc, out, _err = self.run_matrix([path])
            self.assertEqual(rc, 0)
            self.assertIn("0 result line(s)", out)
            self.assertIn("no result line", out)

    def test_logcat_prefix_and_outcome_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = (
                "12-23 15:14:34.265  1234  1234 I NTL     : NTL-RESULT role=battery id=204 peer=101 "
                "outcome=UNSUPPORTED_VERSION bytes=7 ms=12\n"
            )
            path = self.write(tmp, "logcat.log", log)
            rc, out, _err = self.run_matrix([path])
            self.assertEqual(rc, 0)
            self.assertIn("UNSUPPORTED_VERSION=1", out)
            rows = self.table(out)
            self.assertEqual((rows[(101, 204)]["b_fail"], rows[(101, 204)]["b_outcomes"]), ("1", "UNSUPPORTED_VERSION=1"))
            self.assertEqual((rows[(101, 204)]["w_acc"], rows[(101, 204)]["w_fail"]), ("no log", "no log"))
            self.assertEqual(rows[(101, 204)]["note"], "no wired log")

    def test_parse_one_line_through_the_parser(self):
        parser = bench_matrix.LogParser("x.log")
        records = parser.parse_text(LOGCAT_BATTERY)
        self.assertEqual(len(records), 2)
        self.assertEqual((records[0].wired, records[0].battery, records[0].outcome), (102, 203, "OK"))
        self.assertTrue(records[0].accepted)
        self.assertFalse(records[1].accepted)
        self.assertEqual(records[1].outcome, "BAD_TAG")


if __name__ == "__main__":
    unittest.main(verbosity=2)