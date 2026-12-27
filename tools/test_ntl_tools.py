#!/usr/bin/env python3
"""Tests of the NTL 1.0.0 tools: no board, no adapter, no network.

    python3 tools/test_ntl_tools.py
    python3 -m unittest discover -s tools -p 'test_ntl_tools.py'

Covered: the vectors V1 .. V7 through ntl_protocol.selftest_vectors; the registry file
and its rejections; the signed registry changes (good and wrong; a change with
several entries, all or nothing, the order, the same device twice, the count);
every message
of the specification with one bit flipped; the two state machines over the
simulated links (push, fetch, not ready, registry update, cuts); the ACK without a
download (DEF-M-10, REQ-M-65, REQ-M-66, REQ-N-17: TC-109, TC-110, TC-111); the retry
rule of REQ-S-6; the test round of ntl_test_round.py (six pairs, and a
deliberately wrong device found); the attack cases of attack154.py; the two
reference peers (--selftest and --sim).
"""

import contextlib
import io
import json
import os
import shutil
import socket
import socketserver
import subprocess
import threading
import sys
import tempfile
import time
import unittest

TOOLS = os.path.dirname(os.path.abspath(__file__))
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import attack154  # noqa: E402
import make_bench_registry as gen  # noqa: E402
import make_registry_changes as mrc  # noqa: E402
import ntl_protocol  # noqa: E402
import ntl_bench as nb  # noqa: E402
import ntl_test_round as round_mod  # noqa: E402

D = ntl_protocol.demo()
V = ntl_protocol.load_vectors()


def registry_at(version=5):
    return ntl_protocol.Registry.parse(D.registry(version).encode())


class VectorsTests(unittest.TestCase):
    def test_selftest_vectors_pass(self):
        ok, lines = ntl_protocol.selftest_vectors()
        self.assertTrue(ok, "\n".join(l for l in lines if "FAIL" in l))
        self.assertGreater(len(lines), 100)

    def test_selftest_prints_no_private_scalar(self):
        ok, lines = ntl_protocol.selftest_vectors()
        text = "\n".join(lines)
        for secret in (V["keys"]["d_wired"], V["keys"]["d_battery"], V["keys"]["d_platform"],
                       V["keys"]["K_BW"], V["keys"]["K_WB"]):
            self.assertNotIn(secret, text)

    def test_keys_of_the_demo_pair(self):
        self.assertEqual(ntl_protocol.ecdh_shared(D.d_wired, D.battery_pub).hex(), V["keys"]["Z"])
        _prk, k_bw, k_wb = ntl_protocol.key_schedule(D.z)
        self.assertEqual(k_bw.hex(), V["keys"]["K_BW"])
        self.assertEqual(k_wb.hex(), V["keys"]["K_WB"])
        self.assertEqual(ntl_protocol.HKDF_INFO_BW, b"NTL-v1 B-to-W")
        self.assertEqual(ntl_protocol.HKDF_INFO_WB, b"NTL-v1 W-to-B")

    def test_protocol_version_and_removed_values(self):
        self.assertEqual(ntl_protocol.PROTOCOL_VERSION, 0x01)
        self.assertNotIn("TOO_LARGE", ntl_protocol.OUTCOME_VALUES)
        self.assertEqual(ntl_protocol.outcome_name(0x05), "TOO_LARGE")
        self.assertEqual(ntl_protocol.outcome_value("NOT_READY"), 0x07)
        self.assertEqual((ntl_protocol.DATA_OVERHEAD, ntl_protocol.FETCH_OVERHEAD), (36, 30))

    def test_tc13_broadcast(self):
        payload = ntl_protocol.broadcast_encode(D.k_bc, D.wired_id, D.time, D.latitude_e4, D.longitude_e4)
        self.assertEqual(payload.hex(), V["vectors"]["V2"]["broadcast"])
        self.assertEqual(len(payload), 24)


class RegistryTests(unittest.TestCase):
    def test_roundtrip_and_demo_size(self):
        reg = D.registry()
        data = reg.encode()
        self.assertEqual(len(data), 134)                     # TC-21
        again = ntl_protocol.Registry.parse(data)
        self.assertEqual(again.version, 5)
        self.assertEqual([e.device_id for e in again.entries], [101, 202])
        self.assertEqual(again.lookup(101, ntl_protocol.ROLE_WIRED).broadcast_key, D.k_bc)
        self.assertEqual(again.lookup(101, ntl_protocol.ROLE_BATTERY), None)   # REQ-R-7
        self.assertEqual(again.lookup(202, ntl_protocol.ROLE_WIRED), None)

    def test_rejections(self):
        good = D.registry().encode()
        bad = {
            "magic": b"XXXX" + good[4:],
            "format": good[:4] + b"\x03" + good[5:],
            "reserved": good[:5] + b"\x01" + good[6:],
            "trailing": good + b"\x00",
            "short": good[:-1],
            "count": good[:8] + b"\x00\x03" + good[10:],
        }
        for name, data in bad.items():
            with self.assertRaises(ntl_protocol.RegistryError, msg=name):
                ntl_protocol.Registry.parse(data)

    def test_unsorted_and_duplicate_ids_rejected(self):
        reg = registry_at()
        reg.entries.reverse()
        with self.assertRaises(ntl_protocol.RegistryError):
            ntl_protocol.Registry.parse(reg.encode())

    def test_role_and_battery_record_rejected(self):
        reg = registry_at()
        entry = reg.entries[1]                    # the battery entry
        entry.binding_record = bytes(range(16))   # REQ-R-4
        with self.assertRaises(ntl_protocol.RegistryError):
            ntl_protocol.Registry.parse(reg.encode())
        reg = registry_at()
        reg.entries[0].role = 2                   # REQ-R-3
        with self.assertRaises(ntl_protocol.RegistryError):
            ntl_protocol.Registry.parse(reg.encode())

    def test_public_key_with_a_bad_prefix_rejected(self):
        reg = registry_at()
        reg.entries[0].public_key = b"\x04" + b"\x01" * 32   # not a compressed point (REQ-R-6)
        with self.assertRaises(ntl_protocol.RegistryError):
            ntl_protocol.Registry.parse(reg.encode())
        # a compressed point whose x is not an x of a point of P-256: 0x05 prefix is invalid;
        # with the right prefix the decompression is checked for x = p - 1 (rhs not a square)
        p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
        reg = registry_at()
        reg.entries[0].public_key = b"\x02" + (p - 1).to_bytes(32, "big")
        with self.assertRaises(ntl_protocol.RegistryError):
            ntl_protocol.Registry.parse(reg.encode())

    def test_is_newer_serial_comparison(self):
        self.assertTrue(ntl_protocol.is_newer(6, 5))
        self.assertFalse(ntl_protocol.is_newer(5, 5))
        self.assertFalse(ntl_protocol.is_newer(4, 5))
        self.assertTrue(ntl_protocol.is_newer(0, 0xFFFF))              # wrap of the serial number
        self.assertFalse(ntl_protocol.is_newer(0x8000, 0))             # the tie: not newer (REQ-R-8)

    def test_bench_registry_of_make_bench_registry_is_readable(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = gen.main(["--out", tmp])
            self.assertEqual(rc, 0)
            with open(os.path.join(tmp, "registry.bin"), "rb") as fh:
                data = fh.read()
            reg = ntl_protocol.Registry.parse(data)
            self.assertGreaterEqual(len(reg.entries), 2)
            with open(os.path.join(tmp, "devices.json")) as fh:
                devices = json.load(fh)
            for device in devices["devices"]:
                entry = reg.lookup(device["id"])
                self.assertIsNotNone(entry, device)
                self.assertEqual(entry.role_name, device["role"])
                with open(os.path.join(tmp, "keys", "%d.key" % device["id"])) as fh:
                    scalar = ntl_protocol.private_from_scalar(bytes.fromhex(fh.read().strip()))
                self.assertEqual(ntl_protocol.public_compressed(scalar), entry.public_key)


class ChangeTests(unittest.TestCase):
    def test_sizes_of_a_signed_change(self):
        add_battery = ntl_protocol.signed_change_bytes(D.d_platform, 1, [ntl_protocol.change_entry(1, ntl_protocol.Entry(
            303, ntl_protocol.ROLE_BATTERY, D.battery_pub, bytes(16)))])
        add_wired = ntl_protocol.signed_change_bytes(D.d_platform, 1, [ntl_protocol.change_entry(1, ntl_protocol.Entry(
            102, ntl_protocol.ROLE_WIRED, D.wired_pub,
            mrc.ADDED_WIRED_RECORD, D.k_bc))])
        remove = ntl_protocol.signed_change_bytes(D.d_platform, 1, [ntl_protocol.change_entry(3, device_id=303)])
        self.assertEqual((len(add_battery), len(add_wired), len(remove)), (125, 141, 75))
        replace = ntl_protocol.signed_change_bytes(D.d_platform, 1, [ntl_protocol.change_entry(2, ntl_protocol.Entry(
            303, ntl_protocol.ROLE_BATTERY, D.battery_pub, bytes(16)))])
        self.assertEqual(len(replace), 125, "a replace has the size of an add of the same role")
        several = ntl_protocol.signed_change_bytes(D.d_platform, 1, [
            ntl_protocol.change_entry(3, device_id=101),
            ntl_protocol.change_entry(1, ntl_protocol.Entry(303, ntl_protocol.ROLE_BATTERY, D.battery_pub, bytes(16))),
            ntl_protocol.change_entry(1, ntl_protocol.Entry(102, ntl_protocol.ROLE_WIRED, D.wired_pub,
                                             mrc.ADDED_WIRED_RECORD, D.k_bc))])
        self.assertEqual(len(several), 6 + 5 + 55 + 71 + 64,
                         "a change of k entries is 6 + the entries + 64 (REQ-R-22)")
        sch = ntl_protocol.parse_change_list(several)[0]
        self.assertEqual(sch.count, 3)
        self.assertEqual(sch.device_ids, [101, 303, 102])

    def test_sig_input_sizes(self):
        # REQ-C-13 / REQ-R-16: sigInput = label || u16le(n) || u16le(n+1) || u16le(k) || entries
        def sig_input(entries):
            signed = ntl_protocol.signed_change_bytes(D.d_platform, 5, entries)
            return ntl_protocol.parse_change_list(signed)[0]

        battery = sig_input([ntl_protocol.change_entry(1, ntl_protocol.Entry(303, ntl_protocol.ROLE_BATTERY,
                                                              D.battery_pub, bytes(16)))])
        wired = sig_input([ntl_protocol.change_entry(1, ntl_protocol.Entry(102, ntl_protocol.ROLE_WIRED, D.wired_pub,
                                                            mrc.ADDED_WIRED_RECORD, D.k_bc))])
        remove = sig_input([ntl_protocol.change_entry(3, device_id=303)])
        self.assertEqual((len(battery.sig_input), len(wired.sig_input), len(remove.sig_input)),
                         (76, 92, 26))
        self.assertEqual(battery.sig_input[:15], b"NTL-v1 registry")
        self.assertEqual(battery.sig_input[15:], ntl_protocol.u16le(5) + ntl_protocol.u16le(6) + ntl_protocol.u16le(1)
                         + battery.entries[0].raw)

    def test_v6_changes_verify(self):
        chs = ntl_protocol.parse_change_list(bytes.fromhex(V["vectors"]["V6"]["fetchedPayload"]))
        self.assertEqual(len(chs), 2)
        self.assertTrue(all(c.verify(D.platform_pub) for c in chs))
        self.assertEqual([c.count for c in chs], [1, 1])
        bad = ntl_protocol.SignedChange(chs[0].from_version, chs[0].to_version, chs[0].entries,
                                bytes([chs[0].signature[0] ^ 1]) + chs[0].signature[1:],
                                chs[0].raw)
        self.assertFalse(bad.verify(D.platform_pub))

    def test_v7_change_has_several_entries(self):
        v7 = V["vectors"]["V7"]
        chs = ntl_protocol.parse_change_list(bytes.fromhex(v7["fetchedPayload"]))
        self.assertEqual(len(chs), 1)
        c = chs[0]
        self.assertEqual((c.from_version, c.to_version, c.count), (7, 8, 4))
        self.assertEqual([(e.operation_name, e.device_id) for e in c.entries],
                         [("replace", 102), ("remove", 303), ("add", 404), ("add", 405)])
        self.assertEqual(len(c.raw), 272)
        self.assertTrue(c.verify(D.platform_pub))
        reg = ntl_protocol.Registry.parse(bytes.fromhex(v7["registryBefore"]))
        after, applied, _c, err = ntl_protocol.apply_changes(reg, D.platform_pub,
                                                     bytes.fromhex(v7["fetchedPayload"]))
        self.assertEqual((applied, err, after.version), (1, "", 8))
        self.assertEqual(after.encode().hex(), v7["registryAfter"])

    def test_entries_order(self):
        # REQ-R-15: the entries of a change are in strictly ascending device-ID order
        reg = ntl_protocol.Registry.parse(bytes.fromhex(V["vectors"]["V6"]["registryAfter"]))
        self.assertEqual(reg.version, 7)
        entries = [ntl_protocol.change_entry(1, ntl_protocol.Entry(404, ntl_protocol.ROLE_BATTERY, D.battery_pub,
                                                   bytes(16))),
                   ntl_protocol.change_entry(3, device_id=102)]          # 404 before 102
        signed = ntl_protocol.signed_change_bytes(D.d_platform, 7, entries)
        after, applied, _c, err = ntl_protocol.apply_changes(reg, D.platform_pub, signed)
        self.assertEqual((applied, after.version), (0, 7))
        self.assertIn("ascending", err)
        self.assertIsNotNone(after.lookup(102), "the possible remove was not applied")
        self.assertIsNone(after.lookup(404), "the possible add was not applied")
        # the same device twice, in otherwise ascending order
        twice = [ntl_protocol.change_entry(1, ntl_protocol.Entry(404, ntl_protocol.ROLE_BATTERY, D.battery_pub,
                                                 bytes(16))),
                 ntl_protocol.change_entry(1, ntl_protocol.Entry(404, ntl_protocol.ROLE_BATTERY, D.battery_pub,
                                                 bytes(16)))]
        signed = ntl_protocol.signed_change_bytes(D.d_platform, 7, twice)
        after, applied, _c, err = ntl_protocol.apply_changes(reg, D.platform_pub, signed)
        self.assertEqual((applied, after.version), (0, 7))
        self.assertIn("ascending", err)

    def test_all_or_nothing(self):
        # one entry impossible in the middle: nothing of the change is applied (REQ-R-17)
        reg = D.registry(7)                        # 101 wired, 202 battery, version 7
        entries = [ntl_protocol.change_entry(2, ntl_protocol.Entry(101, ntl_protocol.ROLE_WIRED, D.wired_pub,
                                                   ntl_protocol.DEMO_SERVICE_UUID, D.k_bc)),  # possible
                   ntl_protocol.change_entry(2, ntl_protocol.Entry(303, ntl_protocol.ROLE_BATTERY, D.battery_pub,
                                                   bytes(16))),         # impossible: absent
                   ntl_protocol.change_entry(1, ntl_protocol.Entry(404, ntl_protocol.ROLE_BATTERY, D.battery_pub,
                                                   bytes(16)))]         # possible
        signed = ntl_protocol.signed_change_bytes(D.d_platform, 7, entries)
        after, applied, _c, err = ntl_protocol.apply_changes(reg, D.platform_pub, signed)
        self.assertEqual((applied, after.version), (0, 7))
        self.assertIn("operation", err)
        self.assertIsNotNone(after.lookup(202), "the registry is the one of version 7")
        self.assertIsNone(after.lookup(404), "the possible add was not applied")
        self.assertIsNotNone(after.lookup(101, ntl_protocol.ROLE_WIRED))
        # the same entries with the middle one possible: applied together, version + 1
        entries[1] = ntl_protocol.change_entry(3, device_id=202)
        signed = ntl_protocol.signed_change_bytes(D.d_platform, 7, entries)
        after, applied, _c, err = ntl_protocol.apply_changes(reg, D.platform_pub, signed)
        self.assertEqual((applied, err, after.version), (1, "", 8))
        self.assertIsNotNone(after.lookup(404, ntl_protocol.ROLE_BATTERY))
        self.assertIsNone(after.lookup(202))
        self.assertIsNotNone(after.lookup(101, ntl_protocol.ROLE_WIRED))

    def test_count_zero_and_wrong_counts(self):
        # DEF-R-5 / REQ-R-15: the count k is at least 1 and is the number of entries
        reg = D.registry(7)
        one = ntl_protocol.change_entry(3, device_id=202)
        good = ntl_protocol.signed_change_bytes(D.d_platform, 7, [one])
        # count 0
        data = good[:4] + ntl_protocol.u16le(0) + good[6:]
        after, applied, _c, err = ntl_protocol.apply_changes(reg, D.platform_pub, data)
        self.assertEqual((applied, after.version), (0, 7))
        self.assertTrue(err)
        # count 2 while the change holds one entry
        data = good[:4] + ntl_protocol.u16le(2) + good[6:]
        after, applied, _c, err = ntl_protocol.apply_changes(reg, D.platform_pub, data)
        self.assertEqual((applied, after.version), (0, 7))
        self.assertTrue(err)
        # count 3 while the change holds 2 entries
        two = ntl_protocol.signed_change_bytes(D.d_platform, 7, [
            ntl_protocol.change_entry(3, device_id=202),
            ntl_protocol.change_entry(1, ntl_protocol.Entry(303, ntl_protocol.ROLE_BATTERY, D.battery_pub, bytes(16)))])
        data = two[:4] + ntl_protocol.u16le(3) + two[6:]
        after, applied, _c, err = ntl_protocol.apply_changes(reg, D.platform_pub, data)
        self.assertEqual((applied, after.version), (0, 7))
        self.assertTrue(err)
        # count 1 while the change holds 2 entries: the second entry is left over
        data = two[:4] + ntl_protocol.u16le(1) + two[6:]
        after, applied, _c, err = ntl_protocol.apply_changes(reg, D.platform_pub, data)
        self.assertEqual((applied, after.version), (0, 7))
        self.assertTrue(err)

    def test_the_seven_negatives_of_v7(self):
        # the JSON negativesV7: each refused, nothing applied, the version stays at 7
        reg = ntl_protocol.Registry.parse(bytes.fromhex(V["vectors"]["V7"]["registryBefore"]))
        self.assertEqual(len(V["negativesV7"]), 7)
        rules = set()
        for neg in V["negativesV7"]:
            rules.add(neg["rule"])
            after, applied, _c, err = ntl_protocol.apply_changes(reg, D.platform_pub,
                                                         bytes.fromhex(neg["signed"]))
            self.assertEqual((applied, after.version), (0, 7), neg["case"])
            self.assertEqual(after.encode(), reg.encode(), neg["case"])
            self.assertTrue(err, neg["case"])
        self.assertEqual(rules, {"signature", "count", "order", "duplicate", "operation"})
        # the six cases that are not the signature are signed correctly
        signed_rightly = [n for n in V["negativesV7"] if n["rule"] != "signature"]
        self.assertEqual(len(signed_rightly), 6)
        self.assertTrue(all(n["signatureVerifies"] for n in signed_rightly))

    def test_maker_self_check(self):
        ok, lines = mrc.check(D)
        self.assertTrue(ok, "\n".join(lines))

    def test_maker_lists_of_several_devices(self):
        lists = mrc.build_lists(D, 5)
        good = lists["good-several-devices"]
        chs = ntl_protocol.parse_change_list(good)
        self.assertEqual(len(chs), 1, "one signed change")
        self.assertEqual(chs[0].count, 3)
        self.assertEqual(chs[0].device_ids, sorted(chs[0].device_ids))
        reg, applied, _c, err = ntl_protocol.apply_changes(D.registry(), D.platform_pub, good)
        self.assertEqual((applied, err, reg.version), (1, "", 6))
        self.assertIsNotNone(reg.lookup(303, ntl_protocol.ROLE_BATTERY))
        self.assertIsNotNone(reg.lookup(102, ntl_protocol.ROLE_WIRED))
        self.assertIsNone(reg.lookup(202))
        for name in ("wrong-several-one-impossible", "wrong-several-order",
                     "wrong-several-count"):
            reg, applied, _c, err = ntl_protocol.apply_changes(D.registry(), D.platform_pub, lists[name])
            self.assertEqual((applied, reg.version), (0, 5), name)
            self.assertTrue(err, name)
        self.assertIn("operation", mrc.EXPECTED["wrong-several-one-impossible"][2])

    def test_apply_good_and_wrong_lists(self):
        lists = mrc.build_lists(D, 5)
        reg, applied, _c, err = ntl_protocol.apply_changes(D.registry(), D.platform_pub, lists["good"])
        self.assertEqual((applied, err, reg.version), (2, "", 7))
        self.assertIsNotNone(reg.lookup(303, ntl_protocol.ROLE_BATTERY))
        self.assertIsNotNone(reg.lookup(102, ntl_protocol.ROLE_WIRED))
        for name, expected_applied, expected_version in (
                ("wrong-signature", 0, 5), ("wrong-skipped", 0, 5), ("wrong-order", 0, 5),
                ("wrong-repeated", 1, 6), ("wrong-to-version", 0, 5),
                ("wrong-add-existing", 0, 5), ("wrong-replace-absent", 0, 5)):
            reg, applied, _c, err = ntl_protocol.apply_changes(D.registry(), D.platform_pub, lists[name])
            self.assertEqual((applied, reg.version), (expected_applied, expected_version), name)
            self.assertTrue(err, name)

    def test_store_failure_leaves_the_old_version(self):
        lists = mrc.build_lists(D, 5)
        calls = []

        def commit(file_bytes, version):
            calls.append(version)
            return version != 7              # the second change fails at the store

        reg, applied, _c, err = ntl_protocol.apply_changes(D.registry(), D.platform_pub, lists["good"],
                                                   commit=commit)
        self.assertEqual((applied, reg.version), (1, 6))
        self.assertIn("store", err)
        self.assertIsNotNone(reg.lookup(303, ntl_protocol.ROLE_BATTERY))
        self.assertIsNone(reg.lookup(102, ntl_protocol.ROLE_WIRED))


class MessageTests(unittest.TestCase):
    def test_derived_characteristic_uuids(self):
        # REQ-R-5: octet 15 of the service UUID becomes 0xF1, 0xF2 and 0xF3
        uuids = ntl_protocol.characteristic_uuids(ntl_protocol.DEMO_SERVICE_UUID)
        self.assertEqual(uuids["nonce"].hex(), "1234567812345678123456789abcdef1")
        self.assertEqual(uuids["data"].hex(), "1234567812345678123456789abcdef2")
        self.assertEqual(uuids["ack"].hex(), "1234567812345678123456789abcdef3")
        self.assertEqual(uuids["nonce"][:15], ntl_protocol.DEMO_SERVICE_UUID[:15])

    def test_identities_refuse_a_wrong_scalar_and_a_wrong_role(self):
        import ntl_peer
        import ntl_wired_peer
        k = V["keys"]                     # hex scalars
        with self.assertRaises(ValueError):
            ntl_peer.Identity(registry_path=self._written_registry(),
                              own_id=D.battery_id, key_path=self._written_key(k["d_platform"]),
                              wired_id=D.wired_id)
        with self.assertRaises(ValueError):
            ntl_peer.Identity(registry_path=self._written_registry(),
                              own_id=D.wired_id, key_path=self._written_key(k["d_wired"]),
                              wired_id=D.wired_id)          # 101 is not a battery entry
        with self.assertRaises(ValueError):
            ntl_wired_peer.Identity(registry_path=self._written_registry(),
                                    own_id=D.battery_id, key_path=self._written_key(k["d_battery"]),
                                    battery_id=D.battery_id)  # 202 is not a wired entry

    @staticmethod
    def _written_registry():
        import make_bench_registry as gen
        tmp = tempfile.mkdtemp()
        gen.main(["--out", tmp, "--device", "wired:101:w", "--device", "battery:202:b"])
        return os.path.join(tmp, "registry.bin")

    @staticmethod
    def _written_key(scalar):
        import tempfile as tf
        path = tf.mkdtemp() + "/k.key"
        with open(path, "w") as fh:
            fh.write(scalar)
        return path

    def test_broadcast_verdicts(self):
        reg = D.registry()
        payload = V["vectors"]["V2"]["broadcast"]
        self.assertEqual(ntl_protocol.broadcast_verdict(reg, bytes.fromhex(payload))[0], "ACCEPT")
        self.assertEqual(ntl_protocol.broadcast_verdict(reg, bytes(16))[0], "BAD_LENGTH")
        self.assertEqual(ntl_protocol.broadcast_verdict(reg, bytes(25))[0], "BAD_LENGTH")
        unknown = ntl_protocol.broadcast_encode(D.k_bc, 999, D.time, D.latitude_e4, D.longitude_e4)
        self.assertEqual(ntl_protocol.broadcast_verdict(reg, unknown)[0], "UNKNOWN_DEVICE")
        wrong_key = ntl_protocol.broadcast_encode(bytes(16), D.wired_id, D.time, D.latitude_e4,
                                         D.longitude_e4)
        self.assertEqual(ntl_protocol.broadcast_verdict(reg, wrong_key)[0], "BAD_MAC")

    def test_an_old_broadcast_is_accepted_again(self):
        # 1.0.0 stores no time and checks no clock (REQ-M-7, REQ-M-9 removed)
        battery = ntl_protocol.BatteryDevice(D.battery_id, D.d_battery, D.registry(),
                                     platform_point33=D.platform_pub)
        payload = V["vectors"]["V2"]["broadcast"]
        for _ in range(2):
            verdict, fields = battery.on_broadcast(bytes.fromhex(payload))
            self.assertEqual(verdict, "ACCEPT")
            self.assertEqual((fields["time"], fields["latitude_e4"], fields["longitude_e4"]),
                             (D.time, D.latitude_e4, D.longitude_e4))
        lower = ntl_protocol.broadcast_encode(D.k_bc, D.wired_id, D.time - 100, D.latitude_e4,
                                      D.longitude_e4)
        self.assertEqual(battery.on_broadcast(lower)[0], "ACCEPT")

    def test_nonce_message_validation_order(self):
        entry = D.registry().lookup(D.wired_id, ntl_protocol.ROLE_WIRED)
        w = bytes.fromhex("0102030405060708")
        msg = ntl_protocol.nonce_message(D.k_bc, D.wired_id, w)
        self.assertEqual(ntl_protocol.nonce_message_validate(entry, D.wired_id, msg), (None, w))
        self.assertEqual(ntl_protocol.nonce_message_validate(entry, D.wired_id, msg[:-1])[0], "PROTOCOL")
        self.assertEqual(ntl_protocol.nonce_message_validate(entry, D.wired_id, msg + b"\x00")[0],
                         "PROTOCOL")
        old_version = ntl_protocol.nonce_message(D.k_bc, D.wired_id, w, version=0x05)
        self.assertEqual(ntl_protocol.nonce_message_validate(entry, D.wired_id, old_version)[0],
                         "UNSUPPORTED_VERSION")
        other = ntl_protocol.nonce_message(D.k_bc, 102, w)
        self.assertEqual(ntl_protocol.nonce_message_validate(entry, D.wired_id, other)[0], "BAD_NONCE")
        bad_code = msg[:13] + bytes([msg[13] ^ 1]) + msg[14:]
        self.assertEqual(ntl_protocol.nonce_message_validate(entry, D.wired_id, bad_code)[0], "BAD_NONCE")

    def test_data_message_layout(self):
        w = bytes.fromhex("0102030405060708")
        b = bytes.fromhex("112233445566778899aabbcc")
        payload = b"twelve octets"
        msg = ntl_protocol.data_message(D.k_bw, D.battery_id, 5, b, payload, D.wired_id, w)
        self.assertEqual(len(msg), 36 + len(payload))
        self.assertEqual(ntl_protocol.le32(msg, 0), D.battery_id)
        self.assertEqual(ntl_protocol.le16(msg, 4), 5)
        self.assertEqual(msg[6:18], b)
        self.assertEqual(ntl_protocol.le16(msg, 18), len(payload))
        opened = ntl_protocol.data_message_open(D.k_bw, msg, D.wired_id, w)
        self.assertEqual(opened[0], payload)
        self.assertEqual(len(ntl_protocol.data_aad(D.battery_id, 5, D.wired_id, w, len(payload))), 21)

    def test_data_message_bit_flips(self):
        w = bytes.fromhex("0102030405060708")
        b = bytes.fromhex("112233445566778899aabbcc")
        msg = ntl_protocol.data_message(D.k_bw, D.battery_id, 5, b, b"payload 12 bytes", D.wired_id, w)
        for off, ln, name in ((0, 4, "id"), (4, 2, "version"), (6, 12, "B"), (20, 4, "ct"),
                              (len(msg) - 16, 16, "tag")):
            changed = bytearray(msg)
            changed[off] ^= 1
            with self.assertRaises(Exception, msg=name):
                ntl_protocol.data_message_open(D.k_bw, bytes(changed), D.wired_id, w)
        # a length field that no longer fits the octets
        changed = bytearray(msg)
        changed[18] ^= 1
        with self.assertRaises(ntl_protocol.MessageError):
            ntl_protocol.data_message_open(D.k_bw, bytes(changed), D.wired_id, w)

    def test_ack_message_and_verify(self):
        w = bytes.fromhex("0102030405060708")
        b = bytes.fromhex("112233445566778899aabbcc")
        payload = b"payload 12 bytes"
        ack = ntl_protocol.ack_message(D.k_wb, b, D.wired_id, w, payload, 7)
        self.assertEqual(len(ack), 18)
        self.assertEqual(ntl_protocol.le16(ack, 0), 7)
        self.assertEqual(ntl_protocol.ack_verify(D.k_wb, ack, b, D.wired_id, w, payload), 7)
        # another message number with the same tag (TC-73)
        other = b"\x08\x00" + ack[2:]
        with self.assertRaises(Exception):
            ntl_protocol.ack_verify(D.k_wb, other, b, D.wired_id, w, payload)
        with self.assertRaises(ntl_protocol.MessageError):
            ntl_protocol.ack_verify(D.k_wb, ack[:-1], b, D.wired_id, w, payload)

    def test_fetched_message_not_ready(self):
        b = bytes.fromhex("112233445566778899aabbcc")
        n = bytes.fromhex("a1a2a3a4a5a6a7a8a9aaabac")
        not_ready = ntl_protocol.fetched_message(D.k_wb, n, D.wired_id, D.battery_id, b, 7, b"")
        self.assertEqual(len(not_ready), 30)
        self.assertEqual(ntl_protocol.le16(not_ready, 12), 0)
        payload, n_out = ntl_protocol.fetched_open(D.k_wb, not_ready, D.wired_id, D.battery_id, b, 7)
        self.assertEqual((payload, n_out), (b"", n))
        with self.assertRaises(ntl_protocol.MessageError):
            ntl_protocol.fetched_open(D.k_wb, not_ready[:-1], D.wired_id, D.battery_id, b, 7)

    def test_last_ack(self):
        b = bytes.fromhex("112233445566778899aabbcc")
        n = bytes.fromhex("a1a2a3a4a5a6a7a8a9aaabac")
        msg = ntl_protocol.ack8_message(D.k_bw, n, D.battery_id, b, b"fetched payload")
        self.assertEqual(len(msg), 16)
        self.assertTrue(ntl_protocol.ack8_verify(D.k_bw, msg, n, D.battery_id, b, b"fetched payload"))
        self.assertFalse(ntl_protocol.ack8_verify(D.k_bw, msg, n, D.battery_id, b, b"other payload"))
        self.assertFalse(ntl_protocol.ack8_verify(D.k_bw, msg[:15], n, D.battery_id, b, b"fetched payload"))

    def test_refusal_outcome(self):
        self.assertEqual([ntl_protocol.refusal_outcome(v) for v in (0x01, 0x02, 0x03)],
                         ["BAD_TAG", "UNKNOWN_DEVICE", "BAD_STATE"])
        self.assertEqual(ntl_protocol.refusal_outcome(0x00), "PROTOCOL")
        self.assertEqual(ntl_protocol.refusal_outcome(0x07), "PROTOCOL")

    def test_tc110_ack_without_a_download_octet_for_octet(self):
        """DEF-M-10, REQ-M-66, REQ-N-17: 28 octets = V4 `held`, AAD 19 octets = V4 `heldAad`."""
        v4 = V["vectors"]["V4"]
        b = bytes.fromhex(v4["B"])
        h = bytes.fromhex(v4["H"])
        aad = ntl_protocol.held_aad(D.battery_id, b, v4["messageNumber"])
        self.assertEqual(aad.hex(), v4["heldAad"])
        self.assertEqual(len(aad), 19)
        self.assertEqual(aad[0], 0x06)                        # the type octet of REQ-C-7
        self.assertEqual(aad[1:5], ntl_protocol.u32le(D.battery_id))
        self.assertEqual(aad[5:17], b)
        self.assertEqual(aad[17:], ntl_protocol.u16le(7))
        msg = ntl_protocol.held_message(D.k_bw, h, D.battery_id, b, v4["messageNumber"])
        self.assertEqual(msg.hex(), v4["held"])
        self.assertEqual(len(msg), 28)
        self.assertEqual(msg[:12], h)                         # H is sent in the message
        self.assertTrue(ntl_protocol.held_verify(D.k_bw, msg, D.battery_id, b, 7))
        # the two new negative cases of the vectors, one bit of H and one bit of the tag
        for neg in V["negatives"]:
            if neg["message"] != "held":
                continue
            self.assertFalse(ntl_protocol.held_verify(D.k_bw, bytes.fromhex(neg["changed"]),
                                              D.battery_id, b, 7), neg["case"])

    def test_tc110_ack_without_a_download_negatives(self):
        v4 = V["vectors"]["V4"]
        b = bytes.fromhex(v4["B"])
        h = bytes.fromhex(v4["H"])
        msg = ntl_protocol.held_message(D.k_bw, h, D.battery_id, b, 7)
        # one bit of H, one bit of the tag
        self.assertFalse(ntl_protocol.held_verify(D.k_bw, bytes([msg[0] ^ 1]) + msg[1:], D.battery_id,
                                          b, 7))
        self.assertFalse(ntl_protocol.held_verify(D.k_bw, msg[:12] + bytes([msg[12] ^ 1]) + msg[13:],
                                          D.battery_id, b, 7))
        # the B of another exchange, in the message and in the check
        other = bytes.fromhex("112233445566778899aabbcc")
        self.assertFalse(ntl_protocol.held_verify(D.k_bw, msg, D.battery_id, other, 7))
        self.assertFalse(ntl_protocol.held_verify(
            D.k_bw, ntl_protocol.held_message(D.k_bw, h, D.battery_id, other, 7), D.battery_id, b, 7))
        # another number
        self.assertFalse(ntl_protocol.held_verify(D.k_bw, msg, D.battery_id, b, 8))
        self.assertFalse(ntl_protocol.held_verify(
            D.k_bw, ntl_protocol.held_message(D.k_bw, h, D.battery_id, b, 8), D.battery_id, b, 7))
        # 27 and 29 octets, and the 16-octet last ACK
        self.assertFalse(ntl_protocol.held_verify(D.k_bw, msg[:-1], D.battery_id, b, 7))
        self.assertFalse(ntl_protocol.held_verify(D.k_bw, msg + b"\x00", D.battery_id, b, 7))
        self.assertFalse(ntl_protocol.held_verify(D.k_bw, msg[:16], D.battery_id, b, 7))
        # another key: the tag of another pair does not verify
        other_key = bytes([D.k_bw[0] ^ 1]) + D.k_bw[1:]
        self.assertFalse(ntl_protocol.held_verify(other_key, msg, D.battery_id, b, 7))
        # the wired device in ACK_SENT after an ACK for number 7: every changed message is
        # refused, reported as a failed delivery, and nothing is delivered
        wired = ntl_protocol.WiredDevice(D.wired_id, D.d_wired, D.registry(), platform_point33=D.platform_pub)
        wired.offer(D.battery_id, 7, b"payload seven")
        wired.open_exchange("probe")
        self.assertEqual(wired.on_request("NONCE_MESSAGE")[0], "NONCE_MESSAGE")
        data = ntl_protocol.data_message(D.k_bw, D.battery_id, 5, b, b"push", D.wired_id, wired.w)
        self.assertEqual(wired.on_data_piece(data)[0], "ACK")
        self.assertEqual(wired.state, "ACK_SENT")
        for changed in (bytes([msg[0] ^ 1]) + msg[1:], msg[:12] + bytes([msg[12] ^ 1]) + msg[13:],
                        msg[:-1], msg + b"\x00", msg[:16]):
            self.assertFalse(wired.on_held(changed))
            self.assertEqual(wired.delivered[-1], (D.battery_id, 7, False))
            self.assertEqual(wired.state, "ACK_SENT")
            self.assertIn(D.battery_id, wired.offers)
        self.assertTrue(wired.on_held(msg))                     # the unaltered one is accepted
        self.assertEqual(wired.delivered[-1], (D.battery_id, 7, True))
        self.assertNotIn(D.battery_id, wired.offers)

    def test_pieces(self):
        self.assertEqual(ntl_protocol.ble_max_piece(247), 244)
        self.assertEqual(ntl_protocol.ble_max_piece(67), 64)
        self.assertEqual(ntl_protocol.ble_max_piece(515), 512)
        self.assertEqual(ntl_protocol.piece_count(36 + 65535, 64), 1025)
        self.assertEqual(ntl_protocol.piece_count(36 + 65535, 103), 637)
        self.assertEqual(ntl_protocol.piece_count(30 + 65535, 64), 1025)
        self.assertEqual(ntl_protocol.piece_count(36 + 208, 244), 1)      # exactly one piece
        self.assertEqual(ntl_protocol.piece_count(36 + 209, 244), 2)
        with self.assertRaises(ValueError):
            ntl_protocol.BleBinding(66)


class SessionTests(unittest.TestCase):
    def pair(self, binding, version=5):
        reg = D.registry(version)
        wired = ntl_protocol.WiredDevice(D.wired_id, D.d_wired, reg, platform_point33=D.platform_pub,
                                 time_fn=lambda: D.time)
        wired.position = (D.latitude_e4, D.longitude_e4)
        battery = ntl_protocol.BatteryDevice(D.battery_id, D.d_battery, reg,
                                     platform_point33=D.platform_pub)
        return wired, battery, binding

    def test_exchange_push_and_fetch_on_both_bindings(self):
        for binding in (ntl_protocol.BleBinding(247), ntl_protocol.BleBinding(67), ntl_protocol.Ieee154Binding()):
            wired, battery, _b = self.pair(binding)
            wired.offer(D.battery_id, 7, b"fetched payload 1234567890")
            payload = bytes(range(256)) * 2
            link = ntl_protocol.SimLink(wired, binding)
            outcome = battery.submit(payload, link, D.wired_id)
            self.assertEqual(outcome, "OK", binding)
            self.assertEqual(wired.received[-1][1], payload)
            self.assertEqual(battery.fetched[-1], ("OK", 7, b"fetched payload 1234567890"))
            self.assertEqual(wired.delivered[-1], (D.battery_id, 7, True))

    def test_empty_push_and_nothing_waiting(self):
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(battery.submit(b"", link, D.wired_id), "OK")
        self.assertEqual(wired.received[-1][1], b"")
        self.assertEqual(battery.last_exchange["pieces_push"], 1)   # 36 octets, one piece
        self.assertEqual(battery.last_exchange["message_number"], 0)

    def test_largest_payload(self):
        wired, battery, _b = self.pair(ntl_protocol.Ieee154Binding())
        payload = bytes(65535)
        link = ntl_protocol.SimLink(wired, ntl_protocol.Ieee154Binding())
        self.assertEqual(battery.submit(payload, link, D.wired_id), "OK")
        self.assertEqual(len(wired.received[-1][1]), 65535)
        self.assertEqual(battery.last_exchange["pieces_push"], 637)
        with self.assertRaises(ValueError):
            battery.submit(bytes(65536), link, D.wired_id)

    def test_not_ready_then_data_and_limit(self):
        # REQ-A-23: offer with 0 octets announces the number; every read is "not ready";
        # a later offer with the same number supplies the payload (also during an exchange)
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.offer(D.battery_id, 7, b"")
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247), supply=(2, b"data at last"))
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
        self.assertEqual(battery.last_exchange["not_ready"], 2)
        self.assertEqual(battery.fetched[-1], ("OK", 7, b"data at last"))
        # announced and never supplied: notReadyMax = 2 -> three reads, then NOT_READY
        wired.close_exchange()
        wired.offer(D.battery_id, 8, b"")
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
        self.assertEqual(battery.fetched[-1], ("NOT_READY", 8, None))
        self.assertEqual(battery.last_exchange["not_ready"], 3)
        # withdrawn during the exchange: "not ready" for the number the ACK carried
        wired.close_exchange()
        wired.offer(D.battery_id, 9, b"gone at the fetch")
        wired.set_withdraw_after_accept(D.battery_id)
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
        self.assertEqual(battery.fetched[-1], ("NOT_READY", 9, None))

    def test_withdrawn_offer_ack_carries_zero(self):
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.offer(D.battery_id, 7, b"gone")
        wired.withdraw_offer(D.battery_id)
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
        self.assertEqual(battery.last_exchange["message_number"], 0)

    def test_the_number_received_last_is_not_fetched(self):
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        def exchange(number, payload):
            if payload is not None:
                wired.offer(D.battery_id, number, payload)
            link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
            self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
            wired.close_exchange()
            self.assertEqual(battery.last_exchange["message_number"], number)
            return battery.last_exchange["pieces_fetch"]
        self.assertGreater(exchange(9, b"nine"), 0)
        self.assertEqual(exchange(9, b"nine"), 0)         # no fetched data are sent
        # REQ-M-66: the ACK without a download stops the offer of 9: the next ACK carries 0
        self.assertEqual(exchange(0, None), 0)
        self.assertNotIn(D.battery_id, wired.offers)
        self.assertGreater(exchange(3, b"three"), 0)      # a lower number is fetched
        self.assertGreater(exchange(9, b"nine"), 0)       # not the last one any more
        self.assertGreater(exchange(10, b""), 0)          # "not ready" is not received
        self.assertGreater(exchange(10, b"ten"), 0)
        self.assertEqual([n for o, n, _p in battery.fetched if o == "OK"], [9, 3, 9, 10])

    def test_repeated_message_number_is_not_taken_twice(self):
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.offer(D.battery_id, 9, b"payload nine")
        for _ in range(2):
            link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
            battery.submit(b"x" * 12, link, D.wired_id)
            wired.close_exchange()
            wired.offer(D.battery_id, 9, b"payload nine")   # the platform offers it again
        self.assertEqual(len(battery.fetched), 1)
        self.assertEqual(battery.counters.get("repeat_not_fetched"), 1)

    # -- the ACK without a download (DEF-M-10, REQ-M-65, REQ-M-66, REQ-N-17; TC-109, TC-111)

    def _wired_ack_sent(self, wired, payload=b"push"):
        """The wired device in ACK_SENT after a data message: (number its ACK carries, B)."""
        wired.open_exchange("probe")
        self.assertEqual(wired.on_request("NONCE_MESSAGE")[0], "NONCE_MESSAGE")
        b = bytes.fromhex("0102030405060708090a0b0c")
        msg = ntl_protocol.data_message(D.k_bw, D.battery_id, 5, b, payload, D.wired_id, wired.w)
        ack = wired.on_data_piece(msg)
        self.assertEqual(ack[0], "ACK")
        self.assertEqual(wired.state, "ACK_SENT")
        return ntl_protocol.le16(ack[1], 0), b

    def test_tc109_the_battery_decides_before_the_fetch(self):
        """REQ-A-25, REQ-M-65: 7, 3, 65 535 twice, a fetch of 8 that ends NOT_READY, 8 again."""
        wired, battery, _b = self.pair(ntl_protocol.Ieee154Binding())

        def exchange(number, payload):
            if payload is not None:
                wired.offer(D.battery_id, number, payload)
            link = ntl_protocol.SimLink(wired, ntl_protocol.Ieee154Binding())
            self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
            info = dict(battery.last_exchange)
            wired.close_exchange()
            return info

        self.assertGreater(exchange(7, b"payload seven")["pieces_fetch"], 0)
        self.assertEqual(battery.fetched, [("OK", 7, b"payload seven")])
        # 7 again: the application has it: no read, no fetch, the ACK without a download
        info = exchange(7, b"payload seven")
        self.assertEqual((info["message_number"], info["pieces_fetch"], info["held"]),
                         (7, 0, 28))
        self.assertEqual(len(battery.fetched), 1)
        # 3: fetched (not the number received last)
        self.assertGreater(exchange(3, b"payload three")["pieces_fetch"], 0)
        # 65 535: fetched, the application is not asked; a second update in the same way
        for base, ids in ((5, (410, 411)), (7, (414, 415))):
            self.assertEqual(wired.give_registry_changes(
                mrc.build_lists(D, base, ids[0], ids[1])["good"]), "OK")
            info = exchange(65535, None)
            self.assertEqual(info["message_number"], 65535)
            self.assertGreater(info["pieces_fetch"], 0)
            self.assertIsNone(info.get("held"))
        self.assertEqual([n for o, n, _p in battery.fetched if o == "OK"], [7, 3])
        # 8 announced, fetched, NOT_READY: not received, so an ACK with 8 is fetched again
        info = exchange(8, b"")
        self.assertEqual(battery.fetched[-1], ("NOT_READY", 8, None))
        self.assertIsNone(info.get("held"))
        self.assertGreater(exchange(8, b"payload eight")["pieces_fetch"], 0)
        self.assertEqual(battery.fetched[-1], ("OK", 8, b"payload eight"))

    def test_tc111_lost_last_ack_then_the_ack_without_a_download(self):
        """REQ-M-61, REQ-M-65, REQ-M-66: the last ACK is lost; the next exchange delivers by
        the ACK without a download; a replay is refused."""
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.offer(D.battery_id, 7, b"payload seven")
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247), {"drop_last_ack": True})
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
        self.assertEqual(battery.fetched, [("OK", 7, b"payload seven")])  # the application has it
        self.assertEqual(wired.delivered, [])            # the last ACK was lost: not delivered
        wired.close_exchange()
        # exchange 2: the wired device offers 7 again (it has no confirmation, REQ-M-61)
        wired.offer(D.battery_id, 7, b"payload seven")
        sent = []

        class Capture(ntl_protocol.SimLink):
            def battery_send_held(self, message):
                sent.append(message)
                return ntl_protocol.SimLink.battery_send_held(self, message)

        link = Capture(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
        self.assertEqual(battery.last_exchange["message_number"], 7)
        self.assertEqual(battery.last_exchange["pieces_fetch"], 0)        # no read
        self.assertEqual(battery.last_exchange["held"], 28)
        self.assertEqual(len(sent), 1)
        self.assertEqual(wired.delivered, [(D.battery_id, 7, True)])      # delivered once
        self.assertEqual(len(battery.fetched), 1)       # the application got it exactly once
        self.assertEqual(wired.offers, {})              # not offered again
        wired.close_exchange()
        # exchange 3: number 8 offered; the message of exchange 2 replayed: refused
        wired.offer(D.battery_id, 8, b"payload eight")
        number, b = self._wired_ack_sent(wired)
        self.assertEqual(number, 8)
        self.assertFalse(wired.on_held(sent[0]))
        self.assertEqual(wired.delivered[-1], (D.battery_id, 8, False))
        self.assertEqual(wired.state, "ACK_SENT")
        self.assertIn(D.battery_id, wired.offers)       # nothing changed: 8 is still offered

    def test_the_ack_without_a_download_refused_in_every_other_state(self):
        """REQ-M-66: accepted only in ACK_SENT after an ACK with 1 to 65 534; anywhere else
        the message is refused and changes nothing."""
        h = bytes.fromhex("00112233445566778899aabb")
        # the ACK carried 0 (nothing offered): refused; BLE: ATT_ERROR_RSP 0x80
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        number, b = self._wired_ack_sent(wired)
        self.assertEqual(number, 0)
        msg = ntl_protocol.held_message(D.k_bw, h, D.battery_id, b, number)
        self.assertIsNone(wired.on_held(msg))
        self.assertEqual((wired.state, wired.delivered), ("ACK_SENT", []))
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(link.battery_send_held(msg), ("att_error", 0x80))
        self.assertEqual(link.battery_send_held(msg[:-1]), ("att_error", 0x0D))   # 27 octets
        self.assertEqual(link.battery_send_held(msg + b"\x00"), ("att_error", 0x0D))  # 29
        self.assertEqual((wired.state, wired.delivered), ("ACK_SENT", []))
        # the ACK carried 65 535 (a registry update)
        wired, _battery, _b = self.pair(ntl_protocol.Ieee154Binding())
        self.assertEqual(wired.give_registry_changes(mrc.build_lists(D, 5)["good"]), "OK")
        number, b = self._wired_ack_sent(wired)
        self.assertEqual(number, 65535)
        self.assertIsNone(wired.on_held(ntl_protocol.held_message(D.k_bw, h, D.battery_id, b, 65535)))
        self.assertEqual((wired.state, wired.delivered), ("ACK_SENT", []))
        # after a "not ready" (a fetched-data message of length 0 was sent)
        wired, _battery, _b = self.pair(ntl_protocol.Ieee154Binding())
        wired.offer(D.battery_id, 7, b"")
        number, b = self._wired_ack_sent(wired)
        self.assertEqual(wired.on_request("FETCHED_DATA")[0], "FETCHED_DATA")
        self.assertEqual(wired.state, "FETCHING")
        self.assertIsNone(wired.on_held(ntl_protocol.held_message(D.k_bw, h, D.battery_id, b, 7)))
        self.assertEqual((wired.state, wired.delivered), ("FETCHING", []))
        # after the fetched data were sent (length n >= 1)
        wired, _battery, _b = self.pair(ntl_protocol.Ieee154Binding())
        wired.offer(D.battery_id, 7, b"payload seven")
        number, b = self._wired_ack_sent(wired)
        self.assertEqual(wired.on_request("FETCHED_DATA")[0], "FETCHED_DATA")
        self.assertEqual(wired.state, "FETCHING")
        self.assertIsNone(wired.on_held(ntl_protocol.held_message(D.k_bw, h, D.battery_id, b, 7)))
        self.assertEqual((wired.state, wired.delivered), ("FETCHING", []))
        # no exchange open at all
        wired, _battery, _b = self.pair(ntl_protocol.Ieee154Binding())
        self.assertIsNone(wired.on_held(ntl_protocol.held_message(D.k_bw, h, D.battery_id, bytes(12), 7)))
        self.assertEqual(wired.delivered, [])
        # and once accepted, a second one in the same exchange is not accepted again
        wired, _battery, _b = self.pair(ntl_protocol.Ieee154Binding())
        wired.offer(D.battery_id, 7, b"payload seven")
        number, b = self._wired_ack_sent(wired)
        msg = ntl_protocol.held_message(D.k_bw, h, D.battery_id, b, 7)
        self.assertTrue(wired.on_held(msg))
        self.assertEqual(wired.delivered, [(D.battery_id, 7, True)])
        self.assertIsNone(wired.on_held(msg))
        self.assertEqual(wired.delivered, [(D.battery_id, 7, True)])
        self.assertEqual(wired.on_request("FETCHED_DATA"), ("refuse", "NOT_NOW"))

    def test_two_ack_without_a_download_have_a_new_h_and_never_b(self):
        """REQ-N-17: a new random H for every message, never the B of its exchange."""
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        sent, b_values = [], []

        class Capture(ntl_protocol.SimLink):
            def battery_send_held(self, message):
                sent.append(message)
                return ntl_protocol.SimLink.battery_send_held(self, message)

        wired.offer(D.battery_id, 9, b"payload nine")
        link = Capture(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
        wired.close_exchange()
        for _ in range(2):
            wired.offer(D.battery_id, 9, b"payload nine")
            link = Capture(wired, ntl_protocol.BleBinding(247))
            self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
            b_values.append(wired.b_value)
            wired.close_exchange()
        self.assertEqual([len(m) for m in sent], [28, 28])
        hs = [m[:12] for m in sent]
        self.assertNotEqual(hs[0], hs[1])              # a new H for every such message
        for h, b in zip(hs, b_values):
            self.assertNotEqual(h, b)                  # H is never the B of its exchange

    def test_a_failing_generator_sends_nothing_and_the_push_stays_ok(self):
        """REQ-M-65, REQ-N-17, REQ-C-12: the draw of H fails: nothing sent, outcome OK."""
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.offer(D.battery_id, 9, b"payload nine")
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
        wired.close_exchange()
        wired.offer(D.battery_id, 9, b"payload nine")
        real = battery.random
        calls = {"n": 0}

        def random(n):
            calls["n"] += 1
            return real(n) if calls["n"] == 1 else bytes(n)   # B is drawn, then H all zeros

        battery.random = random
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
        self.assertIsNone(battery.last_exchange.get("held"))     # nothing was sent
        self.assertEqual(battery.last_exchange["pieces_fetch"], 0)
        self.assertEqual(battery.counters.get("held_no_nonce"), 1)
        self.assertEqual(wired.delivered, [(D.battery_id, 9, True)])   # nothing new reported
        self.assertEqual(wired.state, "ACK_SENT")
        self.assertEqual(len(battery.fetched), 1)

    def test_weak_form_an_aad_without_b_is_caught(self):
        """REQ-M-66: the AAD is 19 octets and holds the B of the exchange; a tag over an AAD
        without B is refused and nothing is delivered."""
        wired, _battery, _b = self.pair(ntl_protocol.Ieee154Binding())
        wired.offer(D.battery_id, 9, b"payload nine")
        number, b = self._wired_ack_sent(wired)
        self.assertEqual(number, 9)
        self.assertIn(b, ntl_protocol.held_aad(D.battery_id, b, number))
        self.assertEqual(len(ntl_protocol.held_aad(D.battery_id, b, number)), 19)
        h = bytes.fromhex("00112233445566778899aabb")
        weak_aad = b"\x06" + ntl_protocol.u32le(D.battery_id) + ntl_protocol.u16le(number)   # no B: 7 octets
        self.assertEqual(len(weak_aad), 7)
        weak = h + ntl_protocol.aead_seal(D.k_bw, h, weak_aad, b"")
        self.assertEqual(len(weak), 28)
        self.assertFalse(ntl_protocol.held_verify(D.k_bw, weak, D.battery_id, b, number))
        self.assertFalse(wired.on_held(weak))          # reported as a failed delivery
        self.assertEqual(wired.delivered, [(D.battery_id, number, False)])
        self.assertEqual(wired.state, "ACK_SENT")
        self.assertIn(D.battery_id, wired.offers)      # nothing delivered, nothing withdrawn

    def test_one_nonce_message_per_exchange(self):
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.open_exchange("probe")
        first = wired.on_request("NONCE_MESSAGE")
        self.assertEqual(first[0], "NONCE_MESSAGE")
        w = wired.w
        second = wired.on_request("NONCE_MESSAGE")
        self.assertEqual(second, ("refuse", "NOT_NOW"))
        self.assertEqual(wired.w, w)
        self.assertEqual(wired.state, "NONCE_ISSUED")

    def test_each_nonce_message_draws_a_new_w(self):
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        seen = set()
        for _ in range(3):
            wired.open_exchange("probe")
            r = wired.on_request("NONCE_MESSAGE")
            seen.add(r[1][5:13])
            wired.close_exchange()
        self.assertEqual(len(seen), 3)

    def test_no_ack_is_timeout_and_not_retried(self):
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247), {"drop_ack": True})
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "TIMEOUT")
        self.assertTrue(battery.last_exchange["issued"])
        self.assertFalse(ntl_protocol.retry_decision("TIMEOUT", battery.last_exchange["issued"], 0, 2,
                                             (2000, 4000), 8000)[0])

    def test_wired_time_limits_have_the_spec_defaults(self):
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        self.assertEqual((wired.setup_timeout_ms, wired.idle_timeout_ms), (30000, 10000))
        with self.assertRaises(ValueError):
            ntl_protocol.BatteryDevice(D.battery_id, D.d_battery, D.registry(), retry_max=2,
                               backoff_ms=(2000,))          # backoffMs has retryMax entries

    def test_all_zero_w_is_refused(self):
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.random = lambda n: bytes(n)
        wired.open_exchange("probe")
        self.assertEqual(wired.on_request("NONCE_MESSAGE"), ("refuse", "NOT_NOW"))
        self.assertIsNone(wired.w)
        self.assertEqual(wired.state, "EXCHANGE_OPEN")

    def test_all_zero_b_is_protocol(self):
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        battery.random = lambda n: bytes(n)
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "PROTOCOL")
        self.assertEqual(len(wired.received), 0)

    def test_unknown_battery_refused_with_2(self):
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.open_exchange("probe")
        wired.on_request("NONCE_MESSAGE")
        w = wired.w
        msg = ntl_protocol.data_message(D.k_bw, 999999, 5, bytes(12), b"x", D.wired_id, w)
        reply = wired.on_data_piece(msg)
        self.assertEqual(reply, ("refusal", 2))
        self.assertEqual(wired.received, [])
        self.assertTrue(wired.w_used)

    def test_data_message_with_no_w_is_refused_with_3(self):
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.open_exchange("probe")
        msg = ntl_protocol.data_message(D.k_bw, D.battery_id, 5, bytes(12), b"x", D.wired_id, bytes(8))
        self.assertEqual(wired.on_data_piece(msg), ("refusal", 3))

    def test_bad_tag_refused_with_1_and_w_used_up(self):
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.open_exchange("probe")
        wired.on_request("NONCE_MESSAGE")
        w = wired.w
        msg = bytearray(ntl_protocol.data_message(D.k_bw, D.battery_id, 5, bytes(12), b"x", D.wired_id,
                                          w))
        msg[-1] ^= 1
        self.assertEqual(wired.on_data_piece(bytes(msg)), ("refusal", 1))
        self.assertTrue(wired.w_used)
        self.assertEqual(wired.received, [])

    def test_too_many_octets_refused_with_1(self):
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.open_exchange("probe")
        wired.on_request("NONCE_MESSAGE")
        msg = ntl_protocol.data_message(D.k_bw, D.battery_id, 5, bytes(12), b"x" * 12, D.wired_id,
                                wired.w)
        self.assertEqual(wired.on_data_piece(msg + b"\x00"), ("refusal", 1))

    def test_wired_needs_a_position_to_broadcast(self):
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.position = None
        with self.assertRaises(ValueError):
            wired.broadcast_payload()

    def test_registry_update_and_both_waiting(self):
        wired, battery, _b = self.pair(ntl_protocol.Ieee154Binding())
        lists = mrc.build_lists(D, 5)
        self.assertEqual(wired.give_registry_changes(lists["good"]), "OK")
        self.assertEqual(wired.registry.version, 7)
        self.assertEqual(len(wired.kept_changes), 2)
        wired.offer(D.battery_id, 12, b"application payload")
        link = ntl_protocol.SimLink(wired, ntl_protocol.Ieee154Binding())
        self.assertEqual(battery.submit(b"", link, D.wired_id), "OK")   # update first
        self.assertEqual(battery.last_exchange["message_number"], 65535)
        self.assertEqual(battery.registry.version, 7)
        self.assertEqual(battery.fetched, [])              # not reported to the application
        wired.close_exchange()
        link = ntl_protocol.SimLink(wired, ntl_protocol.Ieee154Binding())
        self.assertEqual(battery.submit(b"", link, D.wired_id), "OK")
        self.assertEqual(battery.last_exchange["message_number"], 12)
        self.assertEqual(battery.fetched[-1], ("OK", 12, b"application payload"))

    def test_wired_refuses_bad_change_list(self):
        wired, _battery, _b = self.pair(ntl_protocol.BleBinding(247))
        lists = mrc.build_lists(D, 5)
        self.assertNotEqual(wired.give_registry_changes(lists["wrong-signature"]), "OK")
        self.assertEqual(wired.registry.version, 5)
        self.assertEqual(wired.kept_changes, [])

    def test_cut_push_then_normal(self):
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247), {"push_pieces": 1})
        self.assertEqual(battery.submit(bytes(1000), link, D.wired_id), "TIMEOUT")
        self.assertEqual(wired.received, [])
        wired.close_exchange()
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
        self.assertEqual(battery.submit(b"normal", link, D.wired_id), "OK")
        self.assertEqual(wired.received[-1][1], b"normal")

    def test_cut_fetch_then_normal(self):
        wired, battery, _b = self.pair(ntl_protocol.Ieee154Binding())
        wired.offer(D.battery_id, 7, bytes(1000))
        link = ntl_protocol.SimLink(wired, ntl_protocol.Ieee154Binding(), {"fetch_pieces": 1})
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "TIMEOUT")
        self.assertEqual(wired.delivered, [])
        wired.close_exchange()
        wired.offer(D.battery_id, 8, b"small")
        link = ntl_protocol.SimLink(wired, ntl_protocol.Ieee154Binding())
        self.assertEqual(battery.submit(b"x" * 12, link, D.wired_id), "OK")
        self.assertEqual(battery.fetched[-1], ("OK", 8, b"small"))

    def test_retry_decision_req_s_6(self):
        backoff = (2000, 4000)
        self.assertEqual(ntl_protocol.retry_decision("TIMEOUT", False, 0, 2, backoff, 8000),
                         (True, 2000, 1))
        self.assertEqual(ntl_protocol.retry_decision("DISCONNECTED", False, 1, 2, backoff, 8000),
                         (True, 4000, 2))
        self.assertEqual(ntl_protocol.retry_decision("TIMEOUT", False, 2, 2, backoff, 8000),
                         (False, 8000, 0))
        self.assertEqual(ntl_protocol.retry_decision("TIMEOUT", True, 0, 2, backoff, 8000),
                         (False, 8000, 0))          # issued: no retry, delivery unknown
        self.assertEqual(ntl_protocol.retry_decision("BAD_TAG", False, 0, 2, backoff, 8000),
                         (False, 8000, 0))
        self.assertEqual(ntl_protocol.retry_decision("TIMEOUT", False, 0, 0, (), 8000),
                         (False, 8000, 0))          # retryMax 0: no retry

    def test_exchange_carries_one_payload_each_direction(self):
        wired, battery, _b = self.pair(ntl_protocol.BleBinding(247))
        wired.offer(D.battery_id, 7, b"one payload")
        link = ntl_protocol.SimLink(wired, ntl_protocol.BleBinding(247))
        battery.submit(b"push 12 bytes", link, D.wired_id)
        # a read after the last piece of the fetched data is refused (REQ-M-57)
        self.assertEqual(wired.on_request("FETCHED_DATA"), ("refuse", "NOT_NOW"))


class BenchLineTests(unittest.TestCase):
    """The result line: the words, the extras and the error lines."""

    EXAMPLE_PUSH = ("NTL BENCH result cmd=push outcome=NONE size=12 pieces=NONE msgnum=NONE "
                    "sha256=1f0d... regver=1 ms=0 stack=1188 notready_max=2 notready_wait_ms=2000")
    EXAMPLE_START = ("NTL BENCH result cmd=start outcome=OK size=12 pieces=1 msgnum=0 "
                     "sha256=1f0d... regver=1 ms=214 stack=1104 tries=0 notready=0 "
                     "notready_max=2 notready_wait_ms=2000 sent=12")
    EXAMPLE_REGISTRY = ("NTL BENCH result cmd=registry outcome=NONE size=0 pieces=NONE "
                        "msgnum=NONE sha256=- regver=1 ms=0 stack=1200")
    EXAMPLE_TRIES = ("NTL BENCH result cmd=tries outcome=NONE size=0 pieces=NONE msgnum=NONE "
                     "sha256=- regver=1 ms=0 stack=1200 tries=0 notready=0 notready_max=2 "
                     "notready_wait_ms=2000")
    EXAMPLE_OFFER = ("NTL BENCH result cmd=offer outcome=OK size=100 pieces=NONE msgnum=1 "
                     "sha256=1f0d... regver=1 ms=0 stack=1180 battery=202")
    EXAMPLE_NOTREADY = ("NTL BENCH result cmd=notready outcome=OK size=100 pieces=NONE msgnum=1 "
                        "sha256=1f0d... regver=1 ms=0 stack=1180 battery=202")
    EXAMPLE_WITHDRAW = ("NTL BENCH result cmd=withdraw outcome=OK size=0 pieces=NONE msgnum=NONE "
                        "sha256=- regver=1 ms=0 stack=1180 battery=202 rc=0")
    EXAMPLE_CHANGES = ("NTL BENCH result cmd=changes outcome=OK size=139 pieces=NONE msgnum=NONE "
                       "sha256=1f0d... regver=2 ms=37 stack=1160 rc=0 entries=3")
    EXAMPLE_POSITION = ("NTL BENCH result cmd=position outcome=OK size=0 pieces=NONE msgnum=NONE "
                        "sha256=- regver=1 ms=0 stack=1180 lat=-458712 lon=1705043 rc=0")

    def test_every_example_line_of_the_document_parses(self):
        # the nine example lines, word for word
        for line in (self.EXAMPLE_PUSH, self.EXAMPLE_START, self.EXAMPLE_REGISTRY,
                     self.EXAMPLE_TRIES, self.EXAMPLE_OFFER, self.EXAMPLE_NOTREADY,
                     self.EXAMPLE_WITHDRAW, self.EXAMPLE_CHANGES, self.EXAMPLE_POSITION):
            res = nb.parse_line(line)
            self.assertIsInstance(res, nb.Result, line)
            self.assertEqual(res.raw, line)

    def test_words_and_extras(self):
        res = nb.parse_line(self.EXAMPLE_START)
        self.assertEqual((res.cmd, res.outcome, res.size, res.pieces, res.msgnum, res.regver,
                          res.ms, res.stack), ("start", "OK", 12, 1, 0, 1, 214, 1104))
        self.assertEqual(res.extras["tries"], "0")
        self.assertEqual(res.extras["sent"], "12")
        self.assertIsNone(nb.parse_line(self.EXAMPLE_PUSH).pieces)       # pieces=NONE
        self.assertIsNone(nb.parse_line(self.EXAMPLE_PUSH).msgnum)      # msgnum=NONE

    def test_a_line_off_the_document_is_a_problem(self):
        # a missing extra, a wrong word, an outcome that is not one of §2
        no_battery = self.EXAMPLE_OFFER.replace(" battery=202", "")
        self.assertIn("battery", nb.parse_line(no_battery).problems[0])
        self.assertTrue(nb.parse_line(self.EXAMPLE_START.replace("outcome=OK",
                                                                 "outcome=MAYBE")).problems)
        self.assertTrue(nb.parse_line(self.EXAMPLE_CHANGES.replace(" entries=3", "")).problems)
        with self.assertRaises(nb.BenchLineError):
            nb.parse_line("NTL BENCH result cmd=start outcome=OK size=12")

    def test_the_three_error_lines(self):
        for text, cmd, reason in (("NTL BENCH error cmd=bogus reason=unknown", "bogus", "unknown"),
                                  ("NTL BENCH error cmd=changes reason=hex", "changes", "hex"),
                                  ("NTL BENCH error cmd=changes reason=full", "changes", "full")):
            kind, words, raw = nb.parse_line(text)
            self.assertEqual((kind, words["cmd"], words["reason"]), ("error", cmd, reason))

    def test_a_console_line_is_not_a_bench_answer(self):
        self.assertIsNone(nb.parse_line("NTL WIRED: DATA delivered: sender_id=202 payload_len=12"))
        self.assertIsNone(nb.parse_line("[--] hello"))

    def test_the_pattern_of_the_document(self):
        p = nb.pattern(4)
        self.assertEqual(len(p), 4)
        self.assertEqual(p[0], 0xA5 ^ 0)
        self.assertEqual(p[1], 0xA5 ^ 1)
        self.assertEqual(nb.pattern(300)[256], 0xA5 ^ 0)
        self.assertEqual(len(nb.pattern(65535)), 65535)

    def test_the_four_commands_that_are_not_result_lines_of_a_role(self):
        # §4 and §5: the battery role has no offer/notready/withdraw/changes, and the wired
        # role has no push/start; the device answers `reason=unknown`
        world = nb.SimWorld(D, ntl_protocol.BleBinding(247))
        bat = nb.SimFirmware("battery", world)
        wir = nb.SimFirmware("wired", world)
        self.assertEqual(bat.handle("offer 202 1 12"),
                         ["NTL BENCH error cmd=offer reason=unknown"])
        self.assertEqual(wir.handle("start"), ["NTL BENCH error cmd=start reason=unknown"])
        self.assertEqual(wir.handle("bogus"), ["NTL BENCH error cmd=bogus reason=unknown"])


class BenchFirmwareTests(unittest.TestCase):
    """The simulated firmware over the bench commands and §5."""

    def setUp(self):
        self.world = nb.SimWorld(D, ntl_protocol.BleBinding(247))
        self.bat = nb.SimFirmware("battery", self.world)
        self.wir = nb.SimFirmware("wired", self.world)

    def one(self, fw, line, fetch=None):
        """The one result line; with `fetch`, the fetch line that must stand before it."""
        out = fw.handle(line)
        if fetch is not None:
            m = round_mod.FETCH_LINE.fullmatch(out[0])
            self.assertIsNotNone(m, out)
            self.assertEqual(m.groups(), fetch)
            out = out[1:]
        self.assertEqual(len(out), 1, out)
        res = nb.parse_line(out[0])
        self.assertIsInstance(res, nb.Result)
        self.assertEqual(res.problems, [], out[0])
        return res

    def test_push_start_and_the_payload_sha(self):
        res = self.one(self.bat, "push 12")
        self.assertEqual((res.outcome, res.size, res.sha256), ("NONE", 12, nb.sha256_hex(
            nb.pattern(12))))
        res = self.one(self.bat, "start")
        self.assertEqual((res.outcome, res.size, res.pieces, res.msgnum, res.sha256),
                         ("OK", 12, 1, 0, nb.sha256_hex(nb.pattern(12))))

    def test_push_too_large(self):
        res = self.one(self.bat, "push 65536")
        self.assertEqual(res.outcome, "ERR")
        self.assertEqual(res.extras["rc"], "-1")

    def test_offer_and_fetch_number(self):
        offer = self.one(self.wir, "offer 202 7 20")
        self.assertEqual((offer.outcome, offer.size, offer.msgnum, offer.extras["battery"]),
                         ("OK", 20, 7, "202"))
        self.one(self.bat, "push 12")
        start = self.one(self.bat, "start", ("OK", "7", "20", nb.sha256_hex(nb.pattern(20))))
        self.assertEqual((start.outcome, start.msgnum), ("OK", 7))

    def test_notready_command_is_the_twisted_not_ready(self):
        self.one(self.wir, "notready 202 9 30")
        self.one(self.bat, "push 12")
        start = self.one(self.bat, "start", ("NOT_READY", "9", "0", "-"))
        self.assertEqual(start.outcome, "OK")
        self.assertEqual(start.msgnum, 9)
        self.assertEqual(start.extras["notready"], "3")          # 1 + notReadyMax 2
        self.assertEqual(start.extras["notready_max"], "2")

    def test_withdraw(self):
        self.one(self.wir, "offer 202 7 20")
        res = self.one(self.wir, "withdraw 202")
        self.assertEqual((res.outcome, res.extras["rc"]), ("OK", "0"))
        again = self.one(self.wir, "withdraw 202")
        self.assertEqual(again.outcome, "NONE")                  # no offer for it (§5)
        self.one(self.bat, "push 12")
        self.assertEqual(self.one(self.bat, "start").msgnum, 0)

    def test_position_and_its_refusal(self):
        res = self.one(self.wir, "position -458712 1705043")
        self.assertEqual((res.extras["lat"], res.extras["lon"], res.extras["rc"]),
                         ("-458712", "1705043", "0"))
        bad = self.one(self.wir, "position 900001 0")
        self.assertEqual((bad.outcome, bad.extras["rc"]), ("ERR", "-3"))

    def test_changes_three_lines_and_the_wired_registry(self):
        good = mrc.build_lists(D, 5)["good"].hex()
        self.assertEqual(self.wir.handle("changes begin"), [])
        for i in range(0, len(good), 180):
            self.assertEqual(self.wir.handle(good[i:i + 180]), [])
        out = self.wir.handle("changes end")
        res = nb.parse_line(out[0])
        self.assertEqual((res.outcome, res.size, res.regver, res.extras["rc"],
                          res.extras["entries"]), ("OK", len(good) // 2, 7, "0", "4"))
        self.assertEqual(res.sha256, nb.sha256_hex(bytes.fromhex(good)))

    def test_changes_hex_error_and_full(self):
        self.wir.handle("changes begin")
        self.assertEqual(self.wir.handle("zz"), ["NTL BENCH error cmd=changes reason=hex"])
        self.assertEqual(self.wir.handle("abc"), ["NTL BENCH error cmd=changes reason=hex"])
        self.wir.handle("00" * 1024)                              # 1024 octets: the limit
        self.assertEqual(self.wir.handle("00"), ["NTL BENCH error cmd=changes reason=full"])
        self.assertEqual(self.wir.handle("00"), [])               # printed once
        res = nb.parse_line(self.wir.handle("changes end")[0])
        self.assertEqual((res.outcome, res.extras["rc"]), ("ERR", "-6"))

    def test_a_serial_port_carries_the_lines(self):
        # the simulated serial port: a pty pair, the firmware thread at the other end
        master, slave = nb.open_pty()
        thread = nb.FirmwareThread(nb.SimFirmware("battery", self.world), slave)
        thread.start()
        console = nb.Console(master, timeout=5.0)
        try:
            res = console.command("push 12")
            self.assertIsInstance(res, nb.Result)
            self.assertEqual((res.cmd, res.size), ("push", 12))
            res = console.command("start")
            self.assertEqual((res.cmd, res.outcome), ("start", "OK"))
            self.assertEqual(len(console.other), 0)            # the pty does not echo
            console.write_line("hello")                        # not a command: §2 error line
            kind = console.answer()
            self.assertEqual(kind[0], "error")
            self.assertEqual(kind[1], {"cmd": "hello", "reason": "unknown"})
            self.assertEqual(console.command("registry").cmd, "registry")
            self.assertEqual(thread.error, None)
        finally:
            thread.stop()
            console.close()

    def test_a_line_that_is_not_a_bench_answer_is_skipped(self):
        # what is not a bench answer is the role's own console line
        import os
        import tempfile
        r_fd, w_fd = os.pipe()
        console = nb.Console(r_fd, timeout=2.0)
        try:
            os.write(w_fd, b"NTL WIRED: DATA delivered: sender_id=202 payload_len=12\n"
                            b"NTL BENCH result cmd=registry outcome=NONE size=0 pieces=NONE "
                            b"msgnum=NONE sha256=- regver=5 ms=0 stack=0\n")
            res = console.answer()
            self.assertEqual(res.cmd, "registry")
            self.assertEqual(len(console.other), 1)
            self.assertTrue(console.other[0].startswith("NTL WIRED: DATA delivered"))
        finally:
            console.close()
            os.close(w_fd)

    def test_output_that_nobody_asks_for_does_not_block_the_port(self):
        # a board prints while the tool talks to the other one: 200 KB, far more than a pty
        # holds; without the reading thread the writer below blocks and the answer is lost
        import os
        import threading
        master, slave = nb.open_pty()
        console = nb.Console(master, timeout=10.0)
        line = b"NTL WIRED: tx type=0x81 len=42 seq=97 peer=ffff result=sent\n"
        count = 200000 // len(line)

        def board():
            for _ in range(count):
                os.write(slave, line)

        writer = threading.Thread(target=board, daemon=True)
        writer.start()
        writer.join(timeout=10.0)
        try:
            self.assertFalse(writer.is_alive(), "the port is blocked")
            os.write(slave, b"NTL BENCH result cmd=registry outcome=NONE size=0 pieces=NONE "
                            b"msgnum=NONE sha256=- regver=5 ms=0 stack=0\n")
            self.assertEqual(console.answer().cmd, "registry")
            self.assertEqual(len(console.other), count)
        finally:
            console.close()
            os.close(slave)


class AdbSimTests(unittest.TestCase):
    """The adb interface: the extras and the app lines."""

    def test_the_command_line_of_am_start(self):
        # `am start` starts the app's activity (the services are not exported and `am
        # start` refuses them) and the flags make a new instance in a cleared task
        extras = nb.AppExtras("battery", D).base()
        extras["ntl.payloadBytes"] = "12"
        extras["ntl.send"] = "1"
        args = nb.adb_start_args("ABC123", "battery", extras)
        self.assertEqual(args[:7], ["-s", "ABC123", "shell", "am", "start", "-n",
                                    "io.github.maxamiri.link.battery/.MainActivity"])
        self.assertEqual(args[7:9], ["-f", "0x10008000"])
        self.assertEqual(nb.adb_start_args("x", "wired", {})[6],
                         "io.github.maxamiri.link.wired/.MainActivity")
        self.assertIn("--es", args)
        self.assertIn("ntl.payloadBytes", args)
        for name in extras:
            self.assertIn(name, nb.EXTRA_NAMES)
        with self.assertRaises(ValueError):
            nb.adb_start_args("x", "battery", {"ntl.nonsense": "1"})
        # no message of the tool carries the private key or the registry of the extras
        red = " ".join(nb.redact_args(args))
        self.assertNotIn(extras["ntl.privateKey"], red)
        self.assertNotIn(extras["ntl.registry"], red)
        self.assertIn("ntl.privateKey ***", red)

    def test_the_battery_app_lines(self):
        world = nb.SimWorld(D, ntl_protocol.BleBinding(247))
        world.wired.offer(D.battery_id, 7, nb.pattern(12))
        app = nb.AdbApp(world, D, "battery", "sim")
        extras = {k: str(v) for k, v in nb.AppExtras("battery", D).base().items()}
        extras["ntl.payloadBytes"] = "12"
        extras["ntl.send"] = "1"
        app.am_start("sim", "battery", extras)
        kinds = [k for k, _v in nb.parse_app_lines(app.logcat())]
        self.assertEqual(kinds, ["spec", "payload", "outcome", "result", "reading", "fetch", "ended"])
        # the payload line and the spec line are both; the fetch line too
        line = [v for k, v in nb.parse_app_lines(["fetch outcome=OK number=7 bytes=12 "
                                                  "sha256=" + "ab" * 32])][0]
        self.assertEqual((line["outcome"], line["number"], line["bytes"]), ("OK", "7", "12"))
        # the app sends the bench pattern (PayloadPattern.of), not zeros
        self.assertEqual(app.log[1], "payload: 12 octets of the bench pattern (ntl.payloadBytes)")

    def test_the_wired_app_lines_and_the_received_sha(self):
        world = nb.SimWorld(D, ntl_protocol.BleBinding(247))
        app = nb.AdbApp(world, D, "wired", "sim")
        extras = {k: str(v) for k, v in nb.AppExtras("wired", D).base().items()}
        extras["ntl.offerNumber"] = "7"
        extras["ntl.offerSize"] = "12"
        app.am_start("sim", "wired", extras)
        kinds = [k for k, _v in nb.parse_app_lines(app.logcat())]
        self.assertEqual(kinds, ["spec", "offer"])
        # the payload of an offer is the bench pattern (PayloadPattern.of)
        self.assertEqual(world.wired.offers.get(D.battery_id), (7, nb.pattern(12)))
        world.submit(nb.pattern(12))
        app.note_exchange(world.last_submit)
        entries = dict(nb.parse_app_lines(app.logcat()))
        self.assertIn("received", entries)
        self.assertEqual(entries["received"]["bytes"], 12)
        self.assertEqual(entries["received"]["sha256"], nb.sha256_hex(nb.pattern(12)))
        self.assertTrue(entries["delivered"]["delivered"])

    def test_the_result_line_of_ntl_log(self):
        # `NTL-RESULT role=wired id=101 peer=202 outcome=DELIVERED
        # bytes=12 ms=214`
        entries = nb.parse_app_lines(["NTL-RESULT role=wired id=101 peer=202 outcome=DELIVERED "
                                      "bytes=12 ms=214"])
        self.assertEqual(entries[0][0], "result")
        v = entries[0][1]
        self.assertEqual((v["role"], v["id"], v["peer"], v["outcome"], v["bytes"], v["ms"]),
                         ("wired", 101, 202, "DELIVERED", 12, 214))
        entries = nb.parse_app_lines(["NTL-RESULT role=battery id=202 peer=101 outcome=OK "
                                      "bytes=12 ms=37"])
        self.assertEqual(entries[0][1]["role"], "battery")

    def test_a_not_ready_offer_is_offer_size_zero(self):
        world = nb.SimWorld(D, ntl_protocol.BleBinding(247))
        app = nb.AdbApp(world, D, "wired", "sim")
        extras = {k: str(v) for k, v in nb.AppExtras("wired", D).base().items()}
        extras["ntl.offerNumber"] = "7"
        extras["ntl.offerSize"] = "0"
        app.am_start("sim", "wired", extras)
        self.assertEqual(world.wired.offers.get(D.battery_id), (7, b""))


class RunnerTests(unittest.TestCase):
    def rows(self, name="nordic-nordic-ble", **kw):
        bench = round_mod.Bench(name, D, "sim", **kw)
        try:
            return round_mod.Round(bench).run()
        finally:
            bench.close()

    def test_one_pair_all_cases_pass(self):
        rows = self.rows()
        failed = [r for r in rows if not r["passed"]]
        self.assertEqual(failed, [])
        self.assertEqual(len(rows), 25)

    def test_a_fetch_that_the_battery_side_does_not_prove_fails(self):
        # the wired side offered it and the exchange ended OK: that is not enough. The battery
        # side must name the number, the length and the checksum of what it received.
        fetching = {"fetch-1", "fetch-1000", "fetch-65535", "not-ready-then-data",
                    "not-ready-until-limit", "repeated-message-number", "lost-last-ack",
                    "both-waiting-update-first", "cut-fetch-then-normal"}
        original = round_mod.FirmwareBattery.start

        def silent(rep):
            rep.fetch = None

        def damaged(rep):
            if rep.fetch is not None and rep.fetch["outcome"] == "OK":
                rep.fetch["sha256"] = "0" * 64

        for change, expected in ((silent, fetching),
                                 (damaged, fetching - {"not-ready-until-limit"})):
            def start(side, change=change):
                rep = original(side)
                change(rep)
                return rep
            round_mod.FirmwareBattery.start = start
            try:
                failed = {r["case"] for r in self.rows() if not r["passed"]}
            finally:
                round_mod.FirmwareBattery.start = original
            self.assertEqual(failed, expected, change.__name__)

    def test_every_pair_runs(self):
        for name in round_mod.PAIRS:
            rows = self.rows(name)
            self.assertTrue(all(r["passed"] for r in rows), name)

    def test_wrong_device_is_found(self):
        for name in round_mod.WrongDevice.NAMES:
            rows = self.rows("nordic-nordic-ble", wrong=round_mod.WrongDevice(name))
            self.assertTrue(any(not r["passed"] for r in rows), name)

    def _pty_board(self, world, role):
        """A board side of the hardware backends: a pty with the simulated firmware behind it."""
        master, slave = nb.open_pty()
        thread = nb.FirmwareThread(nb.SimFirmware(role, world), master)
        thread.start()
        self.addCleanup(thread.stop)
        return os.ttyname(slave)

    def test_the_serial_backend_runs_the_round_over_a_serial_port(self):
        # --backend serial on a pty pair that carries the lines; the registry
        # of the boards persists between cases and between runs (REQ-R-17 step 3, REQ-R-21)
        world = nb.SimWorld(D, ntl_protocol.BleBinding(247))
        ports = {"wired": self._pty_board(world, "wired"),
                 "battery": self._pty_board(world, "battery")}
        for run in range(2):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = round_mod.main(["--backend", "serial", "--pair", "nordic-nordic-ble",
                                     "--ports", "wired=%s,battery=%s" % (ports["wired"],
                                                                         ports["battery"]),
                                     "--quiet"])
            self.assertEqual(rc, 0, out.getvalue())
            self.assertIn("21 cases on 1 pair(s), 21 passed, 0 failed, 4 skipped",
                          out.getvalue(), "run %d" % run)

    def test_the_adb_backend_runs_the_mixed_pair(self):
        # --backend adb: the board over a serial port, the phone through the adb executable
        # (here the in-process simulated app, with the same two calls as AdbTool)
        world = nb.SimWorld(D, ntl_protocol.BleBinding(247))
        port = self._pty_board(world, "battery")
        app = nb.AdbApp(world, D, "wired", "phone0")
        plain_submit = world.submit

        def submit(payload):
            r = plain_submit(payload)
            app.note_exchange(r)              # what the wired app logs of an exchange itself
            return r

        world.submit = submit

        class FakeAdb:
            def __init__(self, path="adb"):
                self.path = path

            def am_start(self, serial, role, extras):
                return app.am_start(serial, role, extras)

            def logcat(self, serial):
                return app.logcat(serial)

        old_tool, old_submit = nb.AdbTool, world.submit
        nb.AdbTool = FakeAdb
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = round_mod.main(["--backend", "adb", "--pair", "motorola-nordic-ble",
                                     "--ports", "battery=%s" % port,
                                     "--adb-serial", "wired=phone0", "--quiet"])
        finally:
            nb.AdbTool = old_tool
            world.submit = old_submit
        self.assertEqual(rc, 0, out.getvalue())
        # the two cut cases and lost-last-ack are SKIP on adb, and held-frees-wired on a BLE
        # pair; payload-withdrawn is no longer skipped (the wired app withdraws with a
        # negative ntl.offerSize)
        self.assertIn("21 cases on 1 pair(s), 21 passed, 0 failed, 4 skipped", out.getvalue())

    def test_a_stale_version_of_the_list_follows_the_batterys_version(self):
        # REQ-R-21: the wired device serves the changes that follow the battery's version, not
        # the first ones it kept (a battery at 7 after the wired device kept 5 -> 6 -> 7 -> 8)
        wired = ntl_protocol.WiredDevice(D.wired_id, D.d_wired, D.registry(5),
                                 platform_point33=D.platform_pub)
        self.assertEqual(wired.give_registry_changes(mrc.build_lists(D, 5, 410, 411)["good"]),
                         "OK")
        self.assertEqual(wired.give_registry_changes(mrc.build_lists(D, 7, 414, 415)["good"]),
                         "OK")
        self.assertEqual(wired.registry.version, 9)
        after5 = wired._changes_after(5)
        after7 = wired._changes_after(7)
        self.assertEqual(len(after5), 532)
        self.assertEqual(len(after7), 266)
        self.assertEqual(after5[len(after5) - len(after7):], after7)   # the tail is the same
        self.assertEqual(wired._changes_after(9), b"")
        after6 = wired._changes_after(6)                 # 6 -> 7, 7 -> 8, 8 -> 9
        first = ntl_protocol.parse_change_list(after6[:ntl_protocol.change_length_at(after6, 0)])[0]
        self.assertEqual(first.from_version, 6)
        self.assertEqual(len(ntl_protocol.parse_change_list(after6)), 3)

    def test_the_hardware_backends_need_their_ports(self):
        for backend in ("serial", "adb"):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = round_mod.main(["--backend", backend])
            self.assertEqual(rc, 2)
            self.assertIn("BENCH UNAVAILABLE", err.getvalue())

    def test_the_serial_backend_pairs_are_the_boards_the_adb_ones_the_phones(self):
        self.assertEqual(sorted(round_mod.BOARD_PAIRS),
                         sorted(["nordic-nordic-ble", "nordic-nordic-154",
                                 "esp32c6-nordic-154", "nordic-esp32c6-154"]))
        self.assertEqual(sorted(round_mod.PHONE_PAIRS),
                         sorted(["motorola-nordic-ble", "nordic-motorola-ble"]))


# ---------------------------------------------------------------- the fake adb of a phone

#: A fake `adb` executable: the transport and the activity manager of a phone.  `logcat -d`
#: prints the whole log (old lines stay), `am start` of a service is refused as the platform
#: refuses it, and `am start` of the activity that is already open without the flags that clear
#: the task brings it to the front without the extras.  The app itself (its answer lines) is the
#: test process, reached on 127.0.0.1; see PhoneHost.
FAKE_ADB = '''#!/usr/bin/env python3
import json
import os
import socket
import sys

PORT = __PORT__
STATE = os.path.dirname(os.path.abspath(__file__))
OPEN = os.path.join(STATE, "open-activity.txt")


def ask(request):
    with socket.create_connection(("127.0.0.1", PORT), timeout=120) as conn:
        conn.sendall((json.dumps(request) + "\\n").encode())
        chunks = []
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return json.loads(b"".join(chunks).decode())


def after(argv, flag):
    return argv[argv.index(flag) + 1] if flag in argv else None


argv = sys.argv[1:]
if "logcat" in argv:
    for text in ask({"cmd": "logcat"})["lines"]:
        print("12-26 10:00:00.000  1000  1000 I NTL     : " + text)
    sys.exit(0)
if "am" in argv and "start" in argv:
    component = after(argv, "-n") or ""
    flags = after(argv, "-f")
    extras = {}
    for index, word in enumerate(argv):
        if word == "--es" and index + 2 < len(argv):
            extras[argv[index + 1]] = argv[index + 2]
    if component.endswith("Service"):
        print("Error type 3")
        print("Error: Activity class {%s} does not exist." % component)
        sys.exit(1)
    if os.path.exists(OPEN) and flags != "0x10008000":
        print("Warning: Activity not started, its current task has been brought to the front")
        sys.exit(0)
    with open(OPEN, "w") as handle:
        handle.write(component)
    print(ask({"cmd": "start", "component": component, "extras": extras})["out"])
    sys.exit(0)
print("fake adb: unsupported: %s" % " ".join(argv), file=sys.stderr)
sys.exit(2)
'''


class PhoneHost:
    """The phone behind the fake adb: the simulated app of ntl_bench.AdbApp on a SimWorld.

    What the real phone has that the app alone has not: the log keeps every line, so
    `logcat -d` prints all of it, and an answer line can come late — an exchange on a phone takes
    seconds — so a line that is not ready yet is not in the output of `logcat` yet.
    """

    def __init__(self, world, demo, role, delay=0.0, drop=None, slow=None):
        self.role = role
        self.delay = delay
        self.drop = drop or (lambda text: False)
        self.slow = slow or (lambda text: True)
        self.app = nb.AdbApp(world, demo, role, serial="phone0")
        self.lines = []                   # (ready_at, text) — never removed: old lines stay
        plain = world.submit

        def submit(payload):
            before = len(self.app.log)
            result = plain(payload)
            if self.role == "wired":
                self.app.note_exchange(result)     # what the wired app logs of an exchange itself
            self._take(self.app.log[before:])
            return result

        world.submit = submit

    def _take(self, texts):
        now = time.monotonic()
        for text in texts:
            if self.drop(text):
                continue
            self.lines.append((now + (self.delay if self.slow(text) else 0.0), text))

    def am_start(self, component, extras):
        before = len(self.app.log)
        out = self.app.am_start("phone0", self.role, extras)
        self._take(self.app.log[before:])
        return out

    def logcat(self):
        now = time.monotonic()
        return [text for ready, text in self.lines if ready <= now]


def start_phone(world, demo, role, delay=0.0, drop=None, slow=None):
    """A fake `adb` executable and the phone behind it: (path of adb, PhoneHost, stop)."""
    host = PhoneHost(world, demo, role, delay=delay, drop=drop, slow=slow)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            request = json.loads(self.rfile.readline().decode("utf-8"))
            if request["cmd"] == "start":
                reply = {"out": host.am_start(request["component"], request["extras"])}
            elif request["cmd"] == "logcat":
                reply = {"lines": host.logcat()}
            else:
                reply = {"out": "Error: unknown request %s" % request["cmd"]}
            self.wfile.write((json.dumps(reply) + "\n").encode("utf-8"))

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    folder = tempfile.mkdtemp(prefix="fake-adb-")
    path = os.path.join(folder, "adb")
    with open(path, "w") as handle:
        handle.write(FAKE_ADB.replace("__PORT__", str(server.server_address[1])))
    os.chmod(path, 0o755)

    def stop():
        server.shutdown()
        server.server_close()
        shutil.rmtree(folder, ignore_errors=True)

    return path, host, stop


class PhoneAdbTests(unittest.TestCase):
    """the two phone pairs over a fake `adb` executable, found through `--adb`.

    The fake is a script, as the real `adb` is: it keeps every old log line, it answers late
    when the phone is slow, it refuses a service component, and a start of the open activity
    without the flags brings it to the front without the extras.  The phone behind it is the
    simulated app on a SimWorld; the board of the pair is a pty with the simulated firmware.
    """

    def setUp(self):
        # the wait for the wired app's lines of an exchange is 5 s on the bench; the fake answers
        # at once, so the tests give it a moment
        old = (nb.ANSWER_POLL_S, nb.ANSWER_SETTLE_S)

        def restore():
            nb.ANSWER_POLL_S, nb.ANSWER_SETTLE_S = old

        self.addCleanup(restore)
        nb.ANSWER_POLL_S = 0.02
        nb.ANSWER_SETTLE_S = 0.05

    def _limits(self, base, per_second=None):
        """A short answer limit for a test; the real one is 90 s plus 1 s per 512 octets."""
        old = (nb.ANSWER_BASE_S, nb.ANSWER_BYTES_PER_S, nb.ANSWER_POLL_S, nb.ANSWER_SETTLE_S)

        def restore():
            nb.ANSWER_BASE_S, nb.ANSWER_BYTES_PER_S, nb.ANSWER_POLL_S, nb.ANSWER_SETTLE_S = old

        self.addCleanup(restore)
        nb.ANSWER_BASE_S = base
        nb.ANSWER_BYTES_PER_S = 1e9 if per_second is None else per_second
        nb.ANSWER_POLL_S = 0.02
        nb.ANSWER_SETTLE_S = 0.05

    def _board(self, world, role):
        master, slave = nb.open_pty()
        thread = nb.FirmwareThread(nb.SimFirmware(role, world), master)
        thread.start()
        self.addCleanup(thread.stop)
        return os.ttyname(slave)

    def _round(self, pair, role, delay=0.0, drop=None, slow=None):
        world = nb.SimWorld(D, ntl_protocol.BleBinding(247))
        board = "battery" if role == "wired" else "wired"
        port = self._board(world, board)
        adb, host, stop = start_phone(world, D, role, delay=delay, drop=drop, slow=slow)
        self.addCleanup(stop)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = round_mod.main(["--backend", "adb", "--pair", pair,
                                 "--ports", "%s=%s" % (board, port),
                                 "--adb-serial", "%s=phone0" % role,
                                 "--adb", adb, "--quiet"])
        return rc, out.getvalue(), err.getvalue(), host

    def test_the_two_phone_pairs_pass_over_the_fake_adb(self):
        for pair, role in (("motorola-nordic-ble", "wired"), ("nordic-motorola-ble", "battery")):
            rc, out, err, host = self._round(pair, role)
            self.assertEqual(rc, 0, out + err)
            # the cut cases, lost-last-ack and (BLE) held-frees-wired are the ones a phone
            # pair skips
            self.assertIn("21 cases on 1 pair(s), 21 passed, 0 failed, 4 skipped", out, pair)
            # the identity extras go once, at the start of the round, and never again
            starts = host.app.starts
            self.assertGreater(len(starts), 10, pair)
            self.assertIn("ntl.privateKey", starts[0], pair)
            self.assertIn("ntl.registry", starts[0], pair)
            for extras in starts[1:]:
                for name in ("ntl.deviceId", "ntl.registry", "ntl.privateKey", "ntl.platformKey"):
                    self.assertNotIn(name, extras, pair)

    def test_a_missing_answer_line_is_not_a_pass(self):
        self._limits(0.3)
        # the phone never logs the battery's result line: no case that needs it may pass
        rc, out, err, _host = self._round("nordic-motorola-ble", "battery",
                                          drop=lambda text: text.startswith("NTL-RESULT"))
        self.assertEqual(rc, 1)
        self.assertIn("21 cases on 1 pair(s), 0 passed, 21 failed, 4 skipped", out)
        self.assertIn("FAILED: the battery app logged no answer within", out)

    def test_a_late_answer_line_is_waited_for(self):
        # the phone answers 0.1 s after each command: within the limit, so the round waits
        self._limits(2.0)
        rc, out, err, _host = self._round("nordic-motorola-ble", "battery", delay=0.1)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("21 cases on 1 pair(s), 21 passed, 0 failed, 4 skipped", out)

    def test_the_fetch_after_the_result_line_is_waited_for(self):
        # the app reports the push at the ACK; the fetch and the end of the exchange come later
        self._limits(3.0)
        rc, out, err, _host = self._round(
            "nordic-motorola-ble", "battery", delay=0.6,
            slow=lambda text: text.startswith("fetch ") or "->COOLDOWN" in text)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("21 cases on 1 pair(s), 21 passed, 0 failed, 4 skipped", out)

    def test_an_answer_line_after_the_limit_is_a_failed_case(self):
        self._limits(0.3)
        # the results of the battery app come a second after their command, the limit is 0.3 s:
        # every case that needs a result line fails with the reason and the round goes on
        rc, out, err, _host = self._round(
            "nordic-motorola-ble", "battery", delay=1.0,
            slow=lambda text: text.startswith("NTL-RESULT"))
        self.assertEqual(rc, 1)
        self.assertIn("21 cases on 1 pair(s), 0 passed, 21 failed, 4 skipped", out)
        self.assertIn("FAILED: the battery app logged no answer within", out)
        self.assertIn("within 0.3 s", out)

    def test_an_old_answer_line_is_not_taken_for_the_new_one(self):
        # the log keeps the old lines: the offer of number 3 is in it when the offer of number 4
        # is made, and the phone does not log the answer of that one
        self._limits(0.3)
        rc, out, err, host = self._round(
            "motorola-nordic-ble", "wired",
            drop=lambda text: text.startswith("offer:") and " number=4 " in text)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("FAILED: the wired app logged no answer within", out)
        self.assertIn("case=fetch-1000", out)            # the case whose offer had no answer
        self.assertNotIn("case=fetch-1 ebp", out)
        texts = [text for _ready, text in host.lines]
        self.assertIn("offer: battery=202 number=3 bytes=1", texts)     # an old answer line
        self.assertNotIn("offer: battery=202 number=4 bytes=1000", texts)

    def test_the_fake_adb_refuses_a_service_and_a_start_without_the_flags(self):
        world = nb.SimWorld(D, ntl_protocol.BleBinding(247))
        adb, host, stop = start_phone(world, D, "wired")
        self.addCleanup(stop)
        # a service is not an activity: `am start` refuses it, as the platform does
        refused = subprocess.run(
            [adb, "-s", "phone0", "shell", "am", "start", "-n",
             "io.github.maxamiri.link.wired/.WiredService", "-f", nb.AM_FLAGS,
             "--es", "ntl.offerNumber", "7", "--es", "ntl.offerSize", "12"],
            capture_output=True, text=True)
        self.assertIn("does not exist", refused.stdout)
        self.assertEqual(host.lines, [])
        # the command line of the tool starts the activity and delivers the extras
        args = nb.adb_start_args("phone0", "wired",
                                 {"ntl.offerNumber": "7", "ntl.offerSize": "12"})
        first = subprocess.run([adb] + args, capture_output=True, text=True)
        self.assertIn("Starting:", first.stdout)
        self.assertEqual(len(host.lines), 2)             # the start line and the offer
        # the same start without the flags: the open activity comes to the front, no extras
        without = list(args)
        del without[without.index("-f"):without.index("-f") + 2]
        second = subprocess.run([adb] + without, capture_output=True, text=True)
        self.assertIn("brought to the front", second.stdout)
        self.assertEqual(len(host.lines), 2)

    def test_the_cursor_holds_when_the_phone_drops_lines(self):
        def line(n, text):
            return "12-26 11:38:%02d.%03d 1 1 I NTL     : %s" % (n // 1000, n % 1000, text)
        old = [line(n, "line %d" % n) for n in range(100)]
        new = [line(99, "at the same moment"), line(140, "outcome OK bytes=12 ms=9")]
        self.assertEqual(nb.new_lines([], old), old)
        self.assertEqual(nb.new_lines(old, old), [])                           # nothing new
        self.assertEqual(nb.new_lines(old, old + new), new)                    # it only grew
        self.assertEqual(nb.new_lines(old, old[30:] + new), new)               # the oldest gone
        self.assertEqual(nb.new_lines(old, old[30:50] + old[60:] + new), new)  # and some between
        self.assertEqual(nb.new_lines(old, old[30:98] + new), new)             # and the last one
        self.assertEqual(nb.new_lines(old, new[1:]), new[1:])                  # none of the old left
        tool = nb.AdbTool("adb")
        dumps = [old, old[30:50] + old[60:] + new]
        tool._run = lambda args: "\n".join(dumps.pop(0))
        self.assertEqual(len(tool.logcat("p")), 100)
        self.assertEqual(tool.logcat("p"), ["at the same moment", "outcome OK bytes=12 ms=9"])

    def test_adb_tool_logcat_reads_only_the_new_lines(self):
        world = nb.SimWorld(D, ntl_protocol.BleBinding(247))
        adb, host, stop = start_phone(world, D, "battery")
        self.addCleanup(stop)
        tool = nb.AdbTool(adb)
        tool.am_start("phone0", "battery", {"ntl.payloadBytes": "12", "ntl.send": "1"})
        first = tool.logcat("phone0")
        self.assertEqual(first[0], "spec=1.0.0 role=battery device=202 registryVersion=5")
        self.assertTrue(any(line.startswith("NTL-RESULT role=battery id=202 peer=101 outcome=OK")
                            for line in first))
        self.assertEqual(tool.logcat("phone0"), [])      # no old line a second time
        # the phone's own log keeps all of it (logcat -d of the fake)
        raw = subprocess.run([adb, "-s", "phone0", "logcat", "-d", "-s", "NTL:I"],
                             capture_output=True, text=True).stdout
        self.assertEqual(len(raw.splitlines()), len(first))
        self.assertIn("spec=1.0.0 role=battery", raw)


class AttackTests(unittest.TestCase):
    def test_all_attacks_pass_on_the_model(self):
        for name, _fn, _expected in attack154.ATTACKS:
            n, expected, measured, passed = attack154.run_attack(D, name)
            self.assertTrue(passed, "%s: %s" % (n, measured))

    def test_the_second_radio_sends_the_attack_frames(self):
        # the probe of tools/probe154 behind a pty: C <n> -> CH ok, T <hex> -> TX ok
        # and an RX line with the frame it heard; radio_run sends the frames of the attack
        master, slave = nb.open_pty()
        path = os.ttyname(slave)
        seen = []

        def fake_probe():
            os.write(master, b"PROBE ready ch=25\n")
            buf = b""
            while True:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    return
                if not chunk:
                    return
                buf += chunk
                while b"\n" in buf:
                    raw, _, buf = buf.partition(b"\n")
                    line = raw.decode("ascii").strip()
                    seen.append(line)
                    if line.startswith("C "):
                        os.write(master, b"CH ok 25\n")
                    elif line.startswith("T "):
                        os.write(master, b"TX ok\n")
                        body = bytes.fromhex(line.split()[1])
                        os.write(master, ("RX 1234 -45 100 %s\n" % body.hex()).encode())

        thread = threading.Thread(target=fake_probe, daemon=True)
        thread.start()
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = attack154.radio_run(D, path, 25, only="fake-refusal", listen=0.3)
            self.assertEqual(rc, 0, out.getvalue())
            self.assertEqual([l for l in seen if l.startswith("C ") or l.startswith("T ")][:4],
                             ["C 25", "T " + attack154.attack_frames(
                                 D, "fake-refusal")[0][1][:-2].hex(),
                              "T " + attack154.attack_frames(
                                  D, "fake-refusal")[1][1][:-2].hex(),
                              "T " + attack154.attack_frames(
                                  D, "fake-refusal")[2][1][:-2].hex()])
            self.assertIn("3 frame(s) sent, 0 not acknowledged by the probe", out.getvalue())
            self.assertIn("type 0x88 refusal byte", out.getvalue())
        finally:
            os.close(master)
            os.close(slave)

    def test_every_attack_has_frames_on_the_air(self):
        for name, _fn, _expected in attack154.ATTACKS:
            frames = attack154.attack_frames(D, name)
            self.assertTrue(frames, name)
            for label, frame in frames:
                info = attack154.frame_decode(frame)
                self.assertTrue(info["fcs_ok"], (name, label))
                self.assertFalse(info["over_phy_limit"], (name, label))
                self.assertLessEqual(info["length"], 127, (name, label))

    def test_frames_of_the_binding(self):
        rec = attack154.genuine_exchange(D, offer=b"fetched payload 1234567890")
        cases = [
            (attack154.frame_broadcast(D.pan_id, 1, D.wired_ext, rec["broadcast"]), 42, 0x81),
            (attack154.frame_unicast(D.pan_id, 2, D.battery_ext, D.wired_ext,
                                     attack154.FRAME_TYPE_NONCE_MESSAGE, rec["nonce_message"]),
             45, 0x82),
            (attack154.frame_unicast(D.pan_id, 3, D.wired_ext, D.battery_ext,
                                     attack154.FRAME_TYPE_REQUEST, b"\x01"), 25, 0x83),
            (attack154.frame_unicast(D.pan_id, 5, D.battery_ext, D.wired_ext,
                                     attack154.FRAME_TYPE_ACK, rec["ack"]), 42, 0x85),
            (attack154.frame_unicast(D.pan_id, 6, D.wired_ext, D.battery_ext,
                                     attack154.FRAME_TYPE_LAST_ACK, rec["last_ack"]), 40, 0x87),
            (attack154.frame_unicast(D.pan_id, 7, D.battery_ext, D.wired_ext,
                                     attack154.FRAME_TYPE_REFUSAL, b"\x01"), 25, 0x88),
        ]
        for frame, length, frame_type in cases:
            info = attack154.frame_decode(frame)
            self.assertEqual(len(frame), length)
            self.assertEqual(info["frame_type"], frame_type)
            self.assertTrue(info["fcs_ok"])
            self.assertFalse(info["over_phy_limit"])

    def test_fcs_of_a_frame_with_its_fcs_is_zero(self):
        frame = attack154.frame_broadcast(D.pan_id, 0, D.wired_ext, bytes(24))
        self.assertEqual(attack154.fcs16(frame), 0)

    def test_radio_option_names_what_is_missing(self):
        # a port that is not the probe: the tool says so and stops (no silence)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = attack154.main(["--radio", "/dev/does-not-exist"])
        self.assertEqual(rc, 2)
        self.assertIn("probe", err.getvalue())
        self.assertIn("probe154", err.getvalue())


class PeerTests(unittest.TestCase):
    def run_tool(self, *args):
        proc = subprocess.run([sys.executable] + list(args), capture_output=True, text=True,
                              cwd=TOOLS)
        return proc.returncode, proc.stdout + proc.stderr

    def test_peer_selftests(self):
        for tool in ("ntl_peer.py", "ntl_wired_peer.py"):
            rc, out = self.run_tool(tool, "--selftest")
            self.assertEqual(rc, 0, out[-500:])
            self.assertIn("PASS", out)

    def test_peer_sim_exchange(self):
        rc, out = self.run_tool("ntl_peer.py", "--sim", "--push", "12", "--offer", "7:20")
        self.assertEqual(rc, 0, out)
        self.assertIn("outcome OK", out)
        self.assertIn("fetch OK 20 octets", out)
        rc, out = self.run_tool("ntl_wired_peer.py", "--sim", "--push", "0", "--offer",
                                "65535:2")
        self.assertEqual(rc, 0, out)
        self.assertIn("message number 65535", out)

    def test_wired_peer_refuses_a_wrong_change_list(self):
        rc, out = self.run_tool("ntl_wired_peer.py", "--sim", "--changes", "wrong-signature")
        self.assertEqual(rc, 0, out)
        self.assertIn("BAD_TAG", out)
        self.assertIn("registry version 5", out)


class BoardLineOrderTests(unittest.TestCase):
    """What the boards showed and the simulation does not (REQ-M-65, REQ-M-66)."""

    RESULT = ("NTL BENCH result cmd=start outcome=OK size=12 pieces=1 msgnum=%d sha256=" + "0" * 64
              + " regver=5 ms=8824 stack=7128 tries=0 notready=0 notready_max=2")

    class LateConsole:
        """A console whose lines after the result line arrive one poll at a time."""

        def __init__(self, result, late):
            self.other, self.late, self.result, self.polls = [], list(late), result, 0

        def command(self, _text):
            return nb.parse_line(self.result)

        def poll(self, wait=0.0):
            self.polls += 1
            return [self.late.pop(0)] if self.late else []

    def test_held_line_after_the_result_line_is_read(self):
        c = self.LateConsole(self.RESULT % 9, ["NTL BATTERY: tx type=0x87 len=52 seq=2 result=ack",
                                               "NTL BATTERY: HELD sent (28 octets)"])
        rep = round_mod.FirmwareBattery(c, 202).start()
        self.assertEqual({"how": "sent", "octets": 28}, rep.held)

    def test_no_wait_when_nothing_is_offered_or_for_an_update(self):
        for number in (0, 65535):
            c = self.LateConsole(self.RESULT % number, [])
            self.assertIsNone(round_mod.FirmwareBattery(c, 202).start().held)
            self.assertEqual(0, c.polls)

    def test_the_delivery_report_belongs_to_its_own_exchange(self):
        """The wired board reports the delivery after the battery board's result line."""
        def text(x):
            return ("other", {"text": x})

        given = ("delivered", {"battery": 202, "number": 9, "delivered": True})
        stale = ("delivered", {"battery": 202, "number": 8, "delivered": True})

        for over in ("NTL WIRED: exchange closed (LAST_ACK)",
                     "NTL WIRED: disconnected (HCI 0x13) at uptime 527272 ms"):
            polls = [[stale], [text("NTL WIRED: state ACK_SENT")], [], [given], [text(over)],
                     [text("a line of the time after")]]
            wired = round_mod.FirmwareWired.__new__(round_mod.FirmwareWired)
            wired.poll = lambda: polls.pop(0) if polls else []
            battery = type("Bat", (), {"start": staticmethod(
                lambda: round_mod.Report(outcome="OK", msgnum=9))})()
            fake = type("FakeBench", (round_mod.Bench,), {
                "wired": wired, "battery": battery, "world": None})
            rep = fake.__new__(fake).start()
            self.assertEqual([given[1]], [v for k, v in rep.wired if k == "delivered"])
            self.assertEqual(1, len(polls))

    def test_broadcast_after_the_exchange_is_measured(self):
        class Wired:
            def __init__(self, polls):
                self.polls = polls

            def poll(self):
                return self.polls.pop(0) if self.polls else []

        class Rep:
            # a broadcast from before the exchange is no sign that the board is free again
            wired = [("other", {"text": "NTL WIRED: tx type=0x81 len=42 seq=7 peer=ffff "
                                        "result=sent"}),
                     ("other", {"text": "NTL WIRED: exchange closed (LAST_ACK)"})]

        def rnd(polls):
            r = round_mod.Round.__new__(round_mod.Round)
            r.b = type("B", (), {})()
            r.b.wired = Wired(polls)
            return r

        line = ("other", {"text": "NTL WIRED: tx type=0x81 len=42 seq=11 peer=ffff result=sent"})
        polls = [[], [line], ["unread"]]
        self.assertLess(rnd(polls)._broadcast_again_s(Rep), 1.0)
        self.assertEqual([["unread"]], polls)
        self.assertIsNone(rnd([])._broadcast_again_s(Rep, limit=0.05))


if __name__ == "__main__":
    unittest.main(verbosity=2)
