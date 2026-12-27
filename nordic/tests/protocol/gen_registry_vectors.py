#!/usr/bin/env python3
"""Generate the registry test block of core/ntl/ntl_vectors.c.

    python3 nordic/tests/protocol/gen_registry_vectors.py [--c FILE] [--check]

The block between the two registry markers of ntl_vectors.c: four signed changes
of the demo registry at version 5, signed with the demo platform key of
conformance §2.1 (test credentials, SEC-14) through tools/ntl_protocol.py:

  REG_SEVERAL_*     one change of four entries, 5 -> 6: replace wired 101,
                     remove battery 202, add battery 404, add wired 405, with
                     the registry before (the demo registry, 134 octets) and
                     after (one version, 6, and every entry of the change)
  REG_IMPOSSIBLE_*  three changes of four entries, 5 -> 6, each with one
                     entry that is not possible on the registry of version 5:
                     first, in the middle and last, the other entries possible
                     and the signature valid
  REG_LARGE_SIG     the signature of a change of 300 adds (battery devices
                     5000 .. 5299), 16 570 octets; the test builds its octets
                     and compares the SHA-256 of the registry after
  REG_LARGE_AFTER_SHA256  that digest

--check compares and exits 1 when the file differs.
"""
import argparse
import hashlib
import os
import pathlib
import sys

BEGIN = "/* ==== BEGIN registry test vectors (gen_registry_vectors.py) ==== */"
END = "/* ==== END registry test vectors ==== */"

HERE = pathlib.Path(__file__).resolve()
HEAD = HERE.parents[3]                      # .../code/NTL
TOOLS = HEAD / "tools"
DEFAULT_C = HEAD / "core" / "ntl" / "ntl_vectors.c"

sys.path.insert(0, str(TOOLS))
import ntl_protocol  # noqa: E402

D_PLATFORM = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
PLATFORM_PUB = "03bd629835defd5cb0f5470b7c8e34147b2baa6f2fdb61ce578f271c921b9f48f7"
WIRED_PUB = "021c4e364de9b0dae6d5cfd5f1aee849548c982529a17187ef4144828db1154f24"
BATTERY_PUB = "034081abe6356bd585b3fe8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba758"
K_BC = "00112233445566778899aabbccddeeff"
DEMO_UUID = "1234567812345678123456789abcdef0"


def demo_registry():
    """The demo registry of TC-21 at version 5: wired 101 and battery 202."""
    wired = ntl_protocol.Entry(101, ntl_protocol.ROLE_WIRED, bytes.fromhex(WIRED_PUB),
                       bytes.fromhex(DEMO_UUID), bytes.fromhex(K_BC))
    battery = ntl_protocol.Entry(202, ntl_protocol.ROLE_BATTERY, bytes.fromhex(BATTERY_PUB), bytes(16))
    return ntl_protocol.Registry(5, sorted([wired, battery], key=lambda e: e.device_id))


def change(priv, from_version, entries, sig=None, pub33=None):
    """One signed change; with `sig` that signature is checked instead of a new
    one being made (ECDSA is randomised: --check compares every octet before the
    signature and verifies the signatures in the file)."""
    entries = sorted(entries, key=lambda e: e.device_id)
    octets = ntl_protocol.change_octets(entries)
    sig_input = ntl_protocol.change_sig_input(from_version, octets)
    if sig is None:
        sig = ntl_protocol.ecdsa_sign(priv, sig_input)
    elif pub33 is None or not ntl_protocol.ecdsa_verify(pub33, sig_input, sig):
        raise SystemExit("registry vectors: the signature in the file does not verify")
    return ntl_protocol.u16le(from_version) + ntl_protocol.u16le((from_version + 1) & 0xFFFF) \
        + octets + sig


def after_of(change_bytes, platform_pub):
    reg, applied, used, err = ntl_protocol.apply_changes(demo_registry(), platform_pub,
                                                 change_bytes)
    if err or applied != 1 or used != len(change_bytes):
        raise SystemExit("registry vectors: the change does not apply: %r" % err)
    return reg


def block(sigs=None):
    sigs = sigs or {}
    priv = ntl_protocol.private_from_scalar(bytes.fromhex(D_PLATFORM))
    pub33 = bytes.fromhex(PLATFORM_PUB)
    wired_pub = bytes.fromhex(WIRED_PUB)
    battery_pub = bytes.fromhex(BATTERY_PUB)
    before = demo_registry().encode()

    new_record = bytes.fromhex("0102030405060708" "8899aabbccddeeff")
    new_kbc = bytes.fromhex("102132435465768798a9bacbdcedfe0f")

    several = change(priv, 5, [
        ntl_protocol.change_entry(2, ntl_protocol.Entry(101, ntl_protocol.ROLE_WIRED, wired_pub,
                                        new_record, new_kbc)),
        ntl_protocol.change_entry(3, device_id=202),
        ntl_protocol.change_entry(1, ntl_protocol.Entry(404, ntl_protocol.ROLE_BATTERY, battery_pub,
                                        bytes(16))),
        ntl_protocol.change_entry(1, ntl_protocol.Entry(405, ntl_protocol.ROLE_WIRED, wired_pub,
                                        new_record, bytes.fromhex(K_BC))),
    ], sig=sigs.get("REG_SEVERAL_CHANGE"), pub33=pub33)
    several_after = after_of(several, pub33)

    add404 = ntl_protocol.change_entry(1, ntl_protocol.Entry(404, ntl_protocol.ROLE_BATTERY, battery_pub, bytes(16)))
    add405 = ntl_protocol.change_entry(1, ntl_protocol.Entry(405, ntl_protocol.ROLE_WIRED, wired_pub,
                                             new_record, bytes.fromhex(K_BC)))
    rep101 = ntl_protocol.change_entry(2, ntl_protocol.Entry(101, ntl_protocol.ROLE_WIRED, wired_pub,
                                             new_record, new_kbc))
    rm202 = ntl_protocol.change_entry(3, device_id=202)
    # one entry is not possible on the registry of version 5, the rest are:
    # first (device 50 is not in the registry), in the middle (a replace of
    # 300, between 202 and 404) and last (a remove of 999)
    impossible_first = change(priv, 5, [ntl_protocol.change_entry(3, device_id=50),
                                        rep101, add404, add405],
                              sig=sigs.get("REG_IMPOSSIBLE_FIRST"), pub33=pub33)
    impossible_middle = change(priv, 5, [add404, ntl_protocol.change_entry(2, ntl_protocol.Entry(
        300, ntl_protocol.ROLE_BATTERY, battery_pub, bytes(16))), rm202, add405],
                               sig=sigs.get("REG_IMPOSSIBLE_MIDDLE"), pub33=pub33)
    impossible_last = change(priv, 5, [add404, rm202, add405,
                                       ntl_protocol.change_entry(3, device_id=999)],
                             sig=sigs.get("REG_IMPOSSIBLE_LAST"), pub33=pub33)
    want_ids = [[50, 101, 404, 405], [202, 300, 404, 405], [202, 404, 405, 999]]
    for bad, ids in zip((impossible_first, impossible_middle, impossible_last), want_ids):
        got = [e.device_id for e in ntl_protocol.parse_change_at(bad, 0).entries]
        if got != ids:
            raise SystemExit("registry vectors: entries %r are not %r" % (got, ids))
    for bad in (impossible_first, impossible_middle, impossible_last):
        reg, applied, used, err = ntl_protocol.apply_changes(demo_registry(), pub33, bad)
        if applied != 0 or not err:
            raise SystemExit("registry vectors: the impossible case applies")
        if reg.encode() != before:
            raise SystemExit("registry vectors: the impossible case changes the registry")

    # the large change: 300 adds of battery devices 5000 .. 5299
    entries = [ntl_protocol.change_entry(1, ntl_protocol.Entry(5000 + i, ntl_protocol.ROLE_BATTERY,
                                               battery_pub, bytes(16)))
               for i in range(300)]
    large = change(priv, 5, entries, sig=sigs.get("REG_LARGE_SIG"), pub33=pub33)
    if len(large) != 6 + 300 * 55 + 64:
        raise SystemExit("registry vectors: the large change is %d octets" % len(large))
    large_after = after_of(large, pub33)
    digest = hashlib.sha256(large_after.encode()).hexdigest()

    out = [BEGIN]
    out.append("/* Copied from nordic/tests/protocol/gen_registry_vectors.py (the demo")
    out.append(" * platform key of conformance §2.1, test credentials, SEC-14); do")
    out.append(" * not edit by hand. */")
    out.append('#define REG_SEVERAL_CHANGE "%s"' % several.hex())
    out.append('#define REG_SEVERAL_BEFORE "%s"' % before.hex())
    out.append('#define REG_SEVERAL_AFTER "%s"' % several_after.encode().hex())
    out.append('#define REG_IMPOSSIBLE_FIRST "%s"' % impossible_first.hex())
    out.append('#define REG_IMPOSSIBLE_MIDDLE "%s"' % impossible_middle.hex())
    out.append('#define REG_IMPOSSIBLE_LAST "%s"' % impossible_last.hex())
    out.append('#define REG_LARGE_SIG "%s"' % large[-64:].hex())
    out.append('#define REG_LARGE_AFTER_SHA256 "%s"' % digest)
    out.append(END)
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--c", default=str(DEFAULT_C))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    doc = block()
    src = pathlib.Path(args.c).read_text()
    if BEGIN not in src or END not in src:
        print("markers not found in %s" % args.c, file=sys.stderr)
        return 2
    a = src.index(BEGIN)
    b = src.index(END) + len(END)
    if args.check:
        import re

        got = dict(re.findall(r'#define (REG_[A-Z0-9_]+) "([0-9a-f]*)"', src[a:b]))
        sigs = {}
        for name in ("REG_SEVERAL_CHANGE", "REG_IMPOSSIBLE_FIRST",
                     "REG_IMPOSSIBLE_MIDDLE", "REG_IMPOSSIBLE_LAST"):
            sigs[name] = bytes.fromhex(got[name][-128:]) if name in got else None
        sigs["REG_LARGE_SIG"] = bytes.fromhex(got["REG_LARGE_SIG"])
        doc = block(sigs)
        new = src[:a] + doc.rstrip("\n") + src[b:]
        if new != src:
            print("FAIL: %s differs from the generator" % args.c)
            return 1
        print("ok: %s equals the registry vectors" % args.c)
        return 0
    new = src[:a] + doc.rstrip("\n") + src[b:]
    pathlib.Path(args.c).write_text(new)
    print("wrote the registry vectors into %s" % args.c)
    return 0


if __name__ == "__main__":
    sys.exit(main())
