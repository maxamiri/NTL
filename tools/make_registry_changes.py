#!/usr/bin/env python3
"""Maker of signed registry changes for the NTL 1.0.0 test devices (item 2).

Signs registry changes with the platform key of the demo pair of the 1.0.0
vectors (spec/scripts/ntl-vectors.json, test credentials, SEC-14) and writes
the good ones and the deliberately wrong ones the test round asks for:

    good:        two changes of one entry each, in order (add battery 303, add
                 wired 102 by default; other device IDs on request), from the
                 registry version n; and good-several-devices: one change that
                 holds three entries in one version (add a battery device, add
                 a wired device, remove one);
    wrong:       wrong signature; one change skipped (the list starts at n+1);
                 order changed (the second change first); the same change
                 repeated; to version not from + 1; replace of an absent
                 device; add of a device already present; and of the change with
                 several entries: one impossible operation among possible ones,
                 the entries out of order, and a wrong count.

Each signed change is u16le(from) || u16le(to) || u16le(k) || entry(1) || ...
|| entry(k) || signature, each entry u8(operation) || body in ascending
device-ID order, with signature = ECDSA P-256 / SHA-256 over "NTL-v1 registry"
|| u16le(from) || u16le(to) || u16le(k) || entry(1) || ... || entry(k) (DEF-R-5,
REQ-C-13, REQ-R-16).  A battery device applies such a list only one step at a
time from its own version, all or nothing for each change (REQ-R-17).

Use (paths relative to tools/):

    python3 make_registry_changes.py --list            # the names of the lists
    python3 make_registry_changes.py --show good       # hex of one list
    python3 make_registry_changes.py --check           # self-check, no files
    python3 make_registry_changes.py --out /tmp/chg    # one .hex file per list

The hex of a list is what the wired bench command takes ("a list of signed
changes, hex, in lines").
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import ntl_protocol  # noqa: E402
from ntl_protocol import (Entry, Registry, ROLE_BATTERY, ROLE_WIRED, apply_changes,  # noqa: E402
                  change_body, change_entry, change_sig_input, ecdsa_sign, ecdsa_verify,
                  parse_change_list, signed_change_bytes, u16le, u32be)

# The devices the two good changes add by default (conformance.md V6, TC-87).
ADDED_BATTERY_ID = 303
ADDED_WIRED_ID = 102
ADDED_WIRED_RECORD = bytes.fromhex("d1e2f3a4b5c69788" + "0011223344556677")


def flip_bit(data: bytes, bit_index: int = 0) -> bytes:
    i = bit_index // 8
    out = bytearray(data)
    out[i] ^= 1 << (bit_index % 8)
    return bytes(out)


def two_changes(platform_priv, d: ntl_protocol.Demo, from_version: int,
                battery_id: int = ADDED_BATTERY_ID,
                wired_id: int = ADDED_WIRED_ID) -> tuple[bytes, bytes]:
    """The two good signed changes: add a battery device (n -> n+1), add a wired device
    (n+1 -> n+2).  The defaults are the devices of conformance.md V6 (battery 303, wired 102);
    a caller whose registry already holds them passes other IDs (the device the change adds
    must not be in the registry: REQ-R-17 step 3)."""
    ch1 = signed_change_bytes(
        platform_priv, from_version,
        [change_entry(1, Entry(battery_id, ROLE_BATTERY, d.battery_pub, bytes(16)))])
    ch2 = signed_change_bytes(
        platform_priv, from_version + 1,
        [change_entry(1, Entry(wired_id, ROLE_WIRED, d.wired_pub, ADDED_WIRED_RECORD,
                               d.k_bc))])
    return ch1, ch2


def several_devices_change(platform_priv, d: ntl_protocol.Demo, from_version: int,
                           battery_id: int = ADDED_BATTERY_ID,
                           wired_id: int = ADDED_WIRED_ID,
                           gone_id: int = None) -> bytes:
    """One good signed change that holds several devices in one version: add a battery
    device, add a wired device, remove one, the three entries in ascending device-ID order.

    `gone_id` is a device the registry at from_version holds (default: the demo battery device
    202).  REQ-R-17: every entry is checked on the registry of version n before anything is
    applied."""
    gone = d.battery_id if gone_id is None else gone_id
    entries = [
        change_entry(1, Entry(battery_id, ROLE_BATTERY, d.battery_pub, bytes(16))),
        change_entry(1, Entry(wired_id, ROLE_WIRED, d.wired_pub, ADDED_WIRED_RECORD, d.k_bc)),
        change_entry(3, device_id=gone),
    ]
    entries.sort(key=lambda e: e.device_id)                 # strictly ascending (REQ-R-15)
    return signed_change_bytes(platform_priv, from_version, entries)


def wrong_count(platform_priv, from_version: int, entries, count: int) -> bytes:
    """A change whose count octet names another number of entries than the octets hold, signed
    correctly (the count rule of REQ-R-15 must stop it, not the signature)."""
    change = u16le(count) + b"".join(e.raw for e in entries)
    sig = ecdsa_sign(platform_priv, change_sig_input(from_version, change))
    return u16le(from_version) + u16le(from_version + 1) + change + sig


def change_remove_signed(platform_priv, d: ntl_protocol.Demo, from_version: int, device_id: int) -> bytes:
    """A signed remove of one device (for a replace/remove pair of tests)."""
    return signed_change_bytes(platform_priv, from_version, [change_entry(3, device_id=device_id)])


def change_replace_signed(platform_priv, d: ntl_protocol.Demo, from_version: int, device_id: int) -> bytes:
    """A signed replace of a battery entry with a new binding record (zero) and key."""
    return signed_change_bytes(
        platform_priv, from_version,
        [change_entry(2, Entry(device_id, ROLE_BATTERY, d.battery_pub, bytes(16)))])


def with_bad_signature(signed: bytes) -> bytes:
    """One bit flipped in the signature (the last 64 octets)."""
    return signed[:-64] + flip_bit(signed[-64:], 0)


def with_wrong_to_version(platform_priv, from_version: int, entries, to_offset: int = 2) -> bytes:
    """A change whose to-version is not from + 1, signed correctly (the version rule must stop it)."""
    change = ntl_protocol.change_octets(entries)
    to_version = (from_version + to_offset) & 0xFFFF
    sig_input = (ntl_protocol.REGISTRY_SIGN_LABEL + u16le(from_version) + u16le(to_version) + change)
    sig = ecdsa_sign(platform_priv, sig_input)
    return u16le(from_version) + u16le(to_version) + change + sig


def build_lists(demo: ntl_protocol.Demo, from_version: int = 5, battery_id: int | None = None,
                wired_id: int | None = None, gone_id: int | None = None) -> dict[str, bytes]:
    """All the lists, good and wrong, for a device whose registry is at from_version.

    `battery_id` / `wired_id`: the two devices the good changes add (default 303 and 102,
    the devices of conformance.md V6).  A device whose registry already holds them needs
    other IDs (REQ-R-17 step 3: an add of a device already present stops the list).
    `gone_id`: the device the list good-several-devices removes (default: the demo battery
    device); it must be a device the registry at from_version holds.
    """
    p = demo.d_platform
    battery_id = ADDED_BATTERY_ID if battery_id is None else battery_id
    wired_id = ADDED_WIRED_ID if wired_id is None else wired_id
    gone = demo.battery_id if gone_id is None else gone_id
    ch1, ch2 = two_changes(p, demo, from_version, battery_id, wired_id)
    lists = {
        "good": ch1 + ch2,
        "wrong-signature": with_bad_signature(ch1) + ch2,
        "wrong-signature-second": ch1 + with_bad_signature(ch2),
        "wrong-skipped": ch2,                      # the first change is left out
        "wrong-order": ch2 + ch1,                  # the second change first
        "wrong-repeated": ch1 + ch1,               # the same change twice
    }
    # to version not from + 1 (signed with the wrong to version)
    add_one = change_entry(1, Entry(battery_id, ROLE_BATTERY, demo.battery_pub, bytes(16)))
    lists["wrong-to-version"] = with_wrong_to_version(p, from_version, [add_one], 2)
    # operations that are not possible: add of an existing device, replace of an absent one
    lists["wrong-add-existing"] = signed_change_bytes(
        p, from_version,
        [change_entry(1, Entry(demo.battery_id, ROLE_BATTERY, demo.battery_pub, bytes(16)))])
    lists["wrong-replace-absent"] = signed_change_bytes(
        p, from_version,
        [change_entry(2, Entry(999999, ROLE_BATTERY, demo.battery_pub, bytes(16)))])
    # a single signed remove of the added battery device (n+1 -> n+2, after the good add)
    lists["good-add-then-remove"] = ch1 + change_remove_signed(p, demo, from_version + 1,
                                                               battery_id)
    # a replace: the good add of the battery device, then a replace of it (new key: the point)
    lists["good-add-then-replace"] = ch1 + change_replace_signed(p, demo, from_version + 1,
                                                                 battery_id)
    # one signed change that holds several devices in one version
    lists["good-several-devices"] = several_devices_change(p, demo, from_version, battery_id,
                                                           wired_id, gone)
    several = [
        change_entry(1, Entry(battery_id, ROLE_BATTERY, demo.battery_pub, bytes(16))),
        change_entry(1, Entry(wired_id, ROLE_WIRED, demo.wired_pub, ADDED_WIRED_RECORD,
                              demo.k_bc)),
        change_entry(3, device_id=gone),
    ]
    several.sort(key=lambda e: e.device_id)
    # one entry impossible among entries that are possible: a replace of an absent device
    absent = wired_id + 1
    impossible = [e for e in several if e.operation != 3]
    impossible.append(change_entry(2, Entry(absent, ROLE_BATTERY, demo.battery_pub, bytes(16))))
    impossible.sort(key=lambda e: e.device_id)
    lists["wrong-several-one-impossible"] = signed_change_bytes(p, from_version, impossible)
    # the same entries, not in ascending device-ID order (the last two swapped)
    swapped = several[:-2] + [several[-1], several[-2]]
    lists["wrong-several-order"] = signed_change_bytes(p, from_version, swapped)
    # the count octet names 2 entries while the change holds the 3
    lists["wrong-several-count"] = wrong_count(p, from_version, several, 2)
    return lists


#: how each wrong list is expected to behave on a registry at from_version (REQ-R-17)
EXPECTED = {
    "good": ("ok", 2, ""),
    "wrong-signature": ("stop", 0, "signature"),
    "wrong-signature-second": ("stop", 1, "signature"),
    "wrong-skipped": ("stop", 0, "from version"),
    "wrong-order": ("stop", 0, "from version"),
    "wrong-repeated": ("stop", 1, "from version"),
    "wrong-to-version": ("stop", 0, "to version"),
    "wrong-add-existing": ("stop", 0, "operation"),
    "wrong-replace-absent": ("stop", 0, "operation"),
    "good-add-then-remove": ("ok", 2, ""),
    "good-add-then-replace": ("ok", 2, ""),
    "good-several-devices": ("ok", 1, ""),
    "wrong-several-one-impossible": ("stop", 0, "operation"),
    "wrong-several-order": ("stop", 0, "ascending"),
    "wrong-several-count": ("stop", 0, ""),
}


#: the lists whose octets are not a list of changes on purpose (a wrong count): they must be
#: refused, and parse_change_list cannot split them
NO_PARSE = {"wrong-several-count"}


def check(demo: ntl_protocol.Demo, from_version: int = 5) -> tuple[bool, list[str]]:
    """Self-check: every good list applies, every wrong list stops as EXPECTED says."""
    lines = []
    ok = True
    for name, data in build_lists(demo, from_version).items():
        reg, applied, consumed, err = apply_changes(demo.registry(from_version), demo.platform_pub,
                                                    data)
        want = EXPECTED[name]
        good = (applied == want[1]) and (want[2] in err)
        if name.startswith("good"):
            good = good and err == "" and reg.version == from_version + want[1]
        lines.append("%s %-24s applied=%d version=%d %s" % (
            "ok  " if good else "FAIL", name, applied, reg.version, err or "applied"))
        if not good:
            ok = False
        if name in NO_PARSE:
            lines.append("     (not parsed as a list of changes: the count octet is wrong)")
            continue
        # every change of the list is self-delimiting and parses
        try:
            chs = parse_change_list(data)
            good_parse = len(chs) >= 1 and b"".join(c.raw for c in chs) == data
        except ntl_protocol.ChangeError as exc:
            good_parse = False
            lines.append("     parse: %s" % exc)
        if not good_parse:
            lines.append("FAIL %s does not parse as a list of changes" % name)
            ok = False
    return ok, lines


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--vectors", default=ntl_protocol.VECTORS_PATH)
    ap.add_argument("--from-version", type=int, default=5)
    ap.add_argument("--list", action="store_true", help="the names of the lists")
    ap.add_argument("--show", metavar="NAME", help="the hex of one list")
    ap.add_argument("--check", action="store_true", help="self-check, no files")
    ap.add_argument("--out", metavar="DIR", help="write one .hex file per list")
    args = ap.parse_args(argv)
    demo = ntl_protocol.demo(args.vectors)
    lists = build_lists(demo, args.from_version)
    if args.list:
        for name in lists:
            print(name)
        return 0
    if args.show:
        if args.show not in lists:
            print("no list %r; names: %s" % (args.show, ", ".join(lists)), file=sys.stderr)
            return 1
        print(lists[args.show].hex())
        return 0
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        for name, data in lists.items():
            with open(os.path.join(args.out, name + ".hex"), "w") as fh:
                fh.write(data.hex() + "\n")
            print("wrote", os.path.join(args.out, name + ".hex"), len(data), "octets")
        return 0
    ok, lines = check(demo, args.from_version)
    print("\n".join(lines))
    print("changes self-check:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
