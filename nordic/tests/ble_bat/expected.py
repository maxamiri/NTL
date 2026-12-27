#!/usr/bin/env python3
"""The expected octets of spec 1.0.0 for the BLE host tests of this folder,
rebuilt from spec/scripts/ntl-vectors.json and conformance.md §3.

    python3 expected.py            # print the constants
    python3 expected.py --check    # check the hex strings of the *.c here

This script uses only the JSON file and python's standard library: it does not
use the C core under test.
"""
import json
import os
import re
import struct
import sys

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "../../../spec/scripts/ntl-vectors.json")
HERE = os.path.dirname(os.path.abspath(__file__))


def load():
    with open(VECTORS) as f:
        return json.load(f)


def demo_registry(doc):
    """conformance.md §3: device 101 wired (the gattServiceUUID of the test,
    broadcastKey K_bc), device 202 battery (16 zero octets), version 5."""
    d = doc["demo"]
    k = doc["keys"]
    head = b"NTLR" + bytes([2, 0]) + struct.pack(">HH", 5, 2)
    wired = (struct.pack(">I", 101) + bytes([0]) +
             bytes.fromhex(d["wiredPublicKey"]) +
             bytes.fromhex("1234567812345678123456789abcdef0") +
             bytes.fromhex(k["K_bc"]))
    battery = (struct.pack(">I", 202) + bytes([1]) +
               bytes.fromhex(d["batteryPublicKey"]) + bytes(16))
    return (head + wired + battery).hex()


def constants(doc):
    v2 = doc["vectors"]["V2"]
    v4 = doc["vectors"]["V4"]
    allc = {
        "H_REG": demo_registry(doc),
        "H_BCAST": v2["broadcast"],
        "H_PAYLOAD": v2["pushPayload"],
        "H_W": v2["W"],
        "H_B": v2["B"],
        "H_FETCHED": v4["fetchedPayload"],
        "H_PAYLOAD7": v2["pushPayload"],
    }
    # the hex strings of each folder's C sources
    want = {
        "ble_bat": ["H_REG", "H_BCAST", "H_PAYLOAD", "H_W"],
        "ble_wired": ["H_REG", "H_PAYLOAD", "H_B", "H_FETCHED"],
        "ble_trace": ["H_REG", "H_BCAST", "H_W", "H_PAYLOAD7"],
    }
    folder = os.path.basename(HERE)
    return {k: allc[k] for k in want.get(folder, list(allc))}


def collapse(text):
    """adjacent C string literals -> one string"""
    return re.sub(r'"\s*\n\s*"', "", text)


def main():
    doc = load()
    const = constants(doc)
    if "--check" not in sys.argv:
        for name, value in const.items():
            print("%s = %s" % (name, value))
        return 0
    text = ""
    for fn in sorted(os.listdir(HERE)):
        if fn.endswith(".c"):
            with open(os.path.join(HERE, fn)) as f:
                text += f.read() + "\n"
    text = collapse(text)
    ok = True
    for name, value in const.items():
        if value.lower() not in text.lower():
            print("MISSING: %s (%s) is not in the C sources here" %
                  (name, value))
            ok = False
    # the sizes the tests check against (DEF-7): the JSON file's own table
    sizes = doc["sizes"]
    for key, value in (("broadcast", 24), ("nonceMessage", 21), ("ack", 18),
                       ("ack8", 16), ("data", "36 + n"),
                       ("fetchedData", "30 + n")):
        if sizes.get(key) != value:
            print("SIZE: %s is %r, not %r" % (key, sizes.get(key), value))
            ok = False
    if ok:
        print("ok: %s: the hex strings %s and the sizes are those of "
              "spec/scripts/ntl-vectors.json (demo registry 134 octets)" %
              (os.path.basename(HERE), ", ".join(const)))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
