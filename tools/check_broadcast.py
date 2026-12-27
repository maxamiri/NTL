#!/usr/bin/env python3
"""Check one NTL broadcast advertisement (spec messages.md REQ-M-1, REQ-M-2).

Usage:
    check_broadcast.py <hex> [<broadcast-key-hex>]

<hex> is the 31-octet legacy advertising data as btmon shows it
(02 01 06  1b ff ff ff || 24-octet payload) or the 24-octet broadcast payload
alone. The broadcast key defaults to the demo key of TC-13 / TC-21
(00112233445566778899aabbccddeeff); the wired device's key is the
`broadcastKey` of its registry entry.

The CMAC is computed with the `cryptography` module when it is installed and
with `openssl mac ... CMAC` otherwise. Exit code 0 when the MAC8 matches.
"""
import shutil
import struct
import subprocess
import sys

DEMO_KEY = "00112233445566778899aabbccddeeff"
FLAGS_AD = "020106"        # Flags: general discoverable, BR/EDR not supported
MANUF_AD_HEAD = "1bffffff"   # length 0x1B, type 0xFF, company 0xFFFF


def cmac(key_hex, data):
    try:
        from cryptography.hazmat.primitives.ciphers import algorithms
        from cryptography.hazmat.primitives.cmac import CMAC

        c = CMAC(algorithms.AES(bytes.fromhex(key_hex)))
        c.update(data)
        return c.finalize()
    except ImportError:
        if shutil.which("openssl") is None:
            sys.exit("neither the cryptography module nor openssl is available")
        out = subprocess.run(
            ["openssl", "mac", "-macopt", "cipher:AES-128-CBC",
             "-macopt", "hexkey:" + key_hex, "CMAC"],
            input=data, stdout=subprocess.PIPE, check=True)
        return bytes.fromhex(out.stdout.decode().strip())


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    hexstr = sys.argv[1].replace(" ", "").replace(":", "").replace("\n", "")
    key_hex = (sys.argv[2] if len(sys.argv) > 2 else DEMO_KEY).lower()
    data = bytes.fromhex(hexstr)

    if len(data) == 31:
        if data[:3].hex() != FLAGS_AD:
            print("Flags AD is %s, expected %s" % (data[:3].hex(), FLAGS_AD))
            return 1
        if data[3:4] != b"\x1b" or data[4] != 0xFF or data[5:7] != b"\xff\xff":
            print("manufacturer AD header is %s, expected %s"
                  % (data[3:7].hex(), MANUF_AD_HEAD))
            return 1
        print("advertising data: 31 octets; Flags 02 01 06; manufacturer AD "
              "length 0x1B, type 0xFF, company 0xFFFF: OK")
        payload = data[7:]
    elif len(data) == 24:
        payload = data
    else:
        print("expected 31 octets of advertising data or the 24-octet payload, "
              "got %d octets" % len(data))
        return 1

    dev, epoch, lat, lon = struct.unpack("<IIii", payload[:16])
    print("record: device_id=%d epoch=%d latitude_e4=%d longitude_e4=%d"
          % (dev, epoch, lat, lon))
    mac8 = payload[16:24]
    calc = cmac(key_hex, payload[:16])[:8]
    print("MAC8 on the air:   %s" % mac8.hex())
    print("MAC8 of the record: %s" % calc.hex())
    if mac8 == calc:
        print("MAC8: OK (AES-128-CMAC under %s, first 8 octets)" % key_hex)
        return 0
    print("MAC8: MISMATCH")
    return 1


if __name__ == "__main__":
    sys.exit(main())
