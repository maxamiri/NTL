#!/usr/bin/env python3
"""Copy the vectors V1 ... V7 of spec/scripts/ntl-vectors.json into conformance.md.

The block between the markers

    <!-- V-BEGIN -->
    <!-- V-END -->

of conformance.md is generated from the JSON file and nothing in it is typed by hand.

    python3 spec/scripts/copy_vectors.py            # rewrite the block
    python3 spec/scripts/copy_vectors.py --check    # exit 1 if the block is not the copy
"""
import argparse
import json
import os
import sys

import ntl_vectors as ntl

HERE = os.path.dirname(os.path.abspath(__file__))
CONFORMANCE = os.path.normpath(os.path.join(HERE, "..", "conformance.md"))
BEGIN = "<!-- V-BEGIN -->"
END = "<!-- V-END -->"

FIELDS = ["broadcast", "nonceCodeInput", "nonceMessage", "W", "B", "registryVersion",
          "pushPayload", "dataAad", "data", "messageNumber", "ackAad", "ack",
          "N", "fetchedAad", "fetchedMessage", "ack8Aad", "ack8"]


def block(doc) -> str:
    out = []
    out.append("Keys of the demo pair 101 / 202 (P-256 ECDH of the two demo private keys; HKDF-SHA-256")
    out.append("with the two info strings of §2.2, REQ-C-3):")
    out.append("")
    out.append("```")
    d = doc["demo"]
    k = doc["keys"]
    out.append(f"wiredId    {d['wiredId']}        batteryId  {d['batteryId']}")
    out.append(f"platform   {d['platformPublicKey']}")
    out.append(f"Z          {k['Z']}")
    out.append(f"PRK        {k['PRK']}")
    out.append(f"K_BW       {k['K_BW']}")
    out.append(f"K_WB       {k['K_WB']}")
    out.append(f"K_bc       {k['K_bc']}")
    out.append("```")
    for name in sorted(doc["vectors"]):
        v = doc["vectors"][name]
        out.append("")
        out.append(f"**{name}** — {v['name']}")
        out.append("")
        out.append("```")
        for f in FIELDS:
            if f not in v or v[f] == "":
                continue
            val = v[f]
            if f == "registryVersion":
                val = f"{val} (0x{val:04x})"
            out.append(f"{f:<16}{val}")
        if "pieces" in v:
            for i, p in enumerate(v["pieces"]):
                out.append(f"piece {i} ({len(p) // 2:<3}) {p}")
        if "changes" in v:
            for i, c in enumerate(v["changes"]):
                n_entries = len(c["entries"])
                out.append(f"change {i} from {c['from']} to {c['to']} ({n_entries} "
                           f"{'entry' if n_entries == 1 else 'entries'})")
                for j, e in enumerate(c["entries"]):
                    role = ", " + e["role"] if "role" in e else ""
                    out.append(f"  entry {j} {e['operation']} device {e['deviceId']}{role}")
                out.append(f"  signed   {c['signed']}")
                out.append(f"  sigInput {c['sigInput']}")
                out.append(f"  signature {c['signature']}")
        if "registryBefore" in v:
            out.append(f"registryBefore ({len(v['registryBefore']) // 2}) {v['registryBefore']}")
        if "registryAfter" in v:
            out.append(f"registryAfter  ({len(v['registryAfter']) // 2}) {v['registryAfter']}")
        out.append("```")
    out.append("")
    out.append("Every string is octets in transmission order. The layout table of §3 (the")
    out.append("seven rows) is in the block L-BEGIN / L-END below; `spec/scripts/ntl_vectors.py --check`")
    out.append("verifies that block against that table and rebuilds every field above from the")
    out.append("octets of §2 and §3.")
    return "\n".join(out)


def replaced(text: str, doc) -> str:
    if BEGIN not in text or END not in text:
        raise SystemExit("conformance.md has no V-BEGIN / V-END markers")
    head, rest = text.split(BEGIN, 1)
    _, tail = rest.split(END, 1)
    return head + BEGIN + "\n" + block(doc) + "\n" + END + tail


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    doc = json.load(open(ntl.JSON_PATH))
    with open(CONFORMANCE) as f:
        text = f.read()
    new = replaced(text, doc)
    if args.check:
        if new == text:
            print("V block of conformance.md: equal to the JSON file")
            return 0
        print("V block of conformance.md DIFFERS from the JSON file")
        return 1
    with open(CONFORMANCE, "w") as f:
        f.write(new)
    print("V block of conformance.md rewritten from", ntl.JSON_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
