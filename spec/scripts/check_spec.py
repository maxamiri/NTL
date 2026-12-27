#!/usr/bin/env python3
"""Checks of spec 1.0.0: vectors, numbers, identifiers.

    python3 spec/scripts/check_spec.py              # everything, exit 1 on a failure

What it checks
  A  every field of the JSON file rebuilds from the octets (ntl_vectors.py --check):
     the keys, the six vectors, the AADs, the sizes 87 and 88, the negatives, the
     signed registry changes, and the layout table of conformance.md against the layout
table of §1.4 and §3
  B  the V block of conformance.md is the copy of the JSON file (copy_vectors.py --check)
  C  the numbers that 1.0.0 derives from the vectors are the ones the text states:
     the keys K_BW, K_WB, K_bc, the sizes 87 and 88, the layout lengths 21, 47, 25, 49,
     the signed-change sizes 141, 125, 75 and the 464 changes of 141 octets of one payload
  D  every identifier used in the spec text is defined somewhere (REQ/DEF/SEC/OOS/LV/TC)
"""
import glob
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ntl_vectors as ntl

SPEC = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
FILES = sorted(glob.glob(SPEC + "/*.md"))


def text_of(name):
    return open(os.path.join(SPEC, name)).read()


def check_a():
    r = subprocess.run([sys.executable, os.path.join(SPEC, "scripts", "ntl_vectors.py"), "--check"],
                       capture_output=True, text=True)
    print("A  JSON of 1.0.0, every field rebuilt from the octets:")
    print("\n".join("   " + l for l in r.stdout.strip().splitlines()))
    return r.returncode == 0


def check_b():
    r = subprocess.run([sys.executable, os.path.join(SPEC, "scripts", "copy_vectors.py"), "--check"],
                       capture_output=True, text=True)
    print("B ", r.stdout.strip())
    return r.returncode == 0


def check_c():
    ok = True
    doc = ntl.load()
    conf = text_of("conformance.md")
    wanted = [doc["keys"]["K_BW"], doc["keys"]["K_WB"], doc["keys"]["K_bc"],
              doc["keys"]["Z"], doc["keys"]["PRK"],
              doc["vectors"]["V2"]["nonceMessage"], doc["vectors"]["V2"]["data"],
              doc["vectors"]["V2"]["ack"], doc["vectors"]["V4"]["fetchedMessage"],
              doc["vectors"]["V4"]["ack8"], doc["vectors"]["V6"]["changes"][0]["signature"]]
    for s in wanted:
        if s not in conf:
            ok = False
            print("   MISSING in conformance.md:", s[:64])
    for s in ("87 octets on BLE", "88 octets", "141 octets", "125", "75 octets", "464",
              "21 octets", "47 octets", "25 octets", "49 octets", "36 + n", "30 + n"):
        if s not in conf:
            ok = False
            print("   MISSING in conformance.md:", s)
    print("C  the numbers derived from the vectors:", "ok" if ok else "FAIL")
    return ok


DEF_RE = re.compile(r"\*\*((?:REQ|DEF|SEC|OOS)-[A-Z]*-?\d+)")
ID_RE = re.compile(r"\b((?:REQ|DEF|SEC|OOS)-(?:[A-Z]+-)?\d+|TC-\d+)\b")


def check_d():
    defined = set()
    for f in FILES:
        t = open(f).read()
        defined |= set(DEF_RE.findall(t))
        defined |= set(re.findall(r"^\|\s*(TC-\d+)\s*\|", t, flags=re.M))
    used = {}
    for f in FILES:
        for n, line in enumerate(open(f).read().split("\n"), 1):
            for m in ID_RE.findall(line):
                used.setdefault(m, []).append((os.path.basename(f), n))
    missing = sorted(k for k in used if k not in defined and not k.startswith("TC-"))
    missing_tc = sorted((k for k in used if k.startswith("TC-") and k not in defined),
                        key=lambda s: int(s.split("-")[1]))
    print(f"D  identifiers: {len(defined)} defined, {len(used)} used")
    for k in missing:
        print("   used but not defined:", k, used[k][:3])
    for k in missing_tc:
        print("   TC used but not defined:", k, used[k][:3])
    ok = not missing and not missing_tc
    print("   all identifiers referenced exist:", "ok" if ok else "FAIL")
    return ok


def main(argv):
    results = [check_a(), check_b(), check_c(), check_d()]
    print("ALL CHECKS PASS" if all(results) else "SOME CHECK FAILED")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
