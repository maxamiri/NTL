#!/usr/bin/env python3
"""Generate the NTL 1.0.0 conformance data block of
core/ntl/ntl_vectors.c from spec/scripts/ntl-vectors.json.

    python3 nordic/tests/protocol/gen_ntl_vectors.py [--json PATH] [--c FILE] [--check]

The JSON is the specification's own file, produced by ntl_vectors.py
(independent of any NTL code). The script rewrites the block between the two
markers of ntl_vectors.c and nothing else. --check compares and exits 1 when
the file differs from the JSON.
"""
import argparse
import json
import pathlib
import sys

BEGIN = "/* ==== BEGIN generated from spec/scripts/ntl-vectors.json ==== */"
END = "/* ==== END generated ================================================ */"

HEAD = pathlib.Path(__file__).resolve().parents[3]  # .../code/NTL
DEFAULT_JSON = HEAD / "spec/scripts/ntl-vectors.json"
DEFAULT_C = HEAD / "core/ntl/ntl_vectors.c"


def esc(s):
    return s if s else ""


def block(doc):
    demo = doc["demo"]
    keys = doc["keys"]
    out = []
    out.append(BEGIN)
    out.append("/* Copied from spec/scripts/ntl-vectors.json by")
    out.append(" * nordic/tests/protocol/gen_ntl_vectors.py; do not edit by hand. */")
    out.append('#define V_SPEC "%s"' % doc["spec"])
    out.append('#define V_PROTOCOL_VERSION "%s"' % doc["protocolVersion"])
    out.append("#define V_WIRED_ID %du" % demo["wiredId"])
    out.append("#define V_BATTERY_ID %du" % demo["batteryId"])
    out.append("#define V_TIME %du" % demo["time"])
    out.append("#define V_LATITUDE_E4 (%d)" % demo["latitudeE4"])
    out.append("#define V_LONGITUDE_E4 (%d)" % demo["longitudeE4"])
    out.append('#define V_WIRED_EXT "%s"' % demo["wiredExt"])
    out.append('#define V_BATTERY_EXT "%s"' % demo["batteryExt"])
    out.append("#define V_PAN_ID 0x%s" % demo["panId"])
    out.append('#define V_PLATFORM_PUB "%s"' % demo["platformPublicKey"])
    out.append('#define V_WIRED_PUB "%s"' % demo["wiredPublicKey"])
    out.append('#define V_BATTERY_PUB "%s"' % demo["batteryPublicKey"])
    out.append('#define V_D_WIRED "%s"' % keys["d_wired"])
    out.append('#define V_D_BATTERY "%s"' % keys["d_battery"])
    out.append('#define V_D_PLATFORM "%s"' % keys["d_platform"])
    out.append('#define V_Z "%s"' % keys["Z"])
    out.append('#define V_PRK "%s"' % keys["PRK"])
    out.append('#define V_K_BW "%s"' % keys["K_BW"])
    out.append('#define V_K_WB "%s"' % keys["K_WB"])
    out.append('#define V_K_BC "%s"' % keys["K_bc"])
    out.append("")
    out.append("typedef struct {")
    out.append("\tconst char *signed_change;")
    out.append("\tconst char *sig_input;")
    out.append("\tconst char *signature;")
    out.append("\tuint16_t from;")
    out.append("\tuint16_t to;")
    out.append("\tuint16_t count; /* k: the entries of the change (DEF-R-5) */")
    out.append("} v_change_t;")
    out.append("")
    out.append("typedef struct {")
    out.append("\tconst char *name;")
    out.append("\tconst char *broadcast;")
    out.append("\tconst char *w;")
    out.append("\tconst char *nonce_message;")
    out.append("\tconst char *nonce_code_input;")
    out.append("\tconst char *b;")
    out.append("\tuint16_t registry_version;")
    out.append("\tconst char *push_payload;")
    out.append("\tconst char *data_aad;")
    out.append("\tconst char *data;")
    out.append("\tuint16_t message_number;")
    out.append("\tconst char *fetched_payload;")
    out.append("\tconst char *ack_aad;")
    out.append("\tconst char *ack;")
    out.append("\tconst char *n;")
    out.append("\tconst char *fetched_aad;")
    out.append("\tconst char *fetched_message;")
    out.append("\tconst char *ack8_aad;")
    out.append("\tconst char *ack8;")
    out.append("\tconst char *h;          /* V4: H, 12 octets (DEF-M-10, REQ-N-17) */")
    out.append("\tconst char *held_aad;   /* V4: 19 octets (REQ-C-7) */")
    out.append("\tconst char *held;       /* V4: 28 octets, the ACK without a download */")
    out.append("\tsize_t piece_size;")
    out.append("\tconst char *pieces[8];")
    out.append("\tsize_t change_count;")
    out.append("\tv_change_t changes[4];")
    out.append("\tconst char *registry_before; /* V6, V7: the registry file */")
    out.append("\tconst char *registry_after;")
    out.append("} v_case_t;")
    out.append("")
    out.append("static const v_case_t v_cases[] = {")
    for c in doc["vectors"].values():
        pieces = c.get("pieces", [])
        changes = c.get("changes", [])
        out.append("\t{")
        out.append('\t\t"%s",' % c["name"])
        for key in ("broadcast", "W", "nonceMessage", "nonceCodeInput", "B"):
            out.append('\t\t"%s",' % c[key])
        out.append("\t\t%du," % c["registryVersion"])
        out.append('\t\t"%s",' % c.get("pushPayload", ""))
        out.append('\t\t"%s",' % c["dataAad"])
        out.append('\t\t"%s",' % c["data"])
        out.append("\t\t%du," % c["messageNumber"])
        out.append('\t\t"%s",' % c.get("fetchedPayload", ""))
        out.append('\t\t"%s",' % c["ackAad"])
        out.append('\t\t"%s",' % c["ack"])
        out.append('\t\t"%s",' % c.get("N", ""))
        out.append('\t\t"%s",' % c.get("fetchedAad", ""))
        out.append('\t\t"%s",' % c.get("fetchedMessage", ""))
        out.append('\t\t"%s",' % c.get("ack8Aad", ""))
        out.append('\t\t"%s",' % c.get("ack8", ""))
        out.append('\t\t"%s",' % c.get("H", ""))
        out.append('\t\t"%s",' % c.get("heldAad", ""))
        out.append('\t\t"%s",' % c.get("held", ""))
        out.append("\t\t%du," % c.get("pieceSize", 0))
        out.append("\t\t{")
        for i in range(8):
            p = pieces[i] if i < len(pieces) else ""
            out.append('\t\t\t"%s",' % p)
        out.append("\t\t},")
        out.append("\t\t%du," % len(changes))
        out.append("\t\t{")
        for i in range(4):
            if i < len(changes):
                ch = changes[i]
                out.append('\t\t\t{ "%s", "%s", "%s", %du, %du, %du },'
                           % (ch["signed"], ch["sigInput"], ch["signature"],
                              ch["from"], ch["to"], ch["count"]))
            else:
                out.append('\t\t\t{ "", "", "", 0, 0, 0 },')
        out.append("\t\t},")
        out.append('\t\t"%s",' % c.get("registryBefore", ""))
        out.append('\t\t"%s",' % c.get("registryAfter", ""))
        out.append("\t},")
    out.append("};")
    out.append("#define V_CASE_COUNT (sizeof(v_cases) / sizeof(v_cases[0]))")
    out.append("")
    out.append("typedef struct {")
    out.append("\tconst char *case_name;")
    out.append("\tconst char *message;")
    out.append("\tconst char *field;")
    out.append("\tconst char *changed;")
    out.append("\tconst char *check;")
    out.append("} v_neg_t;")
    out.append("")
    out.append("static const v_neg_t v_negatives[] = {")
    for n in doc["negatives"]:
        out.append('\t{ "%s", "%s", "%s", "%s", "%s" },'
                   % (n["case"], n["message"], n["field"], n["changed"],
                      n["check"]))
    out.append("};")
    out.append("#define V_NEG_COUNT (sizeof(v_negatives) / sizeof(v_negatives[0]))")
    out.append("")
    out.append("/* The negative cases of V7 (TC-108): each breaks one rule of DEF-R-5 /")
    out.append(" * REQ-R-15 .. REQ-R-17 and is signed correctly except the first. */")
    out.append("typedef struct {")
    out.append("\tconst char *case_name;")
    out.append("\tconst char *rule;")
    out.append("\tconst char *signed_change;")
    out.append("\tconst char *sig_input;")
    out.append("\tconst char *signature;")
    out.append("\tint signature_verifies;")
    out.append("} v_neg7_t;")
    out.append("")
    out.append("static const v_neg7_t v_neg7[] = {")
    for n in doc.get("negativesV7", []):
        out.append('\t{ "%s", "%s", "%s", "%s", "%s", %d },'
                   % (n["case"], n["rule"], n["signed"], n["sigInput"],
                      n["signature"], 1 if n["signatureVerifies"] else 0))
    out.append("};")
    out.append("#define V_NEG7_COUNT (sizeof(v_neg7) / sizeof(v_neg7[0]))")
    out.append(END)
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=str(DEFAULT_JSON))
    ap.add_argument("--c", default=str(DEFAULT_C))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    doc = json.loads(pathlib.Path(args.json).read_text())
    src = pathlib.Path(args.c).read_text()
    if BEGIN not in src or END not in src:
        print("markers not found in %s" % args.c, file=sys.stderr)
        return 2
    a = src.index(BEGIN)
    b = src.index(END) + len(END)
    new = src[:a] + block(doc) + src[b:]
    if args.check:
        if new != src:
            print("FAIL: %s differs from the JSON" % args.c)
            return 1
        print("ok: %s equals the JSON (%d vectors, %d negatives)"
              % (args.c, len(doc["vectors"]), len(doc["negatives"])))
        return 0
    pathlib.Path(args.c).write_text(new)
    print("wrote %d vectors and %d negatives into %s"
          % (len(doc["vectors"]), len(doc["negatives"]), args.c))
    return 0


if __name__ == "__main__":
    sys.exit(main())
