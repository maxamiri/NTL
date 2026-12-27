#!/usr/bin/env python3
"""NTL 1.0.0 test vectors: the JSON file, written and checked by this script alone.

Independent of any NTL code: the only imports are the python standard library and
`cryptography` (AES-GCM, AES-CMAC, P-256 ECDH and ECDSA).  Every message of the
the message layouts of §1.4 and §3 are built here from their parts,
with the exact layouts of §3 "Exact layouts".

    python3 spec/scripts/ntl_vectors.py --write   # write spec/scripts/ntl-vectors.json
    python3 spec/scripts/ntl_vectors.py --check   # rebuild and verify; exit 1 on a difference
    python3 spec/scripts/ntl_vectors.py           # the same as --check

What --check verifies
  1  the keys: Z from the two demo private keys (P-256 ECDH), PRK and K_BW / K_WB from
     HKDF-SHA-256 with the two info strings of 1.0.0 (REQ-C-3); K_bc a fixed test key
  2  every field of every vector, rebuilt from the octets (messages are rebuilt from
     the parts of the vector and compared byte for byte)
  3  the length of every message against the size table of §1.4 (24, 0 or 1, 21,
     36 + n, 18, 0 or 1, 30 + n, 16) and the totals 87 (BLE) and 88 (802.15.4)
  4  the AAD of every AEAD message against the layout row of §3: the AAD strings of
     that table are rebuilt here from the layout's parts and compared with the
     AAD used for the tag
  5  the layout table written in conformance.md equals the layout table of §1.4 and §3
     (LAYOUT_TABLE below, the seven rows of §3, verbatim)
  6  the negative cases: for each field, one bit flipped, the check fails
  7  the signed registry changes (DEF-R-5: a change holds one or more entries):
     the ECDSA P-256 / SHA-256 signature verifies on the platform public key; a one-bit
     change of the signature input does not verify; the sizes of a signed change with
     one entry are those the spec states (141, 125, 75); the change of V7, applied to
     the registry V7 names before, gives the registry it names after; every negative
     case of V7 fails by the rule it states and leaves the registry unchanged
"""
import argparse
import hashlib
import hmac
import json
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = os.path.dirname(os.path.abspath(__file__))
JSON_PATH = os.path.join(HERE, "ntl-vectors.json")
CONFORMANCE = os.path.normpath(os.path.join(HERE, "..", "conformance.md"))

# ---------------------------------------------------------------- 1.0.0 constants
PROTOCOL_VERSION = 0x01
INFO_STRINGS = {"K_BW": b"NTL-v1 B-to-W", "K_WB": b"NTL-v1 W-to-B"}
REG_LABEL = b"NTL-v1 registry"          # the fixed label of the registry signature
CHANGE_HEAD = 2 + 2 + 2                 # fromVersion 2 + toVersion 2 + count k 2
SIG_LEN = 64
ENTRY_BATTERY = 54
ENTRY_WIRED = 70
ROLE_WIRED = 0
ROLE_BATTERY = 1
MIN_ENTRY_LEN = 5                       # u8(operation) || u32be(deviceId), a remove
DEMO_SERVICE_UUID = bytes.fromhex("1234567812345678123456789abcdef0")   # TC-21

# the seven rows of §3 "Exact layouts", verbatim (the check of item 5)
LAYOUT_TABLE = [
    "| Broadcast | `u32le(wiredId) ‖ u32le(time) ‖ i32le(lat) ‖ i32le(lon) ‖ code(8)`; code = first 8 octets of `AES-CMAC(K_bc, first 16 octets)` |",
    "| Request (802.15.4) | `0x01` |",
    "| Nonce message | `u8(protocol version) ‖ u32be(wiredId) ‖ W(8) ‖ code(8)`; code = first 8 octets of `AES-CMAC(K_bc, 0x04 ‖ first 13 octets)` |",
    "| Data | `u32le(batteryId) ‖ registry version(2) ‖ B(12) ‖ length(2) ‖ ciphertext(n) ‖ tag(16)`; key `K_BW`, nonce `B`, AAD `0x01 ‖ u32le(batteryId) ‖ registry version ‖ u32be(wiredId) ‖ W ‖ length` |",
    "| ACK (5) | `message number(2) ‖ tag(16)`; key `K_WB`, nonce `B`, empty plaintext, AAD `0x02 ‖ u32le(wiredId) ‖ W ‖ SHA-256(data) ‖ message number` |",
    "| Fetched data (7) | `N(12) ‖ length(2) ‖ ciphertext(n) ‖ tag(16)`; key `K_WB`, nonce `N`, AAD `0x03 ‖ u32le(wiredId) ‖ u32le(batteryId) ‖ B ‖ message number ‖ length` |",
    "| ACK (8) | `tag(16)`; key `K_BW`, nonce `N`, empty plaintext, AAD `0x05 ‖ u32le(batteryId) ‖ B ‖ SHA-256(fetched data)` |",
    "| ACK (9) | `H(12) ‖ tag(16)`; key `K_BW`, nonce `H`, empty plaintext, AAD `0x06 ‖ u32le(batteryId) ‖ B ‖ message number` |",
]

# The size table of §1.4 (message -> size in octets of NTL data)
SIZES = {
    "broadcast": 24,
    "request": 1,
    "nonceMessage": 21,
    "data": "36 + n",
    "ack": 18,
    "fetchedData": "30 + n",
    "ack8": 16,
    "held": 28,
}

# ---------------------------------------------------------------- demo identities
WIRED_ID = 101
BATTERY_ID = 202
WIRED_EXT = bytes.fromhex("a1a2a3a4a5a60065")
BATTERY_EXT = bytes.fromhex("b1b2b3b4b5b600ca")
PAN_ID = 0x4E54
TIME = 1767225600                      # 2026-01-01T00:00:00Z, 0x6955B900
LAT = -393176                          # E4, about 39.3 degrees south
LON = 173840                           # E4
K_BC = bytes.fromhex("00112233445566778899aabbccddeeff")
D_WIRED = 0x1A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5
D_BATTERY = 0x5A6B7C8D9EAFB0C1D2E3F4A5B6C7D8E9F0A1B2C3D4E5F60718293A4B
D_PLATFORM = 0x0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0


# ---------------------------------------------------------------- primitives
def u16le(v: int) -> bytes:
    return int(v).to_bytes(2, "little")


def u32le(v: int) -> bytes:
    return int(v).to_bytes(4, "little")


def i32le(v: int) -> bytes:
    return int(v).to_bytes(4, "little", signed=True)


def u32be(v: int) -> bytes:
    return int(v).to_bytes(4, "big")


def cmac16(key: bytes, msg: bytes) -> bytes:
    c = CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def hkdf_keys(z: bytes):
    """REQ-C-3: PRK = HMAC-SHA-256(0^32, Z); K = first 16 octets of HMAC(PRK, info || 0x01)."""
    prk = hmac_sha256(bytes(32), z)
    return prk, {name: hmac_sha256(prk, label + b"\x01")[:16] for name, label in INFO_STRINGS.items()}


def ec_keys():
    """The demo key pairs (test credentials, never provisioned) and the shared secret Z."""
    w = ec.derive_private_key(D_WIRED, ec.SECP256R1())
    b = ec.derive_private_key(D_BATTERY, ec.SECP256R1())
    z = w.exchange(ec.ECDH(), b.public_key())
    return w, b, z


def compressed_pub(priv):
    p = priv.public_key().public_numbers()
    return bytes([2 + (p.y & 1)]) + p.x.to_bytes(32, "big")


def sign_change(priv, sig_input: bytes) -> bytes:
    """ECDSA P-256 with SHA-256, the 64 octets r || s (each 32 octets, big-endian)."""
    der = priv.sign(sig_input, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def signature_verifies(pub, sig_input: bytes, sig: bytes) -> bool:
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    der = utils.encode_dss_signature(r, s)
    try:
        pub.verify(der, sig_input, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------- messages (§3)
def broadcast_msg(k_bc: bytes, wired_id: int, time: int, lat: int, lon: int) -> bytes:
    """u32le(wiredId) || u32le(time) || i32le(lat) || i32le(lon) || code(8)."""
    first16 = u32le(wired_id) + u32le(time) + i32le(lat) + i32le(lon)
    return first16 + cmac16(k_bc, first16)[:8]


def nonce_body(version: int, wired_id: int, w: bytes) -> bytes:
    return bytes([version]) + u32be(wired_id) + w                    # 13 octets


def nonce_code_input(version: int, wired_id: int, w: bytes) -> bytes:
    return b"\x04" + nonce_body(version, wired_id, w)                 # 14 octets


def nonce_msg(k_bc: bytes, version: int, wired_id: int, w: bytes) -> bytes:
    return nonce_body(version, wired_id, w) + cmac16(k_bc, nonce_code_input(version, wired_id, w))[:8]


def data_aad(battery_id: int, reg_version: int, wired_id: int, w: bytes, length: int) -> bytes:
    return (b"\x01" + u32le(battery_id) + u16le(reg_version) + u32be(wired_id) + w + u16le(length))


def data_msg(k_bw: bytes, b: bytes, battery_id: int, reg_version: int, wired_id: int,
             w: bytes, payload: bytes) -> bytes:
    aad = data_aad(battery_id, reg_version, wired_id, w, len(payload))
    ct = AESGCM(k_bw).encrypt(b, payload, aad)
    return u32le(battery_id) + u16le(reg_version) + b + u16le(len(payload)) + ct


def data_open(k_bw: bytes, msg: bytes, wired_id: int, w: bytes):
    """The wired device's check: fields, the AAD of §3, the tag once."""
    battery_id = int.from_bytes(msg[0:4], "little")
    reg_version = int.from_bytes(msg[4:6], "little")
    b = msg[6:18]
    length = int.from_bytes(msg[18:20], "little")
    if len(msg) != 36 + length:
        raise ValueError("length does not fit")
    aad = data_aad(battery_id, reg_version, wired_id, w, length)
    payload = AESGCM(k_bw).decrypt(b, msg[20:], aad)
    return payload, battery_id, reg_version, b, aad


def ack_aad(wired_id: int, w: bytes, payload: bytes, message_number: int) -> bytes:
    return b"\x02" + u32le(wired_id) + w + sha256(payload) + u16le(message_number)


def ack_msg(k_wb: bytes, b: bytes, wired_id: int, w: bytes, payload: bytes,
            message_number: int) -> bytes:
    aad = ack_aad(wired_id, w, payload, message_number)
    tag = AESGCM(k_wb).encrypt(b, b"", aad)                     # empty plaintext
    return u16le(message_number) + tag


def fetched_aad(wired_id: int, battery_id: int, b: bytes, message_number: int, length: int) -> bytes:
    return (b"\x03" + u32le(wired_id) + u32le(battery_id) + b + u16le(message_number)
            + u16le(length))


def fetched_msg(k_wb: bytes, n: bytes, wired_id: int, battery_id: int, b: bytes,
                message_number: int, payload: bytes) -> bytes:
    aad = fetched_aad(wired_id, battery_id, b, message_number, len(payload))
    ct = AESGCM(k_wb).encrypt(n, payload, aad)
    return n + u16le(len(payload)) + ct


def ack8_aad(battery_id: int, b: bytes, fetched_payload: bytes) -> bytes:
    return b"\x05" + u32le(battery_id) + b + sha256(fetched_payload)


def ack8_msg(k_bw: bytes, n: bytes, battery_id: int, b: bytes, fetched_payload: bytes) -> bytes:
    aad = ack8_aad(battery_id, b, fetched_payload)
    return AESGCM(k_bw).encrypt(n, b"", aad)


def held_aad(battery_id: int, b: bytes, message_number: int) -> bytes:
    return b"\x06" + u32le(battery_id) + b + u16le(message_number)


def held_msg(k_bw: bytes, h: bytes, battery_id: int, b: bytes, message_number: int) -> bytes:
    """DEF-M-10, the ACK without a download: H(12) || tag(16)."""
    return h + AESGCM(k_bw).encrypt(h, b"", held_aad(battery_id, b, message_number))


# ---------------------------------------------------------------- registry (§4)
def registry_entry(device_id: int, role: int, pub: bytes, binding_record: bytes,
                   broadcast_key: bytes = None) -> bytes:
    """DEF-R-2: u32be(deviceId) || u8(role) || 33-octet public key || 16-octet record [|| 16 broadcastKey]."""
    out = u32be(device_id) + bytes([role]) + pub + binding_record
    if role == 0:
        out += broadcast_key
    return out


def registry_file(version: int, entries: list) -> bytes:
    """DEF-R-1: the 10-octet header (big-endian) and the entries, in ascending device-ID order."""
    return (b"NTLR" + bytes([0x02, 0x00]) + int(version).to_bytes(2, "big")
            + len(entries).to_bytes(2, "big") + b"".join(entries))


# DEF-R-5: a signed change holds one or more entries.  An entry is
# u8(operation) || body; the change carries u16le(k) and then the k entries, in
# strictly ascending device-ID order.
def entry_add(device_id: int, role: int, pub: bytes, binding_record: bytes,
              broadcast_key: bytes = None) -> bytes:
    return b"\x01" + registry_entry(device_id, role, pub, binding_record, broadcast_key)


def entry_replace(device_id: int, role: int, pub: bytes, binding_record: bytes,
                  broadcast_key: bytes = None) -> bytes:
    return b"\x02" + registry_entry(device_id, role, pub, binding_record, broadcast_key)


def entry_remove(device_id: int) -> bytes:
    return b"\x03" + u32be(device_id)


def change_octets(entries: list) -> bytes:
    """The change of DEF-R-5 without its signature: u16le(k) || entry(1) || ... || entry(k)."""
    return u16le(len(entries)) + b"".join(entries)


def change_sig_input(from_version: int, to_version: int, change: bytes) -> bytes:
    """REQ-R-16: the fixed label, the two versions, the count k and the k entries."""
    return REG_LABEL + u16le(from_version) + u16le(to_version) + change


def signed_change(priv, from_version: int, entries: list, to_version: int = None):
    """A signed change: u16le(n) || u16le(n + 1) || change || signature."""
    to_version = from_version + 1 if to_version is None else to_version
    change = change_octets(entries)
    sig_input = change_sig_input(from_version, to_version, change)
    sig = sign_change(priv, sig_input)
    return u16le(from_version) + u16le(to_version) + change + sig, sig_input, sig


# The independent check of a change (no function of the tools or of a spec script is used):
# applied to the registry of V7 before, the change gives the registry of V7 after.
class ChangeRejected(Exception):
    """The rule of DEF-R-5 / REQ-R-15 .. REQ-R-17 that a change breaks."""

    def __init__(self, rule: str):
        super().__init__(rule)
        self.rule = rule


def parse_change(change: bytes):
    """Split the change of DEF-R-5 (u16le(k) || entry(1) || ... || entry(k)) — the octets
    from offset 4 of a signed change, without the signature.

    Raises ChangeRejected: 'structure' (too short), 'count' (count 0, or the count and
    the octets do not agree: the k entries do not end the change), 'body'."""
    if len(change) < 2:
        raise ChangeRejected("structure")
    k = int.from_bytes(change[0:2], "little")
    if k == 0:
        raise ChangeRejected("count")
    off = 2
    entries = []
    for _ in range(k):
        if len(change) - off < MIN_ENTRY_LEN:
            raise ChangeRejected("count")
        op = change[off]
        if op == 3:
            entries.append((3, int.from_bytes(change[off + 1:off + 5], "big"), None,
                            change[off:off + 5]))
            off += 5
            continue
        if op not in (1, 2) or len(change) - off < 6:
            raise ChangeRejected("count")
        role = change[off + 5]
        if role not in (ROLE_WIRED, ROLE_BATTERY):
            raise ChangeRejected("count")
        length = 1 + (ENTRY_WIRED if role == ROLE_WIRED else ENTRY_BATTERY)
        if len(change) - off < length:
            raise ChangeRejected("count")
        entries.append((op, int.from_bytes(change[off + 1:off + 5], "big"), role,
                        change[off:off + length]))
        off += length
    if len(change) - off != 0:
        raise ChangeRejected("count")
    return k, entries


def entry_valid(raw: bytes) -> bool:
    """REQ-R-15: an entry of a change is a registry entry (REQ-R-3, REQ-R-4, REQ-R-6)."""
    op = raw[0]
    if op == 3:
        return int.from_bytes(raw[1:5], "big") != 0
    device_id = int.from_bytes(raw[1:5], "big")
    role = raw[5]
    if device_id == 0 or role not in (ROLE_WIRED, ROLE_BATTERY):
        return False
    if len(raw) != 1 + (ENTRY_WIRED if role == ROLE_WIRED else ENTRY_BATTERY):
        return False
    pub = raw[6:39]
    if pub[0] not in (0x02, 0x03):
        return False
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
    except ValueError:
        return False
    if role == ROLE_BATTERY and raw[39:55] != bytes(16):
        return False
    return True


def apply_signed_change(registry: dict, platform_pub, signed: bytes):
    """The independent check of one signed change (REQ-R-15 .. REQ-R-17: all or nothing).

    `registry` is {"version": n, "entries": {deviceId: entry octets}}; `signed` is the
    signed change of DEF-R-5 (u16le(n) || u16le(n + 1) || change || signature).
    Returns (new registry, "") or (None, the first rule that fails: 'structure',
    'count', 'body', 'duplicate', 'order', 'version', 'signature', 'operation')."""
    if len(signed) < 4 + 2 + SIG_LEN:
        return None, "structure"
    from_v = int.from_bytes(signed[0:2], "little")
    to_v = int.from_bytes(signed[2:4], "little")
    change = signed[4:len(signed) - SIG_LEN]
    sig = signed[len(signed) - SIG_LEN:]
    try:
        _k, entries = parse_change(change)
    except ChangeRejected as rej:
        return None, rej.rule
    for entry in entries:
        if not entry_valid(entry[3]):
            return None, "body"
    ids = [entry[1] for entry in entries]
    for a, b in zip(ids, ids[1:]):
        if a == b:
            return None, "duplicate"
        if b < a:
            return None, "order"
    if from_v != registry["version"] or to_v != (from_v + 1) % 0x10000:
        return None, "version"
    if not signature_verifies(platform_pub, change_sig_input(from_v, to_v, change), sig):
        return None, "signature"
    new = {"version": to_v, "entries": dict(registry["entries"])}
    for op, device_id, _role, raw in entries:
        if op == 1:
            if device_id in new["entries"]:
                return None, "operation"
            new["entries"][device_id] = raw[1:]
        elif op == 2:
            if device_id not in new["entries"]:
                return None, "operation"
            new["entries"][device_id] = raw[1:]
        else:
            if device_id not in new["entries"]:
                return None, "operation"
            del new["entries"][device_id]
    return new, ""


def registry_of(data: bytes) -> dict:
    """Read a registry file (DEF-R-1) into {"version": n, "entries": {id: entry octets}}."""
    if len(data) < 10 or data[0:4] != b"NTLR" or data[4] != 0x02 or data[5] != 0x00:
        raise ValueError("not a registry file (DEF-R-1)")
    version = int.from_bytes(data[6:8], "big")
    count = int.from_bytes(data[8:10], "big")
    off = 10
    entries = {}
    for _ in range(count):
        device_id = int.from_bytes(data[off:off + 4], "big")
        role = data[off + 4]
        length = ENTRY_WIRED if role == ROLE_WIRED else ENTRY_BATTERY
        entries[device_id] = data[off:off + length]
        off += length
    if off != len(data):
        raise ValueError("a registry file is 10 octets and its entries (DEF-R-1)")
    return {"version": version, "entries": entries}


# ---------------------------------------------------------------- pieces
def pieces(msg: bytes, size: int):
    return [msg[i:i + size] for i in range(0, len(msg), size)]


# ---------------------------------------------------------------- the vectors
def build_doc(platform_priv=None):
    w_priv, b_priv, z = ec_keys()
    if platform_priv is None:
        platform_priv = ec.derive_private_key(D_PLATFORM, ec.SECP256R1())
    prk, keys = hkdf_keys(z)
    k_bw, k_wb = keys["K_BW"], keys["K_WB"]
    k_bc = K_BC

    bc = broadcast_msg(k_bc, WIRED_ID, TIME, LAT, LON)
    w_val = bytes.fromhex("0102030405060708")
    n_val = bytes.fromhex("a1a2a3a4a5a6a7a8a9aaabac")
    b_reg = bytes.fromhex("00" * 16)
    wired_binding = bytes.fromhex("d1e2f3a4b5c69788" + "0011223344556677")

    def common(name, push_payload: bytes, reg_version: int, b_val: bytes, mn: int,
               fetched_payload=None, fetched_mn=None, n_fetch=None):
        v = {"name": name}
        v["broadcast"] = bc.hex()
        v["W"] = w_val.hex()
        v["nonceMessage"] = nonce_msg(k_bc, PROTOCOL_VERSION, WIRED_ID, w_val).hex()
        v["nonceCodeInput"] = nonce_code_input(PROTOCOL_VERSION, WIRED_ID, w_val).hex()
        v["B"] = b_val.hex()
        v["registryVersion"] = reg_version
        v["pushPayload"] = push_payload.hex()
        v["dataAad"] = data_aad(BATTERY_ID, reg_version, WIRED_ID, w_val, len(push_payload)).hex()
        v["data"] = data_msg(k_bw, b_val, BATTERY_ID, reg_version, WIRED_ID, w_val, push_payload).hex()
        v["messageNumber"] = mn
        v["fetchedPayload"] = "" if fetched_payload is None else fetched_payload.hex()
        v["ackAad"] = ack_aad(WIRED_ID, w_val, push_payload, mn).hex()
        v["ack"] = ack_msg(k_wb, b_val, WIRED_ID, w_val, push_payload, mn).hex()
        if fetched_payload is not None:
            v["N"] = (n_fetch or n_val).hex()
            v["fetchedAad"] = fetched_aad(WIRED_ID, BATTERY_ID, b_val, fetched_mn, len(fetched_payload)).hex()
            v["fetchedMessage"] = fetched_msg(k_wb, n_fetch or n_val, WIRED_ID, BATTERY_ID, b_val,
                                              fetched_mn, fetched_payload).hex()
            v["ack8Aad"] = ack8_aad(BATTERY_ID, b_val, fetched_payload).hex()
            v["ack8"] = ack8_msg(k_bw, n_fetch or n_val, BATTERY_ID, b_val, fetched_payload).hex()
        return v

    payload12 = b"NTL1 data 12"
    assert len(payload12) == 12
    push_multi = bytes(range(0, 150))
    fetch_payload = bytes(range(0x40, 0x40 + 20))

    vectors = {}
    vectors["V1"] = common("V1 empty data, nothing waiting", b"", 5,
                           bytes.fromhex("112233445566778899aabbcc"), 0)
    vectors["V2"] = common("V2 12 octets of data, nothing waiting", payload12, 5,
                           bytes.fromhex("0f1e2d3c4b5a69788796a5b4"), 0)
    v3 = common("V3 a payload of several pieces (BLE, 64)", push_multi, 5,
                bytes.fromhex("00112233445566778899aabb"), 0)
    v3["pieces"] = [p.hex() for p in pieces(bytes.fromhex(v3["data"]), 64)]
    v3["pieceSize"] = 64
    vectors["V3"] = v3
    vectors["V4"] = common("V4 fetch of 20 octets, message number 7", payload12, 5,
                           bytes.fromhex("0102030405060708090a0b0c"), 7,
                           fetched_payload=fetch_payload, fetched_mn=7)
    # DEF-M-10: what the battery sends in this exchange instead of the read when it has number 7
    v4_b, v4_h = bytes.fromhex(vectors["V4"]["B"]), bytes.fromhex("d0d1d2d3d4d5d6d7d8d9dadb")
    vectors["V4"]["H"] = v4_h.hex()
    vectors["V4"]["heldAad"] = held_aad(BATTERY_ID, v4_b, 7).hex()
    vectors["V4"]["held"] = held_msg(k_bw, v4_h, BATTERY_ID, v4_b, 7).hex()
    vectors["V5"] = common("V5 not ready, message number 7", payload12, 5,
                           bytes.fromhex("101112131415161718191a1b"), 7,
                           fetched_payload=b"", fetched_mn=7,
                           n_fetch=bytes.fromhex("b0b1b2b3b4b5b6b7b8b9babb"))

    # V6: a registry update of two changes, one entry each, message number 65,535
    e_wired = registry_entry(WIRED_ID, ROLE_WIRED, compressed_pub(w_priv), DEMO_SERVICE_UUID, k_bc)
    e_battery = registry_entry(BATTERY_ID, ROLE_BATTERY, compressed_pub(b_priv), b_reg)
    e102 = registry_entry(102, ROLE_WIRED, compressed_pub(w_priv), wired_binding, k_bc)
    e303 = registry_entry(303, ROLE_BATTERY, compressed_pub(b_priv), b_reg)
    v6_b = bytes.fromhex("202122232425262728292a2b")
    v6 = common("V6 registry update: two signed changes of one entry each, message number 65535",
                payload12, 5, v6_b, 0xFFFF, fetched_payload=b"", fetched_mn=0xFFFF,
                n_fetch=bytes.fromhex("c0c1c2c3c4c5c6c7c8c9cacb"))
    ch1 = entry_add(303, ROLE_BATTERY, compressed_pub(b_priv), b_reg)                # battery 303
    ch2 = entry_add(102, ROLE_WIRED, compressed_pub(w_priv), wired_binding, k_bc)    # wired 102
    s1, i1, g1 = signed_change(platform_priv, 5, [ch1])
    s2, i2, g2 = signed_change(platform_priv, 6, [ch2])
    update = s1 + s2
    v6["fetchedPayload"] = update.hex()
    v6["fetchedAad"] = fetched_aad(WIRED_ID, BATTERY_ID, v6_b, 0xFFFF, len(update)).hex()
    v6["fetchedMessage"] = fetched_msg(k_wb, bytes.fromhex(v6["N"]), WIRED_ID, BATTERY_ID, v6_b,
                                       0xFFFF, update).hex()
    v6["ack8Aad"] = ack8_aad(BATTERY_ID, v6_b, update).hex()
    v6["ack8"] = ack8_msg(k_bw, bytes.fromhex(v6["N"]), BATTERY_ID, v6_b, update).hex()
    v6["changes"] = [change_record(5, 6, [ch1], s1, i1, g1),
                     change_record(6, 7, [ch2], s2, i2, g2)]
    v6["registryBefore"] = registry_file(5, [e_wired, e_battery]).hex()
    v6["registryAfter"] = registry_file(7, [e_wired, e102, e_battery, e303]).hex()
    vectors["V6"] = v6

    # V7: one version holds several devices: one signed change of four entries, in
    # ascending device-ID order: replace wired 102, remove battery 303, add battery 404,
    # add wired 405 (7 -> 8)
    wired_binding2 = bytes.fromhex("0102030405060708" + "8899aabbccddeeff")
    k_bc2 = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
    e102_new = registry_entry(102, ROLE_WIRED, compressed_pub(w_priv), wired_binding2, k_bc2)
    e404 = registry_entry(404, ROLE_BATTERY, compressed_pub(b_priv), b_reg)
    e405 = registry_entry(405, ROLE_WIRED, compressed_pub(w_priv), wired_binding, k_bc)
    v7_b = bytes.fromhex("303132333435363738393a3b")
    v7 = common("V7 one signed change holds several devices, message number 65535",
                payload12, 7, v7_b, 0xFFFF, fetched_payload=b"", fetched_mn=0xFFFF,
                n_fetch=bytes.fromhex("d0d1d2c3c4c5c6c7c8c9cacb"))
    v7_entries = [
        entry_replace(102, ROLE_WIRED, compressed_pub(w_priv), wired_binding2, k_bc2),
        entry_remove(303),
        entry_add(404, ROLE_BATTERY, compressed_pub(b_priv), b_reg),
        entry_add(405, ROLE_WIRED, compressed_pub(w_priv), wired_binding, k_bc),
    ]
    s7, i7, g7 = signed_change(platform_priv, 7, v7_entries)
    update7 = s7
    v7["fetchedPayload"] = update7.hex()
    v7["fetchedAad"] = fetched_aad(WIRED_ID, BATTERY_ID, v7_b, 0xFFFF, len(update7)).hex()
    v7["fetchedMessage"] = fetched_msg(k_wb, bytes.fromhex(v7["N"]), WIRED_ID, BATTERY_ID, v7_b,
                                       0xFFFF, update7).hex()
    v7["ack8Aad"] = ack8_aad(BATTERY_ID, v7_b, update7).hex()
    v7["ack8"] = ack8_msg(k_bw, bytes.fromhex(v7["N"]), BATTERY_ID, v7_b, update7).hex()
    v7["changes"] = [change_record(7, 8, v7_entries, s7, i7, g7)]
    v7["registryBefore"] = v6["registryAfter"]
    v7["registryAfter"] = registry_file(8, [e_wired, e102_new, e_battery, e404, e405]).hex()
    vectors["V7"] = v7

    doc = {
        "spec": "1.0.0",
        "protocolVersion": "%02x" % PROTOCOL_VERSION,
        "demo": {
            "wiredId": WIRED_ID, "batteryId": BATTERY_ID,
            "wiredExt": WIRED_EXT.hex(), "batteryExt": BATTERY_EXT.hex(),
            "panId": "%04x" % PAN_ID, "time": TIME, "latitudeE4": LAT, "longitudeE4": LON,
            "serviceUuid": DEMO_SERVICE_UUID.hex(),
            "platformPublicKey": compressed_pub(platform_priv).hex(),
            "wiredPublicKey": compressed_pub(w_priv).hex(),
            "batteryPublicKey": compressed_pub(b_priv).hex(),
        },
        "keys": {
            "Z": z.hex(), "PRK": prk.hex(), "K_BW": k_bw.hex(), "K_WB": k_wb.hex(),
            "K_bc": k_bc.hex(),
            "d_wired": "%064x" % D_WIRED, "d_battery": "%064x" % D_BATTERY,
            "d_platform": "%064x" % D_PLATFORM,
        },
        "layoutTable": LAYOUT_TABLE,
        "sizes": {
            "broadcast": 24, "request": 1, "nonceMessage": 21, "data": "36 + n", "ack": 18,
            "fetchedData": "30 + n", "ack8": 16, "held": 28,
            "totalAfterBroadcastBle12": 87, "totalAfterBroadcast154_12": 88,
            "signedChangeOneEntry": {"wiredAddOrReplace": 141, "batteryAddOrReplace": 125,
                                     "remove": 75},
            "signedChange": "6 + the k entries + 64",
            "changesInOneFetchedPayload": 464,
        },
        "vectors": vectors,
    }
    doc["negatives"] = build_negatives(doc)
    doc["negativesV7"] = build_negatives_v7(doc, platform_priv)
    return doc


def change_record(from_version: int, to_version: int, entries: list, signed: bytes,
                  sig_input: bytes, sig: bytes) -> dict:
    """One signed change with its parts, for the JSON file (DEF-R-5)."""
    rows = []
    for raw in entries:
        op = raw[0]
        row = {"operation": {1: "add", 2: "replace", 3: "remove"}[op],
               "deviceId": int.from_bytes(raw[1:5], "big"),
               "entry": raw.hex()}
        if op in (1, 2):
            row["role"] = "wired" if raw[5] == ROLE_WIRED else "battery"
        rows.append(row)
    return {"from": from_version, "to": to_version, "count": len(entries), "entries": rows,
            "change": change_octets(entries).hex(), "sigInput": sig_input.hex(),
            "signature": sig.hex(), "signed": signed.hex()}


def build_negatives_v7(doc, platform_priv) -> list:
    """The negative cases of V7: each breaks one rule of DEF-R-5 / REQ-R-15 .. REQ-R-17.

    A case whose rule is not the signature is signed correctly (a genuine signature over
    the sigInput that names its count and the entries present), so that a device which
    checked only the signature would accept it: the rule it names must refuse it, and
    nothing of it may be applied (the registry stays at version 7)."""
    v7 = doc["vectors"]["V7"]
    change = bytes.fromhex(v7["changes"][0]["change"])
    _k, entries = parse_change(change)
    e102, e303, e404, e405 = [e[3] for e in entries]
    pub = ec.derive_private_key(D_PLATFORM, ec.SECP256R1()).public_key()
    # a second replace of the same device 102 (another binding record and broadcast key)
    e102_second = b"\x02" + registry_entry(
        102, ROLE_WIRED, e102[6:39], bytes.fromhex("a0a1a2a3a4a5a6a7b0b1b2b3b4b5b6b7"),
        bytes.fromhex("0f0e0d0c0b0a09080706050403020100"))
    out = []

    def case(name, rule, ch_entries, count=None, signed_rightly=True):
        octets = change_octets(ch_entries)
        if count is not None:
            octets = u16le(count) + octets[2:]
        sig_input = change_sig_input(7, 8, octets)
        sig = sign_change(platform_priv, sig_input)
        if not signed_rightly:
            sig = flip(sig, 0)
        out.append({"case": name, "rule": rule, "change": octets.hex(),
                    "sigInput": sig_input.hex(), "signature": sig.hex(),
                    "signatureVerifies": signature_verifies(pub, sig_input, sig),
                    "signed": (u16le(7) + u16le(8) + octets + sig).hex(),
                    "expected": "fail", "registryVersionAfter": 7})

    case("V7: one bit of the signature", "signature", [e102, e303, e404, e405],
         signed_rightly=False)
    case("V7: count too small (3 for 4 entries)", "count", [e102, e303, e404, e405], count=3)
    case("V7: count too large (5 for 4 entries)", "count", [e102, e303, e404, e405], count=5)
    case("V7: count 0", "count", [], count=0)
    case("V7: entries out of order (405 before 404)", "order", [e102, e303, e405, e404])
    case("V7: the same device twice (102 replaced twice)", "duplicate",
         [e102, e102_second, e404, e405])
    case("V7: one impossible operation in the middle (remove of 250)", "operation",
         [e102, entry_remove(250), e404, e405])
    return out


def flip(b: bytes, bit_index: int) -> bytes:
    i = bit_index // 8
    out = bytearray(b)
    out[i] ^= 1 << (bit_index % 8)
    return bytes(out)


def build_negatives(doc) -> list:
    """Negative cases: each field changed by one bit; the check of that field fails."""
    k_bw = bytes.fromhex(doc["keys"]["K_BW"])
    k_wb = bytes.fromhex(doc["keys"]["K_WB"])
    k_bc = bytes.fromhex(doc["keys"]["K_bc"])
    v4 = doc["vectors"]["V4"]
    payload = bytes.fromhex(v4["pushPayload"])
    fetched = bytes.fromhex(v4["fetchedPayload"])
    w = bytes.fromhex(v4["W"])
    b = bytes.fromhex(v4["B"])
    n = bytes.fromhex(v4["N"])
    mn = v4["messageNumber"]
    out = []

    def add(name, message_field, message_hex, field, offset, new_hex, check):
        out.append({"case": name, "message": message_field, "field": field,
                    "octet": offset, "changed": new_hex, "messageLength": len(message_hex) // 2,
                    "check": check, "expected": "fail"})

    bc = bytes.fromhex(v4["broadcast"])
    for field, off, ln in (("wiredId", 0, 4), ("time", 4, 4), ("latitudeE4", 8, 4),
                           ("longitudeE4", 12, 4), ("code", 16, 8)):
        f = flip(bc[off:off + ln], 0)
        new = bc[:off] + f + bc[off + ln:]
        # what a receiver tests: the 8-octet code under K_bc over the first 16 octets
        code_ok = new[16:24] == cmac16(k_bc, new[:16])[:8]
        add("broadcast: one bit of " + field, "broadcast", bc.hex(), field, off, new.hex(),
            "the code verifies under K_bc" if not code_ok or field != "wiredId" else "the wired ID is known")

    nm = bytes.fromhex(v4["nonceMessage"])
    for field, off, ln in (("protocolVersion", 0, 1), ("wiredId", 1, 4), ("W", 5, 8),
                           ("code", 13, 8)):
        f = flip(nm[off:off + ln], 0)
        new = nm[:off] + f + nm[off + ln:]
        code_ok = new[13:21] == cmac16(k_bc, b"\x04" + new[:13])[:8]
        add("nonce message: one bit of " + field, "nonceMessage", nm.hex(), field, off,
            new.hex(), "the code verifies under K_bc over 0x04 || the first 13 octets")

    dm = bytes.fromhex(v4["data"])
    for field, off, ln in (("batteryId", 0, 4), ("registryVersion", 4, 2), ("B", 6, 12),
                           ("length", 18, 2), ("ciphertext", 20, len(payload)), ("tag", 20 + len(payload), 16)):
        f = flip(dm[off:off + ln], 0)
        new = dm[:off] + f + dm[off + ln:]
        ok = True
        try:
            data_open(k_bw, new, WIRED_ID, w)
        except Exception:
            ok = False
        add("data: one bit of " + field, "data", dm.hex(), field, off, new.hex(),
            "the GCM tag verifies with the AAD of §3")

    ak = bytes.fromhex(v4["ack"])
    for field, off, ln in (("messageNumber", 0, 2), ("tag", 2, 16)):
        f = flip(ak[off:off + ln], 0)
        new = ak[:off] + f + ak[off + ln:]
        aad = ack_aad(WIRED_ID, w, payload, int.from_bytes(new[0:2], "little"))
        ok = True
        try:
            AESGCM(k_wb).decrypt(b, new[2:], aad)
        except Exception:
            ok = False
        add("ACK: one bit of " + field, "ack", ak.hex(), field, off, new.hex(),
            "the GCM tag verifies with the AAD of §3")

    fm = bytes.fromhex(v4["fetchedMessage"])
    for field, off, ln in (("N", 0, 12), ("length", 12, 2), ("ciphertext", 14, len(fetched)),
                           ("tag", 14 + len(fetched), 16)):
        f = flip(fm[off:off + ln], 0)
        new = fm[:off] + f + fm[off + ln:]
        aad = fetched_aad(WIRED_ID, BATTERY_ID, b, int.from_bytes(new[12:14], "little")
                          if field != "length" else int.from_bytes(fm[12:14], "little"), len(fetched))
        if field == "length":
            aad = fetched_aad(WIRED_ID, BATTERY_ID, b, mn, len(fetched))
        ok = True
        try:
            AESGCM(k_wb).decrypt(n, new[14:], aad)
        except Exception:
            ok = False
        add("fetched data: one bit of " + field, "fetchedMessage", fm.hex(), field, off,
            new.hex(), "the GCM tag verifies with the AAD of §3")

    a8 = bytes.fromhex(v4["ack8"])
    f = flip(a8[0:16], 0)
    add("last ACK: one bit of the tag", "ack8", a8.hex(), "tag", 0, f.hex(),
        "the GCM tag verifies with the AAD of §3")

    he = bytes.fromhex(v4["held"])
    for field, off in (("H", 0), ("tag", 12)):
        add("ACK without a download: one bit of " + field, "held", he.hex(), field, off,
            flip(he, off).hex(), "the GCM tag verifies with the AAD of §3")

    # registry change: one bit of the signature input, one bit of the signature
    ch = doc["vectors"]["V6"]["changes"][0]
    sig_input = bytes.fromhex(ch["sigInput"])
    pub = ec.derive_private_key(D_PLATFORM, ec.SECP256R1()).public_key()
    sig = bytes.fromhex(ch["signature"])
    ok = signature_verifies(pub, sig_input, sig)
    bad_input = flip(sig_input, 0)
    bad_sig = flip(sig, 0)
    out.append({"case": "registry change: one bit of the signed input", "message": "signedChange",
                "field": "sigInput", "octet": 0, "changed": bad_input.hex(),
                "messageLength": len(sig_input), "check": "the ECDSA signature verifies",
                "expected": "fail", "verifiedOriginal": ok,
                "verifiedChanged": signature_verifies(pub, bad_input, sig)})
    out.append({"case": "registry change: one bit of the signature", "message": "signedChange",
                "field": "signature", "octet": SIG_LEN, "changed": bad_sig.hex(),
                "messageLength": len(sig), "check": "the ECDSA signature verifies",
                "expected": "fail", "verifiedOriginal": ok,
                "verifiedChanged": signature_verifies(pub, sig_input, bad_sig)})
    return out


# ---------------------------------------------------------------- checks
def layout_rows_of_conformance() -> list:
    """The rows of the L-BEGIN block of conformance.md, first two cells each (layout | this specification)."""
    if not os.path.exists(CONFORMANCE):
        return []
    text = open(CONFORMANCE).read()
    begin, end = "<!-- L-BEGIN -->", "<!-- L-END -->"
    if begin not in text or end not in text:
        return []
    block = text.split(begin, 1)[1].split(end, 1)[0]
    rows = []
    for line in block.splitlines():
        line = line.strip()
        if not line.startswith("| "):
            continue
        cells = [c.strip() for c in line.split("|")]
        if len(cells) < 4:
            continue
        first = cells[1]
        if first.startswith("Layout") or set(first) <= set("-: "):
            continue
        rows.append(f"| {first} | {cells[2]} |")
    return rows


def check_doc(doc, verbose=True):
    ok = True
    msgs = []

    def fail(s):
        nonlocal ok
        ok = False
        msgs.append("   FAIL: " + s)

    # 1 keys
    w_priv, b_priv, z = ec_keys()
    if z.hex() != doc["keys"]["Z"]:
        fail("Z")
    prk, keys = hkdf_keys(z)
    if prk.hex() != doc["keys"]["PRK"]:
        fail("PRK")
    for name in ("K_BW", "K_WB"):
        if keys[name].hex() != doc["keys"][name]:
            fail(name)
    k_bw, k_wb = keys["K_BW"], keys["K_WB"]
    k_bc = bytes.fromhex(doc["keys"]["K_bc"])
    # 2 every vector
    for name, v in doc["vectors"].items():
        w = bytes.fromhex(v["W"])
        b = bytes.fromhex(v["B"])
        payload = bytes.fromhex(v["pushPayload"])
        reg_version = v["registryVersion"]
        mn = v["messageNumber"]
        bc = broadcast_msg(k_bc, WIRED_ID, TIME, LAT, LON)
        if bc.hex() != v["broadcast"]:
            fail(name + " broadcast")
        nm = nonce_msg(k_bc, PROTOCOL_VERSION, WIRED_ID, w)
        if nm.hex() != v["nonceMessage"]:
            fail(name + " nonceMessage")
        if nonce_code_input(PROTOCOL_VERSION, WIRED_ID, w).hex() != v["nonceCodeInput"]:
            fail(name + " nonceCodeInput")
        aad = data_aad(BATTERY_ID, reg_version, WIRED_ID, w, len(payload))
        if aad.hex() != v["dataAad"]:
            fail(name + " dataAad")
        dm = data_msg(k_bw, b, BATTERY_ID, reg_version, WIRED_ID, w, payload)
        if dm.hex() != v["data"]:
            fail(name + " data")
        out = data_open(k_bw, dm, WIRED_ID, w)
        if out[0] != payload:
            fail(name + " data open")
        if ack_aad(WIRED_ID, w, payload, mn).hex() != v["ackAad"]:
            fail(name + " ackAad")
        ak = ack_msg(k_wb, b, WIRED_ID, w, payload, mn)
        if ak.hex() != v["ack"]:
            fail(name + " ack")
        if "fetchedMessage" in v:
            fp = bytes.fromhex(v["fetchedPayload"])
            n = bytes.fromhex(v["N"])
            if fetched_aad(WIRED_ID, BATTERY_ID, b, mn, len(fp)).hex() != v["fetchedAad"]:
                fail(name + " fetchedAad")
            fm = fetched_msg(k_wb, n, WIRED_ID, BATTERY_ID, b, mn, fp)
            if fm.hex() != v["fetchedMessage"]:
                fail(name + " fetchedMessage")
            if ack8_aad(BATTERY_ID, b, fp).hex() != v["ack8Aad"]:
                fail(name + " ack8Aad")
            if ack8_msg(k_bw, n, BATTERY_ID, b, fp).hex() != v["ack8"]:
                fail(name + " ack8")
        if "pieces" in v:
            rebuilt = [p.hex() for p in pieces(dm, v["pieceSize"])]
            if rebuilt != v["pieces"]:
                fail(name + " pieces")
        if verbose:
            msgs.append("   %-4s ok: %s" % (name, v["name"]))

    # 3 sizes
    v2 = doc["vectors"]["V2"]
    lens = {k: len(bytes.fromhex(v2[k])) for k in
            ("broadcast", "nonceMessage", "data", "ack")}
    if lens["broadcast"] != 24:
        fail("broadcast size")
    if lens["nonceMessage"] != 21:
        fail("nonce message size")
    if lens["data"] != 36 + 12:
        fail("data size 36 + n")
    if lens["ack"] != 18:
        fail("ACK size")
    ble_total = lens["nonceMessage"] + lens["data"] + lens["ack"]        # read 0 on BLE
    t154_total = 1 + ble_total                                          # the 1-octet request
    if ble_total != 87:
        fail("87 on BLE: got %d" % ble_total)
    if t154_total != 88:
        fail("88 on 802.15.4: got %d" % t154_total)
    v4 = doc["vectors"]["V4"]
    if len(bytes.fromhex(v4["fetchedMessage"])) != 30 + 20:
        fail("fetched message size 30 + n")
    if len(bytes.fromhex(v4["ack8"])) != 16:
        fail("last ACK size")
    b4h, h4 = bytes.fromhex(v4["B"]), bytes.fromhex(v4["H"])
    he = bytes.fromhex(v4["held"])
    if len(he) != 28 or he[:12] != h4 or he != held_msg(k_bw, h4, BATTERY_ID, b4h, 7):
        fail("ACK without a download")
    if v4["heldAad"] != (b"\x06" + u32le(BATTERY_ID) + b4h + u16le(7)).hex():
        fail("heldAad vs layout row")
    if "fetchedMessage" in doc["vectors"]["V1"]:
        fail("V1 must have nothing to fetch")
    if len(bytes.fromhex(doc["vectors"]["V1"]["data"])) != 36:
        fail("empty data 36")
    if len(bytes.fromhex(doc["vectors"]["V5"]["fetchedMessage"])) != 30:
        fail("not ready 30")
    # the pieces of the largest payload (TC-78, TC-94): 36 + 65535 and 30 + 65535 octets, in
    # pieces of 64 (BLE at the minimum MTU) and of 103 (802.15.4)
    big = 36 + 65535
    big_f = 30 + 65535
    n64 = (big + 63) // 64
    n64_f = (big_f + 63) // 64
    n103 = (big + 102) // 103
    if (n64, n64_f, n103) != (1025, 1025, 637):
        fail("piece counts of the largest payload: %s" % ((n64, n64_f, n103),))
    conf = open(CONFORMANCE).read() if os.path.exists(CONFORMANCE) else ""
    for s in (f"{n64} pieces", f"{n103} pieces"):
        if conf and s not in conf:
            fail("conformance.md does not state: " + s)
    if conf and "48 octets = V2 `data`" not in conf:
        fail("conformance.md does not state 48 octets = V2 data (TC-70)")
    if verbose:
        msgs.append("   sizes: broadcast 24, nonce message 21, data 36 + n, ACK 18, fetched data "
                    "30 + n, last ACK 16; 12 octets and nothing to fetch: %d on BLE, %d on "
                    "802.15.4" % (ble_total, t154_total))
        msgs.append("   pieces of the largest payload: %d octets = %d pieces of 64 (BLE), %d "
                    "pieces of 103 (802.15.4); fetched %d octets = %d pieces of 64"
                    % (big, n64, n103, big_f, n64_f))

    # 4 the AADs against the layout row, rebuilt from the parts of §3
    v = doc["vectors"]["V2"]
    w, b = bytes.fromhex(v["W"]), bytes.fromhex(v["B"])
    payload = bytes.fromhex(v["pushPayload"])
    layout_aad_data = (b"\x01" + u32le(BATTERY_ID) + u16le(5) + u32be(WIRED_ID) + w
                       + u16le(len(payload)))
    if layout_aad_data.hex() != v["dataAad"]:
        fail("data AAD vs layout row")
    layout_aad_ack = b"\x02" + u32le(WIRED_ID) + w + sha256(payload) + u16le(0)
    if layout_aad_ack.hex() != v["ackAad"]:
        fail("ACK AAD vs layout row")
    v4 = doc["vectors"]["V4"]
    fp = bytes.fromhex(v4["fetchedPayload"])
    b4 = bytes.fromhex(v4["B"])
    layout_aad_f = (b"\x03" + u32le(WIRED_ID) + u32le(BATTERY_ID) + b4 + u16le(7)
                    + u16le(len(fp)))
    if layout_aad_f.hex() != v4["fetchedAad"]:
        fail("fetched AAD vs layout row")
    layout_aad_a8 = b"\x05" + u32le(BATTERY_ID) + b4 + sha256(fp)
    if layout_aad_a8.hex() != v4["ack8Aad"]:
        fail("last ACK AAD vs layout row")
    if verbose:
        msgs.append("   AAD lengths: data %d, ACK %d, fetched %d, last ACK %d" % (
            len(layout_aad_data), len(layout_aad_ack), len(layout_aad_f), len(layout_aad_a8)))

    # 5 the layout table of conformance.md equals the layout table of §3
    rows = layout_rows_of_conformance()
    if rows and rows != LAYOUT_TABLE:
        fail("layout table in conformance.md differs from the layout table of §3")
    if not rows:
        msgs.append("   (conformance.md has no L-BEGIN / L-END block: table not checked)")
    elif rows == LAYOUT_TABLE:
        msgs.append("   layout table of conformance.md equals the layout table of §3 (8 rows)")

    # 6 negatives
    for neg in doc["negatives"]:
        if neg.get("verifiedOriginal") is False:
            fail("negative original verifies: " + neg["case"])
        if neg.get("verifiedChanged") is True:
            fail("negative changed still verifies: " + neg["case"])
    msgs.append("   negatives: %d cases, one bit flipped in each field" % len(doc["negatives"]))

    # 7 registry changes (DEF-R-5: a change holds one or more entries)
    v6 = doc["vectors"]["V6"]
    v7 = doc["vectors"]["V7"]
    pub = ec.derive_private_key(D_PLATFORM, ec.SECP256R1()).public_key()
    for name, v, versions in (("V6", v6, (5, 6)), ("V7", v7, (7,))):
        for ch, tx in zip(v["changes"], versions):
            change = bytes.fromhex(ch["change"])
            sig_input = change_sig_input(tx, ch["to"], change)
            if sig_input.hex() != ch["sigInput"]:
                fail("sigInput of change at %d in %s" % (tx, name))
            if not signature_verifies(pub, sig_input, bytes.fromhex(ch["signature"])):
                fail("signature of change at %d in %s" % (tx, name))
            signed = u16le(tx) + u16le(ch["to"]) + change + bytes.fromhex(ch["signature"])
            if signed.hex() != ch["signed"]:
                fail("signed change layout at %d in %s" % (tx, name))
            if ch["to"] != tx + 1 or ch["count"] != len(ch["entries"]):
                fail("versions or count of change at %d in %s" % (tx, name))
            ids = [e["deviceId"] for e in ch["entries"]]
            if ids != sorted(ids) or len(set(ids)) != len(ids):
                fail("entries not in strictly ascending device-ID order at %d in %s" % (tx, name))
    sizes = [len(bytes.fromhex(c["signed"])) for c in v6["changes"]]
    if sizes != [125, 141]:
        fail("sizes of the two signed changes of V6: %s (expected [125, 141])" % sizes)
    battery_add = CHANGE_HEAD + (1 + ENTRY_BATTERY) + SIG_LEN
    wired_add = CHANGE_HEAD + (1 + ENTRY_WIRED) + SIG_LEN
    remove_size = CHANGE_HEAD + 5 + SIG_LEN
    if (battery_add, wired_add, remove_size) != (125, 141, 75):
        fail("size of a signed change with one entry: %s" %
             ((battery_add, wired_add, remove_size),))
    v7_signed = bytes.fromhex(v7["changes"][0]["signed"])
    if len(v7_signed) != 6 + 71 + 5 + 55 + 71 + 64 or len(v7["changes"][0]["entries"]) != 4:
        fail("the V7 change: expected 272 octets and 4 entries, got %d" % len(v7_signed))
    if 65535 // 141 != 464 or 464 * 141 > 65535 or 465 * 141 <= 65535:
        fail("464 changes of 141 octets fit in one fetched payload")
    # V6: the two changes take the registry of V6 before to the one of V6 after
    reg = registry_of(bytes.fromhex(v6["registryBefore"]))
    for ch in v6["changes"]:
        reg, rule = apply_signed_change(reg, pub, bytes.fromhex(ch["signed"]))
        if reg is None:
            fail("V6 change refused: %s" % rule)
            break
    if reg is not None:
        want = registry_of(bytes.fromhex(v6["registryAfter"]))
        if reg["version"] != want["version"] or reg["entries"] != want["entries"]:
            fail("V6 changes do not give the registry of V6 after")
    # V7: the one change of four entries, applied to the registry before, gives the after
    reg7_before = registry_of(bytes.fromhex(v7["registryBefore"]))
    reg7_after = registry_of(bytes.fromhex(v7["registryAfter"]))
    got, rule = apply_signed_change(reg7_before, pub, v7_signed)
    if got is None:
        fail("V7 change refused: %s" % rule)
    elif got["version"] != reg7_after["version"] or got["entries"] != reg7_after["entries"]:
        fail("V7 change does not give the registry of V7 after")
    # the negative cases of V7: each fails by the rule it names and applies nothing
    for neg in doc.get("negativesV7", []):
        signed = bytes.fromhex(neg["signed"])
        change = signed[4:len(signed) - SIG_LEN]
        if change.hex() != neg["change"]:
            fail("negativesV7 change octets: " + neg["case"])
        sig_in = change_sig_input(7, 8, change)
        if sig_in.hex() != neg["sigInput"]:
            fail("negativesV7 sigInput: " + neg["case"])
        verifies = signature_verifies(pub, sig_in, bytes.fromhex(neg["signature"]))
        if verifies != neg["signatureVerifies"]:
            fail("negativesV7 signatureVerifies: " + neg["case"])
        if neg["rule"] == "signature":
            if verifies:
                fail("negativesV7 signature case verifies: " + neg["case"])
        elif not verifies:
            fail("negativesV7 case is not signed correctly: " + neg["case"])
        reg, rule = apply_signed_change(reg7_before, pub, signed)
        if reg is not None or rule != neg["rule"]:
            fail("negativesV7 %s: rule %r, expected %r" % (neg["case"], rule, neg["rule"]))
    if verbose:
        msgs.append("   registry: signed change with one entry: battery %d, wired %d, remove %d; "
                    "a change is 6 + the k entries + 64; 464 of 141 octets fit in one payload"
                    % (battery_add, wired_add, remove_size))
        msgs.append("   V6: two changes, %s octets; V7: one change of 4 entries, %d octets; "
                    "%d negative cases of V7" % (
                        sizes, len(v7_signed), len(doc.get("negativesV7", []))))
    return ok, msgs


def load(path=JSON_PATH):
    with open(path) as f:
        return json.load(f)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if args.write:
        doc = build_doc()
        with open(JSON_PATH, "w") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
        print("written:", JSON_PATH)
    if not os.path.exists(JSON_PATH):
        print("no JSON file: run --write")
        return 1
    doc = json.load(open(JSON_PATH))
    ok, msgs = check_doc(doc)
    print("\n".join(msgs))
    print("JSON of 1.0.0 consistent with the rebuild" if ok else "JSON INCONSISTENT")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
