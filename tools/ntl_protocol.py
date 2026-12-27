#!/usr/bin/env python3
"""NTL 1.0.0 reference implementation in Python.

Written from the specification `spec/` alone (protocol.md,
crypto.md, messages.md, registry.md, state.md, api.md, gatt.md, ieee802154.md).
It is the common core of the tools of this folder:

    ntl_peer.py               the battery device (reference peer)
    ntl_wired_peer.py         the wired device (reference peer)
    ntl_test_round.py         the test runner: one round per pair, expected vs measured
    make_registry_changes.py  signed registry changes (good and wrong ones)
    attack154.py              the attack cases of 1.0.0 over IEEE 802.15.4

Nothing here reads the C code of the firmware.  Every octet layout, order and
size is a table of the specification and carries its requirement number:

  broadcast            24 octets, DEF-M-1, REQ-M-1, REQ-M-7
  read                 0 (BLE) or 0x01 (802.15.4), DEF-M-7
  nonce message        21 octets, DEF-M-2, REQ-M-41
  data                 36 + n, DEF-M-4, REQ-M-19
  ACK                  18, DEF-M-5, REQ-M-32
  fetched data         30 + n, DEF-M-8, REQ-M-53, REQ-M-54 ("not ready")
  last ACK             16, DEF-M-9, REQ-M-59
  refusal byte         1, DEF-M-6, REQ-M-38
  registry file        10 + 54/70 per entry, DEF-R-1, DEF-R-2
  signed change        6 + the k entries + 64, DEF-R-5, REQ-R-16, REQ-C-13

The two state machines (state.md 6.1, 6.2) are `WiredDevice` and
`BatteryDevice`; `SimLink` plays the binding in process (`BleBinding` with a
piece size, `Ieee154Binding` with 103-octet pieces).

Requires Python 3 and `cryptography` (AES-GCM, AES-CMAC, P-256 ECDH and ECDSA).
"""
from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.cmac import CMAC

# ---------------------------------------------------------------- constants (REQ-K-1)

SPEC_VERSION = "1.0.0"
PROTOCOL_VERSION = 0x01

MAX_SESSIONS = 1
MAX_NONCE_ISSUES_PER_EXCHANGE = 1
CHALLENGE_LEN = 8
NONCE_LEN = 12
DATA_OVERHEAD = 36
FETCH_OVERHEAD = 30
MAX_PAYLOAD = 65535
MAX_APP_MESSAGE_NUMBER = 65534
REGISTRY_UPDATE_MESSAGE_NUMBER = 65535

BROADCAST_LEN = 24
NONCE_MESSAGE_LEN = 21
NONCE_CODE_INPUT_LEN = 14
ACK_LEN = 18
ACK8_LEN = 16
HELD_LEN = 28                       # DEF-M-10: H (12) || tag (16), the ACK without a download
HELD_NONCE_LEN = 12                 # REQ-N-17: the `H` of that message
HELD_AAD_LEN = 19                   # REQ-M-66: 0x06 || u32le(batteryId) || B || number(2)
REFUSAL_LEN = 1
SIG_LEN = 64
READ_REQUEST_OCTET = 0x01
READ_REQUEST_LEN = 1

# crypto.md REQ-C-3, REQ-C-13
HKDF_INFO_BW = b"NTL-v1 B-to-W"
HKDF_INFO_WB = b"NTL-v1 W-to-B"
REGISTRY_SIGN_LABEL = b"NTL-v1 registry"

# registry.md DEF-R-1, DEF-R-2
REGISTRY_MAGIC = b"NTLR"
REGISTRY_FORMAT_VERSION = 0x02
REGISTRY_HEADER_LEN = 10
ENTRY_BATTERY_LEN = 54
ENTRY_WIRED_LEN = 70
ROLE_WIRED = 0
ROLE_BATTERY = 1
CHANGE_HEAD_LEN = 6                      # from version 2 + to version 2 + count k 2 (DEF-R-5)
CHANGE_ENTRY_MIN_LEN = 5                 # u8(operation) || u32be(deviceId), a remove

# messages.md 3.8 refusal byte
REFUSAL_BAD_TAG = 0x01
REFUSAL_UNKNOWN_DEVICE = 0x02
REFUSAL_BAD_STATE = 0x03

# state.md REQ-S-8 outcome values (DEF-13).  0x05 TOO_LARGE does not exist.
OUTCOME_VALUES = {
    "OK": 0x00,
    "BAD_TAG": 0x01,
    "UNKNOWN_DEVICE": 0x02,
    "BAD_STATE": 0x03,
    "BAD_NONCE": 0x04,
    "UNSUPPORTED_VERSION": 0x06,
    "NOT_READY": 0x07,
    "TIMEOUT": 0x0100,
    "DISCONNECTED": 0x0101,
    "CANCELLED": 0x0102,
    "RADIO": 0x0103,
    "PROTOCOL": 0x0104,
}
OUTCOME_NAMES = {v: k for k, v in OUTCOME_VALUES.items()}
#: reserved values, never produced (REQ-S-8)
OUTCOME_REMOVED = {0x05: "TOO_LARGE"}

# messages.md 3.2 verdicts of REQ-M-7 (REQ-M-8)
VERDICTS = ("ACCEPT", "BAD_LENGTH", "UNKNOWN_DEVICE", "BAD_MAC")

# state.md DEF-S-1 / DEF-S-2
WIRED_STATES = ("BROADCASTING", "EXCHANGE_OPEN", "NONCE_ISSUED", "RECEIVING",
                "VALIDATED", "ACK_SENT", "FETCHING", "REJECTED")
BATTERY_STATES = ("LISTENING", "CANDIDATE", "READ_NONCE", "SENDING", "WAIT_ACK",
                  "READ_FETCH", "DONE", "END_EXCHANGE", "COOLDOWN")

# gatt.md 5.3 for the BLE binding; ieee802154.md REQ-I-9 for 802.15.4
BLE_MIN_MTU = 67
BLE_MAX_PIECE = 512
IEEE154_MAX_PIECE = 103
DEFAULT_WIRED_SETUP_TIMEOUT_MS = 30000       # REQ-S-3
DEFAULT_WIRED_IDLE_TIMEOUT_MS = 10000


def outcome_value(name: str) -> int:
    return OUTCOME_VALUES[name]


def outcome_name(value: int) -> str:
    return OUTCOME_NAMES.get(value, OUTCOME_REMOVED.get(value, "0x%04x" % value))


# ---------------------------------------------------------------- byte order (DEF-2)

def u8(v: int) -> bytes:
    return int(v).to_bytes(1, "little")


def u16le(v: int) -> bytes:
    return int(v & 0xFFFF).to_bytes(2, "little")


def u32le(v: int) -> bytes:
    return int(v & 0xFFFFFFFF).to_bytes(4, "little")


def i32le(v: int) -> bytes:
    return int(v).to_bytes(4, "little", signed=True)


def u32be(v: int) -> bytes:
    return int(v & 0xFFFFFFFF).to_bytes(4, "big")


def u16be(v: int) -> bytes:
    return int(v & 0xFFFF).to_bytes(2, "big")


def le16(b: bytes, off: int = 0) -> int:
    return int.from_bytes(b[off:off + 2], "little")


def le32(b: bytes, off: int = 0) -> int:
    return int.from_bytes(b[off:off + 4], "little")


def be32(b: bytes, off: int = 0) -> int:
    return int.from_bytes(b[off:off + 4], "big")


def i32_at(b: bytes, off: int) -> int:
    return int.from_bytes(b[off:off + 4], "little", signed=True)


# ---------------------------------------------------------------- primitives (crypto.md)

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def cmac16(key: bytes, message: bytes) -> bytes:
    c = CMAC(algorithms.AES(key))
    c.update(message)
    return c.finalize()


def cmac8(key: bytes, message: bytes) -> bytes:
    """REQ-M-1, REQ-M-41: the first 8 octets of the AES-128-CMAC."""
    return cmac16(key, message)[:8]


def _hmac(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return _hmac(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = _hmac(prk, t + info + bytes([counter]))
        out += t
        counter += 1
    return out[:length]


def key_schedule(z: bytes):
    """REQ-C-3: (PRK, K_BW, K_WB) from Z; salt 0x00^32 and the two NTL-v1 strings."""
    if len(z) != 32:
        raise ValueError("Z must be 32 octets")
    if z == bytes(32):
        raise ValueError("Z is all zero: the agreement must be refused (REQ-C-2)")
    prk = hkdf_extract(bytes(32), z)
    return prk, hkdf_expand(prk, HKDF_INFO_BW, 16), hkdf_expand(prk, HKDF_INFO_WB, 16)


def decompress_point(point33: bytes):
    """REQ-R-6: the SEC1 compressed P-256 point -> public key object.  Raises ValueError."""
    if len(point33) != 33 or point33[0] not in (0x02, 0x03):
        raise ValueError("not a compressed P-256 point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes(point33))
    except ValueError as exc:
        raise ValueError("point is not on P-256: %s" % exc) from exc


def private_from_scalar(scalar: bytes):
    if len(scalar) != 32:
        raise ValueError("a private scalar is 32 octets")
    return ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1())


def public_compressed(priv) -> bytes:
    nums = priv.public_key().public_numbers()
    return bytes([2 + (nums.y & 1)]) + nums.x.to_bytes(32, "big")


def ecdh_shared(priv, peer_point33: bytes) -> bytes:
    """REQ-C-2: Z = x([d]Q), 32 octets big-endian."""
    z = priv.exchange(ec.ECDH(), decompress_point(peer_point33))
    if len(z) != 32 or z == bytes(32):
        raise ValueError("bad shared secret")
    return z


def keys_for_pair(own_priv, peer_point33: bytes):
    """(K_BW, K_WB) of the pair: own private key and the peer's public key."""
    return key_schedule(ecdh_shared(own_priv, peer_point33))[1:]


def aead_seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_open(key: bytes, nonce: bytes, aad: bytes, ciphertext_and_tag: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext_and_tag, aad)


def ecdsa_sign(priv, message: bytes) -> bytes:
    """REQ-C-13: ECDSA P-256 / SHA-256 over message, 64 octets r || s."""
    der = priv.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_verify(platform_point33: bytes, message: bytes, sig64: bytes) -> bool:
    if len(sig64) != SIG_LEN:
        return False
    try:
        pub = decompress_point(platform_point33)
    except ValueError:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r == 0 or s == 0:
        return False
    try:
        pub.verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------- registry (registry.md)

class RegistryError(ValueError):
    """A registry file (or a change body) that REQ-R-1 ... REQ-R-6 reject."""


class Entry:
    __slots__ = ("device_id", "role", "public_key", "binding_record", "broadcast_key")

    def __init__(self, device_id: int, role: int, public_key: bytes, binding_record: bytes,
                 broadcast_key: bytes | None = None):
        self.device_id = int(device_id)
        self.role = int(role)
        self.public_key = bytes(public_key)
        self.binding_record = bytes(binding_record)
        self.broadcast_key = None if broadcast_key is None else bytes(broadcast_key)

    @property
    def role_name(self) -> str:
        return "wired" if self.role == ROLE_WIRED else "battery"

    @property
    def length(self) -> int:
        return ENTRY_WIRED_LEN if self.role == ROLE_WIRED else ENTRY_BATTERY_LEN

    def encode(self) -> bytes:
        out = u32be(self.device_id) + u8(self.role) + self.public_key + self.binding_record
        if self.role == ROLE_WIRED:
            if self.broadcast_key is None or len(self.broadcast_key) != 16:
                raise RegistryError("a wired entry needs a 16-octet broadcastKey (REQ-R-2)")
            out += self.broadcast_key
        elif self.broadcast_key is not None:
            raise RegistryError("a battery entry has no broadcastKey (REQ-R-4)")
        return out

    def __repr__(self):
        return "Entry(%d, %s)" % (self.device_id, self.role_name)


def entry_decode(data: bytes, off: int = 0) -> tuple[Entry, int]:
    """Decode one entry at off; returns (entry, length).  Raises RegistryError."""
    if len(data) - off < 5:
        raise RegistryError("entry truncated")
    device_id = be32(data, off)
    role = data[off + 4]
    if device_id == 0:
        raise RegistryError("device ID 0 (REQ-R-3)")
    if role not in (ROLE_WIRED, ROLE_BATTERY):
        raise RegistryError("role octet %d (REQ-R-3)" % role)
    length = ENTRY_WIRED_LEN if role == ROLE_WIRED else ENTRY_BATTERY_LEN
    if len(data) - off < length:
        raise RegistryError("entry truncated")
    body = data[off:off + length]
    pub = body[5:38]
    record = body[38:54]
    try:
        decompress_point(pub)
    except ValueError as exc:
        raise RegistryError("public key: %s (REQ-R-6)" % exc) from exc
    if role == ROLE_BATTERY:
        if record != bytes(16):
            raise RegistryError("battery entry record is not zero (REQ-R-4)")
        return Entry(device_id, role, pub, record, None), length
    return Entry(device_id, role, pub, record, body[54:70]), length


class Registry:
    """A registry file (DEF-R-1): version and entries in ascending device-ID order."""

    def __init__(self, version: int, entries: list[Entry]):
        self.version = int(version) & 0xFFFF
        self.entries = list(entries)

    @classmethod
    def parse(cls, data: bytes) -> "Registry":
        if len(data) < REGISTRY_HEADER_LEN:
            raise RegistryError("shorter than the 10-octet header (REQ-R-1)")
        if data[0:4] != REGISTRY_MAGIC:
            raise RegistryError("magic is not NTLR (REQ-R-1)")
        if data[4] != REGISTRY_FORMAT_VERSION:
            raise RegistryError("format version %d (REQ-R-1)" % data[4])
        if data[5] != 0x00:
            raise RegistryError("reserved octet not 0 (REQ-R-1)")
        version = int.from_bytes(data[6:8], "big")
        count = int.from_bytes(data[8:10], "big")
        entries = []
        off = REGISTRY_HEADER_LEN
        last_id = 0
        for _ in range(count):
            entry, length = entry_decode(data, off)
            if entry.device_id <= last_id:
                raise RegistryError("device IDs not strictly increasing (REQ-R-2)")
            last_id = entry.device_id
            entries.append(entry)
            off += length
        if off != len(data):
            raise RegistryError("length is not 10 + the entries (REQ-R-1)")
        return cls(version, entries)

    def encode(self) -> bytes:
        out = REGISTRY_MAGIC + u8(REGISTRY_FORMAT_VERSION) + u8(0) + u16be(self.version) \
            + u16be(len(self.entries))
        for e in self.entries:
            out += e.encode()
        return out

    def lookup(self, device_id: int, role: int | None = None) -> Entry | None:
        """REQ-R-7: the entry of that ID, and only with the role the caller needs."""
        for e in self.entries:
            if e.device_id == device_id:
                if role is not None and e.role != role:
                    return None
                return e
        return None

    def copy(self) -> "Registry":
        return Registry(self.version, [
            Entry(e.device_id, e.role, e.public_key, e.binding_record, e.broadcast_key)
            for e in self.entries])

    # editing (REQ-R-15); a failed operation raises RegistryError
    def _replace(self, entry: Entry) -> "Registry":
        if self.lookup(entry.device_id) is None:
            raise RegistryError("no entry of device %d" % entry.device_id)
        out = self.copy()
        out.entries = [entry if e.device_id == entry.device_id else e for e in out.entries]
        return out

    def _add(self, entry: Entry) -> "Registry":
        if self.lookup(entry.device_id) is not None:
            raise RegistryError("device %d already present" % entry.device_id)
        out = self.copy()
        out.entries.append(entry)
        out.entries.sort(key=lambda e: e.device_id)
        return out

    def _remove(self, device_id: int) -> "Registry":
        if self.lookup(device_id) is None:
            raise RegistryError("no entry of device %d" % device_id)
        out = self.copy()
        out.entries = [e for e in out.entries if e.device_id != device_id]
        return out

    def __len__(self):
        return len(self.entries)

    def __repr__(self):
        return "Registry(v%d, %d entries)" % (self.version, len(self.entries))


def is_newer(a: int, b: int) -> bool:
    """REQ-R-8: serial-number comparison, a strictly newer than b; the tie is 'not newer'."""
    d = (a - b) % 0x10000
    return 0 < d < 0x8000


# ---------------------------------------------------------------- signed changes (registry.md 4.6)

class ChangeError(ValueError):
    """A change list that cannot be parsed (not a failed change)."""


class ChangeEntry:
    """One entry of a change of DEF-R-5: u8(operation) || body."""

    __slots__ = ("operation", "body", "entry", "raw")

    def __init__(self, operation, body, entry=None, raw=None):
        self.operation = int(operation)
        self.body = bytes(body)
        self.entry = entry
        self.raw = bytes(raw) if raw is not None else u8(self.operation) + self.body

    @property
    def operation_name(self) -> str:
        return {1: "add", 2: "replace", 3: "remove"}.get(self.operation, "?")

    @property
    def device_id(self) -> int:
        """The device the entry names: the entry's own ID, or the body's (a remove)."""
        return self.entry.device_id if self.entry is not None else be32(self.body, 0)

    @property
    def length(self) -> int:
        return len(self.raw)

    def __repr__(self):
        return "ChangeEntry(%s %d)" % (self.operation_name, self.device_id)


class SignedChange:
    """A signed change of DEF-R-5: u16le(n) || u16le(n + 1) || u16le(k) || entries || signature."""

    __slots__ = ("from_version", "to_version", "count", "entries", "signature", "raw")

    def __init__(self, from_version, to_version, entries, signature, raw, count=None):
        self.from_version = from_version
        self.to_version = to_version
        self.entries = list(entries)
        self.count = len(self.entries) if count is None else int(count)
        self.signature = signature
        self.raw = raw

    @property
    def length(self) -> int:
        return len(self.raw)

    @property
    def change(self) -> bytes:
        """The change of DEF-R-5: u16le(k) || entry(1) || ... || entry(k)."""
        return self.raw[4:len(self.raw) - SIG_LEN]

    @property
    def sig_input(self) -> bytes:
        """REQ-R-16: label || u16le(from) || u16le(to) || u16le(k) || the k entries."""
        return REGISTRY_SIGN_LABEL + u16le(self.from_version) + u16le(self.to_version) + self.change

    @property
    def device_ids(self) -> list:
        return [e.device_id for e in self.entries]

    def verify(self, platform_point33: bytes) -> bool:
        return ecdsa_verify(platform_point33, self.sig_input, self.signature)

    def __repr__(self):
        return "SignedChange(%d->%d, %d entries, %d octets)" % (
            self.from_version, self.to_version, self.count, self.length)


def change_body(operation: int, entry: Entry | None = None, device_id: int | None = None) -> bytes:
    """DEF-R-5: the body of one entry of a change."""
    if operation in (1, 2):
        if entry is None:
            raise ValueError("add/replace needs an entry")
        return entry.encode()
    if operation == 3:
        if device_id is None:
            raise ValueError("remove needs a device ID")
        return u32be(device_id)
    raise ValueError("operation %r" % operation)


def change_entry(operation: int, entry: Entry | None = None, device_id: int | None = None) -> ChangeEntry:
    """One entry of a change: u8(operation) || body (DEF-R-5)."""
    body = change_body(operation, entry, device_id)
    return ChangeEntry(operation, body, entry, u8(operation) + body)


def change_octets(entries) -> bytes:
    """The change of DEF-R-5 without its signature: u16le(k) || entry(1) || ... || entry(k)."""
    raws = [e.raw if isinstance(e, ChangeEntry) else bytes(e) for e in entries]
    return u16le(len(raws)) + b"".join(raws)


def change_sig_input(from_version: int, change: bytes, to_version: int | None = None) -> bytes:
    to_version = (from_version + 1) & 0xFFFF if to_version is None else to_version
    return REGISTRY_SIGN_LABEL + u16le(from_version) + u16le(to_version) + change


def signed_change_bytes(platform_priv, from_version: int, entries, to_version: int | None = None) -> bytes:
    """One signed change: u16le(n) || u16le(n + 1) || change || signature (DEF-R-5)."""
    to_version = (from_version + 1) & 0xFFFF if to_version is None else to_version
    change = change_octets(entries)
    sig = ecdsa_sign(platform_priv, change_sig_input(from_version, change, to_version))
    return u16le(from_version) + u16le(to_version) + change + sig


def change_length_at(data: bytes, off: int) -> int:
    """Self-delimiting length of the signed change at off (REQ-R-20): 6 + the k entries + 64."""
    if len(data) - off < CHANGE_HEAD_LEN:
        raise ChangeError("change cut short at offset %d" % off)
    count = le16(data, off + 4)
    if count == 0:
        raise ChangeError("a change holds at least one entry (REQ-R-15)")
    pos = off + CHANGE_HEAD_LEN
    for i in range(count):
        if len(data) - pos < CHANGE_ENTRY_MIN_LEN:
            raise ChangeError("a change is cut short at offset %d" % off)
        operation = data[pos]
        if operation in (1, 2):
            if len(data) - pos < 6:
                raise ChangeError("a change is cut short at offset %d" % off)
            role = data[pos + 5]
            if role == ROLE_WIRED:
                body_len = 1 + ENTRY_WIRED_LEN
            elif role == ROLE_BATTERY:
                body_len = 1 + ENTRY_BATTERY_LEN
            else:
                raise ChangeError("role octet %d in entry %d of a change" % (role, i))
        elif operation == 3:
            body_len = 5
        else:
            raise ChangeError("operation %d in entry %d of a change" % (operation, i))
        if len(data) - pos < body_len:
            raise ChangeError("a change is cut short at offset %d" % off)
        pos += body_len
    return (pos - off) + SIG_LEN


def parse_change_at(data: bytes, off: int) -> SignedChange:
    """One signed change at off, split into its entries; no rule of REQ-R-15 .. REQ-R-17 is
    applied here (that is apply_changes).  Raises ChangeError on the octets alone."""
    length = change_length_at(data, off)
    if off + length > len(data):
        raise ChangeError("a change is cut short at offset %d" % off)
    raw = data[off:off + length]
    count = le16(raw, 4)
    entries = []
    pos = CHANGE_HEAD_LEN
    for _ in range(count):
        operation = raw[pos]
        if operation in (1, 2):
            body_len = 1 + (ENTRY_WIRED_LEN if raw[pos + 5] == ROLE_WIRED else ENTRY_BATTERY_LEN)
        else:
            body_len = 5
        body = raw[pos + 1:pos + body_len]
        entry = None
        if operation in (1, 2):
            try:
                entry, _ = entry_decode(body, 0)
            except RegistryError:
                entry = None
        entries.append(ChangeEntry(operation, body, entry, raw[pos:pos + body_len]))
        pos += body_len
    return SignedChange(le16(raw, 0), le16(raw, 2), entries, raw[length - SIG_LEN:], raw, count)


def parse_change_list(data: bytes) -> list[SignedChange]:
    """Parse a list of changes (DEF-R-6, REQ-R-20) structurally; no signature, no version and
    no entry rule is checked here (that is REQ-R-17 in apply_changes)."""
    out = []
    off = 0
    while off < len(data):
        sc = parse_change_at(data, off)
        out.append(sc)
        off += sc.length
    return out


def apply_changes(registry: Registry, platform_point33: bytes, data: bytes,
                  commit=None) -> tuple[Registry, int, int, str]:
    """REQ-R-17: apply the changes of a list, one after the other, from the registry's version.

    All or nothing for each change: the versions, the signature and every entry are checked
    before anything is changed; if one entry fails, nothing of the change is applied.  Stops at
    the first change that fails and keeps the changes already applied.  `commit(file, version)`
    is the store's one atomic write (REQ-R-18); a False return is a store failure.
    Returns (registry, applied, octets consumed, error text or "").
    """
    reg = registry
    applied = 0
    off = 0
    while off < len(data):
        try:
            sc = parse_change_at(data, off)
        except ChangeError as exc:
            return reg, applied, off, "structure: %s" % exc
        if sc.from_version != reg.version:
            return reg, applied, off, "from version %d is not the device's %d" % (
                sc.from_version, reg.version)
        if sc.to_version != (sc.from_version + 1) & 0xFFFF:
            return reg, applied, off, "to version %d is not from + 1" % sc.to_version
        if not sc.verify(platform_point33):
            return reg, applied, off, "the signature does not verify"
        ids = sc.device_ids
        for a, b in zip(ids, ids[1:]):
            if b <= a:
                return reg, applied, off, "entries not in strictly ascending device-ID order (%d, %d)" % (a, b)
        new_reg = reg
        for e in sc.entries:
            if e.operation in (1, 2) and e.entry is None:
                return reg, applied, off, "body: entry of device %d is not a valid registry entry (REQ-R-15)" % e.device_id
            try:
                if e.operation == 1:
                    new_reg = new_reg._add(e.entry)
                elif e.operation == 2:
                    new_reg = new_reg._replace(e.entry)
                else:
                    new_reg = new_reg._remove(be32(e.body, 0))
            except RegistryError as exc:
                return reg, applied, off, "operation not possible: %s" % exc
        new_reg.version = (sc.from_version + 1) & 0xFFFF
        if commit is not None and not commit(new_reg.encode(), new_reg.version):
            return reg, applied, off, "the store failed"
        reg = new_reg
        applied += 1
        off += sc.length
    return reg, applied, off, ""


# ---------------------------------------------------------------- messages (messages.md)

def broadcast_encode(k_bc: bytes, wired_id: int, time: int, lat_e4: int, lon_e4: int) -> bytes:
    """DEF-M-1, REQ-M-1: 24 octets, code = AES-CMAC(K_bc, first 16)[0:8]."""
    first16 = u32le(wired_id) + u32le(time) + i32le(lat_e4) + i32le(lon_e4)
    return first16 + cmac8(k_bc, first16)


def broadcast_fields(payload: bytes) -> dict | None:
    if len(payload) != BROADCAST_LEN:
        return None
    return {"wired_id": le32(payload, 0), "time": le32(payload, 4),
            "latitude_e4": i32_at(payload, 8), "longitude_e4": i32_at(payload, 12),
            "code": payload[16:24]}


def broadcast_verdict(registry: Registry, payload: bytes) -> tuple[str, dict | None]:
    """REQ-M-7: length 24, known wired device, code verifies.  Returns (verdict, fields)."""
    if len(payload) != BROADCAST_LEN:
        return "BAD_LENGTH", None
    f = broadcast_fields(payload)
    entry = registry.lookup(f["wired_id"], ROLE_WIRED)
    if entry is None:
        return "UNKNOWN_DEVICE", f
    if not hmac.compare_digest(cmac8(entry.broadcast_key, payload[:16]), payload[16:24]):
        return "BAD_MAC", f
    return "ACCEPT", f


def nonce_code_input(wired_id: int, w: bytes, version: int = PROTOCOL_VERSION) -> bytes:
    """REQ-M-41: 0x04 || version || u32be(wiredId) || W, 14 octets."""
    return b"\x04" + u8(version) + u32be(wired_id) + bytes(w)


def nonce_message(k_bc: bytes, wired_id: int, w: bytes, version: int = PROTOCOL_VERSION) -> bytes:
    """DEF-M-2: 21 octets."""
    body = u8(version) + u32be(wired_id) + bytes(w)
    return body + cmac8(k_bc, b"\x04" + body)


def nonce_message_validate(entry: Entry, wired_id: int, message: bytes) -> tuple[str | None, bytes | None]:
    """REQ-M-13, in order: (outcome name or None, W)."""
    if len(message) != NONCE_MESSAGE_LEN:
        return "PROTOCOL", None
    if message[0] != PROTOCOL_VERSION:
        return "UNSUPPORTED_VERSION", None
    if be32(message, 1) != wired_id:
        return "BAD_NONCE", None
    code = cmac8(entry.broadcast_key, b"\x04" + message[:13])
    if not hmac.compare_digest(code, message[13:21]):
        return "BAD_NONCE", None
    return None, message[5:13]


def data_aad(battery_id: int, registry_version: int, wired_id: int, w: bytes,
             length: int) -> bytes:
    """REQ-M-19: 21 octets."""
    return b"\x01" + u32le(battery_id) + u16le(registry_version) + u32be(wired_id) + bytes(w) \
        + u16le(length)


def data_message(k_bw: bytes, battery_id: int, registry_version: int, b: bytes, payload: bytes,
                 wired_id: int, w: bytes) -> bytes:
    """DEF-M-4: 36 + n octets."""
    aad = data_aad(battery_id, registry_version, wired_id, w, len(payload))
    ct = aead_seal(k_bw, bytes(b), aad, bytes(payload))
    return u32le(battery_id) + u16le(registry_version) + bytes(b) + u16le(len(payload)) + ct


class MessageError(ValueError):
    """A message whose octets do not add up to the length its own fields announce."""


def data_message_open(k_bw: bytes, message: bytes, wired_id: int, w: bytes):
    """REQ-M-21 step 4: (payload, battery_id, registry_version, B).  Raises MessageError
    (length) or InvalidTag."""
    if len(message) < DATA_OVERHEAD:
        raise MessageError("shorter than 36 octets")
    battery_id = le32(message, 0)
    reg_version = le16(message, 4)
    b = message[6:18]
    length = le16(message, 18)
    if len(message) != DATA_OVERHEAD + length:
        raise MessageError("length %d is not 36 + %d" % (len(message), length))
    payload = aead_open(k_bw, b, data_aad(battery_id, reg_version, wired_id, w, length),
                        message[20:])
    return payload, battery_id, reg_version, b


def ack_aad(wired_id: int, w: bytes, payload: bytes, message_number: int) -> bytes:
    """REQ-M-32: 47 octets."""
    return b"\x02" + u32le(wired_id) + bytes(w) + sha256(payload) + u16le(message_number)


def ack_message(k_wb: bytes, b: bytes, wired_id: int, w: bytes, payload: bytes,
                message_number: int) -> bytes:
    """DEF-M-5: message number (2) || tag (16), 18 octets."""
    return u16le(message_number) + aead_seal(k_wb, bytes(b),
                                             ack_aad(wired_id, w, payload, message_number), b"")


def ack_verify(k_wb: bytes, message: bytes, b: bytes, wired_id: int, w: bytes,
               payload: bytes) -> int:
    """REQ-M-34: verifies the tag; returns the message number.  Raises MessageError or
    InvalidTag."""
    if len(message) != ACK_LEN:
        raise MessageError("an ACK is 18 octets")
    number = le16(message, 0)
    aead_open(k_wb, bytes(b), ack_aad(wired_id, w, payload, number), message[2:])
    return number


def fetched_aad(wired_id: int, battery_id: int, b: bytes, message_number: int,
                length: int) -> bytes:
    """REQ-M-53: 25 octets."""
    return b"\x03" + u32le(wired_id) + u32le(battery_id) + bytes(b) + u16le(message_number) \
        + u16le(length)


def fetched_message(k_wb: bytes, n: bytes, wired_id: int, battery_id: int, b: bytes,
                    message_number: int, payload: bytes) -> bytes:
    """DEF-M-8: N (12) || length (2) || ciphertext || tag, 30 + n octets."""
    ct = aead_seal(k_wb, bytes(n),
                   fetched_aad(wired_id, battery_id, b, message_number, len(payload)),
                   bytes(payload))
    return bytes(n) + u16le(len(payload)) + ct


def fetched_open(k_wb: bytes, message: bytes, wired_id: int, battery_id: int, b: bytes,
                 message_number: int) -> tuple[bytes, bytes]:
    """REQ-M-55: (payload, N).  Raises MessageError or InvalidTag."""
    if len(message) < FETCH_OVERHEAD:
        raise MessageError("shorter than 30 octets")
    n = message[0:12]
    length = le16(message, 12)
    if len(message) != FETCH_OVERHEAD + length:
        raise MessageError("length %d is not 30 + %d" % (len(message), length))
    payload = aead_open(k_wb, n, fetched_aad(wired_id, battery_id, b, message_number, length),
                        message[14:])
    return payload, n


def ack8_aad(battery_id: int, b: bytes, fetched_payload: bytes) -> bytes:
    """REQ-M-59: 49 octets."""
    return b"\x05" + u32le(battery_id) + bytes(b) + sha256(fetched_payload)


def ack8_message(k_bw: bytes, n: bytes, battery_id: int, b: bytes,
                 fetched_payload: bytes) -> bytes:
    return aead_seal(k_bw, bytes(n), ack8_aad(battery_id, b, fetched_payload), b"")


def ack8_verify(k_bw: bytes, message: bytes, n: bytes, battery_id: int, b: bytes,
                fetched_payload: bytes) -> bool:
    if len(message) != ACK8_LEN:
        return False
    try:
        aead_open(k_bw, bytes(n), ack8_aad(battery_id, b, fetched_payload), message)
        return True
    except Exception:
        return False


def held_aad(battery_id: int, b: bytes, message_number: int) -> bytes:
    """REQ-M-66, DEF-M-10: 19 octets, the AAD of the ACK without a download."""
    return b"\x06" + u32le(battery_id) + bytes(b) + u16le(message_number)


def held_message(k_bw: bytes, h: bytes, battery_id: int, b: bytes,
                 message_number: int) -> bytes:
    """DEF-M-10: H (12) || tag (16), 28 octets.  `H` is a random value of its own
    (REQ-N-17), never the `B` of the exchange."""
    return bytes(h) + aead_seal(k_bw, bytes(h), held_aad(battery_id, b, message_number), b"")


def held_verify(k_bw: bytes, message: bytes, battery_id: int, b: bytes,
                message_number: int) -> bool:
    """REQ-M-66: whether `message` is the ACK without a download of `message_number`.

    The 16-octet last ACK is not this message (the length tells them apart, REQ-M-66);
    `H` is the first 12 octets and the tag is checked under `K_BW` with the AAD of
    `held_aad`.
    """
    if len(message) != HELD_LEN:
        return False
    try:
        aead_open(k_bw, message[:HELD_NONCE_LEN],
                  held_aad(battery_id, b, message_number), message[HELD_NONCE_LEN:])
        return True
    except Exception:
        return False


def refusal_outcome(byte: int) -> str:
    """REQ-M-39: the battery's outcome for a 1-octet refusal byte."""
    return {REFUSAL_BAD_TAG: "BAD_TAG", REFUSAL_UNKNOWN_DEVICE: "UNKNOWN_DEVICE",
            REFUSAL_BAD_STATE: "BAD_STATE"}.get(byte, "PROTOCOL")


# ---------------------------------------------------------------- pieces (REQ-B-3, REQ-M-46)

def piece_count(length: int, max_piece: int) -> int:
    if max_piece < 1:
        raise ValueError("max_piece")
    return (length + max_piece - 1) // max_piece if length else 0


def pieces(message: bytes, max_piece: int) -> list[bytes]:
    return [message[i:i + max_piece] for i in range(0, len(message), max_piece)]


def characteristic_uuids(service_uuid: bytes) -> dict:
    """REQ-R-5: the three characteristic UUIDs: octet 15 of the service UUID = F1, F2, F3."""
    if len(service_uuid) != 16:
        raise ValueError("a service UUID is 16 octets")
    base = bytes(service_uuid[:15])
    return {"nonce": base + b"\xf1", "data": base + b"\xf2", "ack": base + b"\xf3"}


def ble_max_piece(mtu: int) -> int:
    """REQ-M-27: min(MTU - 3, 512)."""
    return min(mtu - 3, BLE_MAX_PIECE)


class Binding:
    """The binding's largest piece (REQ-BC-6) and the form of the read (REQ-BC-10)."""
    name = "?"
    pulled = True          # BLE: the nonce message and the fetched pieces answer a read

    def __init__(self, max_piece: int):
        if max_piece < 1:
            raise ValueError("max_piece")
        self.max_piece = max_piece

    def __repr__(self):
        return "%s(max_piece=%d)" % (self.name, self.max_piece)


class BleBinding(Binding):
    name = "BLE"
    pulled = True

    def __init__(self, mtu: int = 247):
        if mtu < BLE_MIN_MTU:
            raise ValueError("MTU %d is below the minimum 67 (REQ-M-28)" % mtu)
        super().__init__(ble_max_piece(mtu))
        self.mtu = mtu


class Ieee154Binding(Binding):
    name = "802.15.4"
    pulled = False

    def __init__(self):
        super().__init__(IEEE154_MAX_PIECE)


class PacketLoss(Exception):
    """The exchange was cut (the link is gone): what a dead connection looks like."""


# ---------------------------------------------------------------- the wired device (state.md 6.1)

class WiredDevice:
    """The wired device of state.md 6.1, one exchange record (REQ-S-2).

    Parameters (REQ-A-21): setup_timeout_ms 30 000 and idle_timeout_ms 10 000 by default
    (REQ-S-3), broadcast_period_ms, broadcast_restart_after_exchange_ms.
    """

    def __init__(self, own_id: int, private_key, registry: Registry,
                 platform_point33: bytes | None = None, time_fn=None, random_fn=None,
                 setup_timeout_ms: int = DEFAULT_WIRED_SETUP_TIMEOUT_MS,
                 idle_timeout_ms: int = DEFAULT_WIRED_IDLE_TIMEOUT_MS,
                 broadcast_period_ms: int = 1000,
                 broadcast_restart_after_exchange_ms: int = 2000):
        self.own_id = own_id
        self.private_key = private_key
        self.registry = registry.copy()
        self.platform_point33 = platform_point33
        self.time_fn = time_fn or (lambda: 1767225600)
        self.random = random_fn or os.urandom
        self.setup_timeout_ms = setup_timeout_ms
        self.idle_timeout_ms = idle_timeout_ms
        self.broadcast_period_ms = broadcast_period_ms
        self.broadcast_restart_after_exchange_ms = broadcast_restart_after_exchange_ms
        self.position = None                      # (lat_e4, lon_e4), REQ-A-20
        self.max_piece = IEEE154_MAX_PIECE        # the binding sets it (SimLink)
        self.offers: dict[int, tuple[int, bytes]] = {}
        self.withdraw_after_accept: set = set()     # doc/bench-commands.md `notready`
        self.kept_changes: list[bytes] = []
        # the exchange record (REQ-S-2)
        self.state = "BROADCASTING"
        self.peer = None
        self.w = None
        self.w_used = False
        self.buffer = b""
        self.battery_id = None
        self.registry_version = None
        self.b_value = None
        self.fetched = None            # (message_number, payload, N, message octets)
        self.fetched_sent = 0
        self.fetched_number = None
        self.delivered = []            # (battery_id, message_number, delivered)
        self.received = []             # (sender_id, payload, registry_version)
        self.last_activity = 0
        self.counters: dict[str, int] = {}

    def count(self, name: str):
        self.counters[name] = self.counters.get(name, 0) + 1

    def own_entry(self) -> Entry:
        e = self.registry.lookup(self.own_id, ROLE_WIRED)
        if e is None:
            raise ValueError("own entry is not a wired entry of the registry")
        return e

    def broadcast_payload(self, time: int | None = None, position=None) -> bytes:
        """REQ-M-6: only with a position; the time is the device's clock (DEF-4)."""
        if position is not None:
            self.position = position
        if self.position is None:
            raise ValueError("no position supplied (REQ-A-20, REQ-M-6)")
        t = self.time_fn() if time is None else time
        return broadcast_encode(self.own_entry().broadcast_key, self.own_id, t,
                                self.position[0], self.position[1])

    def keys_with(self, battery_id: int):
        entry = self.registry.lookup(battery_id, ROLE_BATTERY)
        if entry is None:
            return None
        return keys_for_pair(self.private_key, entry.public_key)

    # --- offers (REQ-A-23) and signed changes (REQ-A-24, REQ-R-19)
    def offer(self, battery_id: int, message_number: int, payload: bytes):
        """REQ-A-23: 0..65 535 octets.  A payload of 0 octets announces the message number
        while its payload is not ready yet: the ACK carries the number and every read is
        answered "not ready" (REQ-M-54).  A later offer with the same number supplies the
        payload, also while an exchange is open."""
        if not (1 <= message_number <= MAX_APP_MESSAGE_NUMBER):
            raise ValueError("message number %d is not 1..65534 (REQ-A-23)" % message_number)
        if not (0 <= len(payload) <= MAX_PAYLOAD):
            raise ValueError("an offered payload is 0..65535 octets (REQ-A-23)")
        self.offers[battery_id] = (message_number, bytes(payload))

    def withdraw_offer(self, battery_id: int):
        self.offers.pop(battery_id, None)

    def set_withdraw_after_accept(self, battery_id: int):
        """The bench command `notready`: offer, and withdraw the offer as
        soon as the data message of that battery device has been accepted (the ACK carried
        the number; the reads are then answered "not ready", REQ-M-54)."""
        self.withdraw_after_accept.add(int(battery_id))

    def give_registry_changes(self, data: bytes) -> str:
        """REQ-A-24: verify, apply (REQ-R-17), keep the changes that were applied (REQ-R-19)."""
        if self.platform_point33 is None:
            return "BAD_TAG"
        reg, applied, _consumed, err = apply_changes(self.registry, self.platform_point33, data)
        self.registry = reg
        kept, off = [], 0
        for _ in range(applied):
            length = change_length_at(data, off)
            kept.append(data[off:off + length])
            off += length
        self.kept_changes.extend(kept)
        if err:
            return "BAD_TAG" if "signature" in err else "BAD_STATE"
        return "OK"

    # --- the exchange (state.md 6.1)
    def open_exchange(self, peer):
        if self.state != "BROADCASTING":
            self.count("secondExchange")
            return False
        self.peer = peer
        self.state = "EXCHANGE_OPEN"
        self.w = None
        self.w_used = False
        self.buffer = b""
        self.battery_id = None
        self.registry_version = None
        self.b_value = None
        self.fetched = None
        self.fetched_sent = 0
        self.fetched_number = None
        return True

    def close_exchange(self):
        self.state = "BROADCASTING"
        self.peer = None
        self.w = None
        self.w_used = False
        self.buffer = b""
        self.fetched = None
        self.fetched_sent = 0
        self.fetched_number = None

    def _refuse(self, kind: str):
        """REQ-BC-7: a refusal command; BLE answers ATT_ERROR_RSP 0x80, 802.15.4 nothing."""
        self.count("refused")
        return ("refuse", kind)

    def on_request(self, kind: str = "NONCE_MESSAGE"):
        """A read: Requested(kind) on BLE, or the 1-octet request on 802.15.4 (REQ-S-1)."""
        if self.state == "EXCHANGE_OPEN":
            if kind != "NONCE_MESSAGE":
                return self._refuse(kind)
            w = self.random(CHALLENGE_LEN)
            if w is None or len(w) != CHALLENGE_LEN or w == bytes(CHALLENGE_LEN):
                return self._refuse("NOT_NOW")           # REQ-N-14, REQ-C-12
            self.w = bytes(w)
            self.w_used = False
            self.state = "NONCE_ISSUED"
            return ("NONCE_MESSAGE",
                    nonce_message(self.own_entry().broadcast_key, self.own_id, self.w))
        if self.state == "NONCE_ISSUED":
            self.count("secondNonceRead")
            return self._refuse("NOT_NOW")               # REQ-N-13
        if self.state == "RECEIVING":
            return self._refuse("NOT_NOW")
        if self.state == "ACK_SENT":
            if kind != "FETCHED_DATA" or self.fetched_number in (None, 0):
                return self._refuse("NOT_NOW")           # REQ-M-57, number 0
            payload = self._fetched_payload(self.battery_id, self.registry_version,
                                            self.fetched_number)
            if payload is None:
                return self._refuse("NOT_NOW")
            return self._start_fetch(payload)
        if self.state == "FETCHING":
            if kind != "FETCHED_DATA":
                return self._refuse(kind)
            if self.fetched is None:
                # REQ-M-66: after an accepted ACK without a download nothing more is sent
                # in this exchange and a read is refused NOT_NOW
                return self._refuse("NOT_NOW")
            if self.fetched[1] == b"":
                # REQ-M-56 (state.md 6.1): after a "not ready" the
                # wired device answers another read with another fetched-data message of the
                # same number with a new N: another "not ready", or the payload; the refusal
                # holds only after a message of length n >= 1 (REQ-M-57)
                payload = self._fetched_payload(self.battery_id, self.registry_version,
                                                self.fetched_number)
                if payload is None:
                    return self._refuse("NOT_NOW")
                return self._start_fetch(payload)
            return self._next_fetched_piece()
        if self.state == "REJECTED":
            return self._refuse("NOT_NOW")
        return self._refuse(kind)                         # BROADCASTING: no exchange

    def _start_fetch(self, payload: bytes):
        """REQ-N-16, REQ-M-53: a new N for every fetched-data message, a "not ready" included."""
        n = self.random(NONCE_LEN)
        if n is None or len(n) != NONCE_LEN or n == bytes(NONCE_LEN):
            return self._refuse("NOT_NOW")               # REQ-N-16, REQ-C-12
        msg = fetched_message(self.keys_with(self.battery_id)[1], n, self.own_id,
                              self.battery_id, self.b_value, self.fetched_number, payload)
        self.fetched = (self.fetched_number, payload, bytes(n), msg)
        self.fetched_sent = 0
        self.state = "FETCHING"
        return self._next_fetched_piece()

    def _next_fetched_piece(self):
        allp = pieces(self.fetched[3], self.max_piece)
        if self.fetched_sent >= len(allp):
            return self._refuse("NOT_NOW")               # REQ-M-57
        p = allp[self.fetched_sent]
        self.fetched_sent += 1
        return ("FETCHED_DATA", p)

    # --- data pieces
    def on_data_piece(self, piece: bytes):
        """MessageReceived(peer, DATA, piece): the rows of RECEIVING and the late data message
        in ACK_SENT, FETCHING and REJECTED."""
        if self.state == "BROADCASTING":
            return self._refuse("NOT_NOW")
        if self.state in ("ACK_SENT", "FETCHING", "REJECTED"):
            # a second data message in one exchange (REQ-S-1): collect it, refusal 3 at its end
            self.buffer += bytes(piece)
            mode = self._buffer_mode(self.buffer)
            if mode == "partial":
                return None
            if mode == "overrun":
                return self._reject(REFUSAL_BAD_TAG)
            return self._reject(REFUSAL_BAD_STATE)
        if self.state in ("EXCHANGE_OPEN", "NONCE_ISSUED", "RECEIVING"):
            self.buffer = bytes(piece) if self.state != "RECEIVING" else self.buffer + bytes(piece)
            self.state = "RECEIVING"
            mode = self._buffer_mode(self.buffer)
            if mode == "partial":
                return None
            if mode == "overrun":
                self.w_used = True
                return self._reject(REFUSAL_BAD_TAG)     # REQ-M-48
            return self._complete_data_message()
        return self._refuse("NOT_NOW")

    @staticmethod
    def _buffer_mode(buf: bytes) -> str:
        if len(buf) < 20:
            return "partial"
        total = DATA_OVERHEAD + le16(buf, 18)
        if len(buf) < total:
            return "partial"
        return "complete" if len(buf) == total else "overrun"

    def _reject(self, value: int):
        self.buffer = b""
        self.state = "REJECTED"
        self.count("refusal%d" % value)
        return ("refusal", value)

    def _complete_data_message(self):
        msg = self.buffer
        if len(msg) < DATA_OVERHEAD:
            return self._reject(REFUSAL_BAD_TAG)
        n = le16(msg, 18)
        if len(msg) != DATA_OVERHEAD + n:
            return self._reject(REFUSAL_BAD_TAG)          # REQ-M-21 step 1
        sender = le32(msg, 0)
        entry = self.registry.lookup(sender, ROLE_BATTERY)
        if entry is None:
            self.w_used = True
            return self._reject(REFUSAL_UNKNOWN_DEVICE)   # step 2
        if self.w is None or self.w_used:
            return self._reject(REFUSAL_BAD_STATE)        # step 3
        reg_version = le16(msg, 4)
        b = msg[6:18]
        try:
            k_bw, k_wb = keys_for_pair(self.private_key, entry.public_key)
            payload = aead_open(k_bw, b, data_aad(sender, reg_version, self.own_id, self.w, n),
                                msg[20:])
        except Exception:
            self.w_used = True
            return self._reject(REFUSAL_BAD_TAG)          # step 4
        # step 5: accepted
        self.w_used = True
        self.buffer = b""
        self.battery_id = sender
        self.registry_version = reg_version
        self.b_value = b
        self.received.append((sender, payload, reg_version))
        self.state = "VALIDATED"
        number = self._ack_number(sender, reg_version)
        ack = ack_message(k_wb, b, self.own_id, self.w, payload, number)
        if sender in self.withdraw_after_accept:
            # the bench `notready`: the offer is withdrawn as soon as the data message is
            # accepted, so the ACK carries the number and the reads answer "not ready"
            self.withdraw_after_accept.discard(sender)
            self.offers.pop(sender, None)
        self.fetched_number = number
        self.fetched = None
        self.state = "ACK_SENT"
        return ("ACK", ack)

    def _ack_number(self, battery_id: int, reg_version: int) -> int:
        """REQ-M-63: registry update first (65535), then the offered payload, else 0."""
        if is_newer(self.registry.version, reg_version) and self._changes_after(reg_version):
            return REGISTRY_UPDATE_MESSAGE_NUMBER
        offer = self.offers.get(battery_id)
        return offer[0] if offer is not None else 0

    def _changes_after(self, from_version: int) -> bytes:
        """REQ-R-20, REQ-R-21: the kept changes that follow from_version, oldest first, as many
        whole ones as fit in one fetched payload."""
        out = b""
        expect = from_version
        started = False
        for raw in self.kept_changes:
            sc = parse_change_list(raw)[0]
            if sc.from_version != expect:
                if not started:
                    # a change the battery device already has (older than its version): skip it
                    continue
                break                              # a gap: no change follows `expect`
            started = True
            if len(out) + len(raw) > MAX_PAYLOAD:
                break
            out += raw
            expect = (expect + 1) & 0xFFFF
        return out

    def _fetched_payload(self, battery_id: int, reg_version: int, number: int):
        """The payload of the fetched-data message of `number` right now (REQ-A-23, REQ-M-54).

        None: nothing to send (number 0, or no registry update for this battery version).
        b"": "not ready": the offer announces the number with 0 octets, or the offer was
        withdrawn or replaced by another number while the exchange is open (REQ-A-23).
        """
        if number == REGISTRY_UPDATE_MESSAGE_NUMBER:
            return self._changes_after(reg_version) or None
        if number == 0:
            return None
        offer = self.offers.get(battery_id)
        if offer is None or offer[0] != number:
            return b""                                    # withdrawn or replaced: not ready
        return offer[1]

    def on_last_ack(self, message: bytes):
        """REQ-M-60: the wired device's validation of the last ACK; reports the delivery
        (REQ-A-27)."""
        if self.state != "FETCHING" or self.fetched is None or self.battery_id is None:
            return None
        number, payload, n, _msg = self.fetched
        keys = self.keys_with(self.battery_id)
        ok = keys is not None and ack8_verify(keys[0], message, n, self.battery_id,
                                              self.b_value, payload)
        self.delivered.append((self.battery_id, number, ok))
        if ok:
            offer = self.offers.get(self.battery_id)
            if offer is not None and offer[0] == number:
                self.offers.pop(self.battery_id, None)
        return ok

    def on_held(self, message: bytes):
        """REQ-M-66: the wired device's check of the ACK without a download (DEF-M-10).

        Accepted only in `ACK_SENT`, after an ACK that carried a number of `1` to `65 534`
        and before any fetched-data message of this exchange was sent.  The tag is checked
        under `K_BW` of the battery device of the exchange, with the received `H` and the
        AAD `0x06 || u32le(batteryId) || B || message number(2)`.

        Verified: the payload of that number is delivered, once (REQ-A-27); the offer
        stops, and no read is answered in this exchange (`state.md` 6.1: `FETCHING`,
        with nothing to send).  Failed: nothing is delivered and the failure is reported
        as for a last ACK (REQ-M-60).  In any other state, or of another length than 28
        octets (16 is the last ACK), the message is dropped and changes nothing.
        """
        if self.state != "ACK_SENT" or self.battery_id is None:
            return None
        number = self.fetched_number
        if number is None or not (1 <= number <= MAX_APP_MESSAGE_NUMBER):
            return None
        if len(message) != HELD_LEN:
            return None
        keys = self.keys_with(self.battery_id)
        ok = keys is not None and held_verify(keys[0], message, self.battery_id,
                                              self.b_value, number)
        self.delivered.append((self.battery_id, number, ok))
        if ok:
            self.count("held")
            offer = self.offers.get(self.battery_id)
            if offer is not None and offer[0] == number:
                self.offers.pop(self.battery_id, None)
            self.fetched = None
            self.state = "FETCHING"
        return ok


# ---------------------------------------------------------------- the battery device (state.md 6.2)

class BatteryDevice:
    """The battery device of state.md 6.2.  `submit(payload, link, wired_id)` runs one exchange.

    Its parameters (REQ-A-21) are the prototype values where a value is needed for a test
    tool; they are values of this tool, not rules of the protocol.
    """

    def __init__(self, own_id: int, private_key, registry: Registry,
                 platform_point33: bytes | None = None, random_fn=None,
                 read_timeout_ms: int = 5000, write_timeout_ms: int = 5000,
                 ack_timeout_ms: int = 5000, cooldown_ms: int = 8000, retry_max: int = 2,
                 backoff_ms: tuple = (2000, 4000), not_ready_max: int = 2,
                 not_ready_wait_ms: int = 2000):
        self.own_id = own_id
        self.private_key = private_key
        self.registry = registry.copy()
        self.platform_point33 = platform_point33
        self.random = random_fn or os.urandom
        self.read_timeout_ms = read_timeout_ms
        self.write_timeout_ms = write_timeout_ms
        self.ack_timeout_ms = ack_timeout_ms
        self.cooldown_ms = cooldown_ms
        self.retry_max = retry_max
        self.backoff_ms = tuple(backoff_ms)
        if retry_max < 0:
            raise ValueError("retryMax is a count, 0 = no retry (REQ-A-21)")
        if len(self.backoff_ms) != int(retry_max):
            raise ValueError("backoffMs has retryMax entries (REQ-A-21: %d, got %d)"
                             % (retry_max, len(self.backoff_ms)))
        self.not_ready_max = not_ready_max
        self.not_ready_wait_ms = not_ready_wait_ms
        self.state = "LISTENING"
        self.counters: dict[str, int] = {}
        self.last_message_number = None      # the application's (REQ-A-25)
        self.fetched = []                    # (outcome, message_number, payload)
        self.broadcasts = []                 # (time, lat, lon) of accepted broadcasts
        self.pending = False
        self.ignore_repeats = True
        #: what the last exchange did, for the test runner
        self.last_exchange = {}

    def count(self, name: str):
        self.counters[name] = self.counters.get(name, 0) + 1

    def on_broadcast(self, payload: bytes):
        """REQ-M-7 and REQ-A-22: the verdict, and the time/position to the application."""
        verdict, fields = broadcast_verdict(self.registry, payload)
        self.count("verdict_" + verdict)
        if verdict == "ACCEPT":
            self.broadcasts.append((fields["time"], fields["latitude_e4"], fields["longitude_e4"]))
        return verdict, fields

    def submit(self, payload: bytes, link: "SimLink", wired_id: int) -> str:
        """REQ-A-2, REQ-S-10: one outcome per submission."""
        if len(payload) > MAX_PAYLOAD:
            raise ValueError("a payload is 0..65535 octets (REQ-A-5)")
        self.pending = True
        try:
            outcome = self._exchange(bytes(payload), link, wired_id)
        finally:
            self.pending = False
            self.state = "COOLDOWN"
            self.last_exchange["issued"] = link.data_pieces_sent > 0
            self.last_exchange["pieces_sent"] = link.data_pieces_sent
        return outcome

    def _draw(self, length: int):
        v = self.random(length)
        if v is None or len(v) != length or v == bytes(length):
            return None
        return bytes(v)

    def _exchange(self, payload: bytes, link: "SimLink", wired_id: int) -> str:
        info = {"pieces_push": 0, "pieces_fetch": 0, "message_number": None, "not_ready": 0,
                "built": False}
        self.last_exchange = info
        entry = self.registry.lookup(wired_id, ROLE_WIRED)
        if entry is None:
            return "UNKNOWN_DEVICE"
        k_bw, k_wb = keys_for_pair(self.private_key, entry.public_key)
        link.open(self, wired_id)
        self.state = "READ_NONCE"
        reply = link.battery_read("NONCE_MESSAGE")
        if reply is None:
            return "TIMEOUT"
        kind, data = reply
        if kind != "NONCE_MESSAGE":
            return "PROTOCOL"
        err, w = nonce_message_validate(entry, wired_id, data)
        if err:
            return err
        b = self._draw(NONCE_LEN)
        if b is None:
            return "PROTOCOL"
        msg = data_message(k_bw, self.own_id, self.registry.version, b, payload, wired_id, w)
        self.state = "SENDING"
        allp = pieces(msg, link.binding.max_piece)
        info["pieces_push"] = len(allp)
        info["built"] = True
        for i, p in enumerate(allp):
            res = link.battery_write_piece("DATA", p)
            if res == "refused_first" and i == 0:
                return "DISCONNECTED"                    # REQ-S-6: no octet issued
            if res == "failed":
                return "TIMEOUT" if link.timed_out else "DISCONNECTED"
        self.state = "WAIT_ACK"
        reply = link.battery_await_ack()
        if reply is None:
            return "TIMEOUT" if link.timed_out else "DISCONNECTED"
        kind, data = reply
        if kind == "refusal":
            return refusal_outcome(data)
        if kind != "ACK":
            return "PROTOCOL"
        try:
            number = ack_verify(k_wb, data, b, wired_id, w, payload)
        except InvalidTag:
            return "BAD_TAG"
        except MessageError:
            return "PROTOCOL"
        info["message_number"] = number
        self.state = "READ_FETCH"
        if number == 0:
            self.state = "DONE"
            return "OK"
        if number != REGISTRY_UPDATE_MESSAGE_NUMBER and not self._wants(number):
            # REQ-M-65: the application has this payload already: no read is sent; the ACK
            # without a download (DEF-M-10), 28 octets, once.  Its outcome stays OK.
            self.count("repeat_not_fetched")
            h = self._draw(HELD_NONCE_LEN)
            if h is None:
                # REQ-N-17, REQ-C-12: the generator failed at the draw of H: nothing is
                # sent and the exchange ends
                self.count("held_no_nonce")
                self.state = "DONE"
                return "OK"
            message = held_message(k_bw, h, self.own_id, b, number)
            self.count("held_sent")
            info["held"] = len(message)
            link.battery_send_held(message)
            self.state = "DONE"
            return "OK"
        reads_done = 0
        while True:
            reply = link.battery_read_fetched()
            if reply is None:
                return "TIMEOUT"
            kind, data = reply
            if kind != "FETCHED_DATA":
                return "PROTOCOL"
            length = le16(data, 12) if len(data) >= 14 else None
            try:
                fetched, n = fetched_open(k_wb, data, wired_id, self.own_id, b, number)
            except InvalidTag:
                return "BAD_TAG"
            except MessageError:
                return "PROTOCOL"
            info["pieces_fetch"] += piece_count(len(data), link.binding.max_piece)
            if length == 0 and len(data) == FETCH_OVERHEAD:
                self.count("not_ready")
                info["not_ready"] += 1
                if reads_done < self.not_ready_max:
                    reads_done += 1
                    self.count("not_ready_read_again")
                    continue
                self.fetched.append(("NOT_READY", number, None))
                self.state = "END_EXCHANGE"
                return "OK"
            if number == REGISTRY_UPDATE_MESSAGE_NUMBER:
                if self.platform_point33 is None:
                    return "BAD_TAG"
                reg, applied, _c, err = apply_changes(self.registry, self.platform_point33,
                                                      fetched)
                self.registry = reg
                info["applied"] = applied
                info["apply_error"] = err
                if err:
                    self.count("registry_change_failed")
            else:
                self.last_message_number = number
                self.fetched.append(("OK", number, fetched))
            link.battery_send_last_ack(ack8_message(k_bw, n, self.own_id, b, fetched))
            self.state = "DONE"
            return "OK"

    def _wants(self, number: int) -> bool:
        """REQ-A-25: asked before the read; the application does not want the number it received last."""
        return not (self.ignore_repeats and number == self.last_message_number)


def retry_decision(outcome: str, issued: bool, retry: int, retry_max: int,
                   backoff_ms, cooldown_ms: int):
    """REQ-S-6: (do_retry, wait_ms, retry_after) for one attempt of a submission.

    A retry is allowed only for a transport outcome (TIMEOUT, DISCONNECTED) and only while no
    octet of the data message has been issued (`issued` False: the states before the data
    message, or the first piece refused at once).  From the first piece on, every outcome is
    final: delivery unknown (REQ-A-8).
    """
    if outcome in ("TIMEOUT", "DISCONNECTED") and not issued and int(retry) < int(retry_max):
        after = int(retry) + 1
        return True, int(backoff_ms[after - 1]), after
    return False, int(cooldown_ms), 0


# ---------------------------------------------------------------- the simulation link
class SimLink:
    """The binding, in process: the battery's reads and writes reach the wired device and come
    back, with the binding's piece size and form of the read.

    `cut` ends the exchange in the middle (item 4):
        {"push_pieces": k}   the battery stops after k pieces of the data message
        {"fetch_pieces": k}  the wired device's fetched data arrives cut after k pieces
                             (BLE: k reads return nothing; 802.15.4: k pieces then nothing)
        {"drop_ack": True}   the ACK never arrives
        {"drop_last_ack": True}  the last ACK never arrives (REQ-M-61: it is not acknowledged)
    """

    def __init__(self, wired: WiredDevice, binding: Binding, cut: dict | None = None,
                 supply: tuple | None = None):
        self.wired = wired
        self.binding = binding
        self.cut = dict(cut or {})
        self.timed_out = False
        self.wired.max_piece = binding.max_piece
        self.log = []
        self.data_pieces_sent = 0
        self.supply = supply          # (after n "not ready" reads, the payload the platform gives)
        self.supply_done = supply is None
        self.fetch_reads = 0

    # -- helpers
    def open(self, battery: BatteryDevice, wired_id: int):
        self.wired.open_exchange("sim")
        self.log.append(("b", "open"))

    def _reply(self, reply):
        """The wired device's reply as the binding delivers it to the core, or None."""
        if reply is None:
            return None
        if reply[0] == "refuse":
            if self.binding.pulled:
                return ("refuse", reply[1])          # ATT_ERROR_RSP 0x80
            self.timed_out = True
            return None                              # 802.15.4: no frame (REQ-I-6)
        return (reply[0], reply[1])

    # -- the battery's operations
    def battery_read(self, kind: str):
        """Messages 2 and 6.  BLE: the read returns the nonce message (whole, 21 octets).
        802.15.4: the request frame 0x01; the wired device answers the nonce message."""
        reply = self.wired.on_request(kind)
        return self._reply(reply)

    def _fetch_cut_hit(self) -> bool:
        """One fetched-data piece has been delivered; is the exchange cut now?"""
        if self.cut.get("fetch_pieces") is not None:
            self.cut["fetch_pieces"] -= 1
            if self.cut["fetch_pieces"] < 0:
                self.timed_out = True
                return True
        return False

    def battery_read_fetched(self):
        """Message 6 after an ACK with a number: the fetched data, assembled by the binding.

        BLE: one read per piece (the first number+1 piece carries the length).
        802.15.4: one request and all the pieces back to back (REQ-I-13).
        """
        if self.cut.get("fetch_none"):
            self.timed_out = True
            return None
        if not self.supply_done and self.fetch_reads >= self.supply[0] \
                and self.wired.battery_id is not None and self.wired.fetched_number:
            # REQ-A-23: a later offer with the same number supplies the payload, also while an
            # exchange is open (TC-106)
            self.wired.offer(self.wired.battery_id, self.wired.fetched_number, self.supply[1])
            self.supply_done = True
        first = self._reply(self.wired.on_request("FETCHED_DATA"))
        self.fetch_reads += 1
        if first is None:
            return None
        if first[0] != "FETCHED_DATA":
            return first
        buf = first[1]
        if self._fetch_cut_hit():
            return None
        if self.binding.pulled:
            # one piece per read: read again until the length is known and complete
            while True:
                if len(buf) >= 14:
                    total = FETCH_OVERHEAD + le16(buf, 12)
                    if len(buf) >= total:
                        break
                nxt = self._reply(self.wired.on_request("FETCHED_DATA"))
                if nxt is None:
                    return None
                if nxt[0] != "FETCHED_DATA":
                    return nxt
                buf += nxt[1]
                if self._fetch_cut_hit():
                    return None
            return ("FETCHED_DATA", buf)
        # 802.15.4: all the pieces without a further request
        while True:
            total = FETCH_OVERHEAD + le16(buf, 12) if len(buf) >= 14 else None
            if total is not None and len(buf) >= total:
                break
            if self.wired.state != "FETCHING":
                break
            nxt = self._reply(self.wired.on_request("FETCHED_DATA"))
            if nxt is None or nxt[0] != "FETCHED_DATA":
                break
            buf += nxt[1]
            if self._fetch_cut_hit():
                return None
            if len(buf) > 400000:
                break
        return ("FETCHED_DATA", buf)

    def battery_write_piece(self, kind: str, piece: bytes):
        if self.cut.get("push_pieces") is not None:
            if self.cut["push_pieces"] <= 0:
                self.timed_out = True
                return "failed"
            self.cut["push_pieces"] -= 1
        self.log.append(("b->w", kind, len(piece)))
        self.data_pieces_sent += 1
        self._pending_reply = self.wired.on_data_piece(piece)
        return "sent"

    def battery_await_ack(self):
        if self.cut.get("drop_ack"):
            self.timed_out = True
            return None
        reply = getattr(self, "_pending_reply", None)
        r = self._reply(reply)
        if r is None:
            self.timed_out = True
            return None
        if r[0] == "ACK":
            return ("ACK", r[1])
        if r[0] == "refusal":
            return ("refusal", r[1])
        return (r[0], r[1])

    def battery_send_last_ack(self, message: bytes):
        """The last ACK (REQ-M-59).

        BLE (gatt.md 5.4): one write with response of 16 octets to the ack characteristic;
        another length is answered ATT_ERROR_RSP 0x0D, and 16 octets in any other state than
        FETCHING with all pieces of a message of length n >= 1 sent is answered 0x80 (no
        state change).  802.15.4: the last ACK frame (type 0x87, 16 octets).
        """
        self.log.append(("b->w", "ACK8", len(message)))
        if self.cut.get("drop_last_ack"):
            return None                     # the last ACK never arrives: not delivered
        if self.binding.pulled:
            if len(message) != ACK8_LEN:
                return ("att_error", 0x0D)
            if (self.wired.state != "FETCHING" or self.wired.fetched is None
                    or self.wired.fetched[1] == b""):
                return ("att_error", 0x80)
        return ("ok", self.wired.on_last_ack(message))

    def battery_send_held(self, message: bytes):
        """The ACK without a download (DEF-M-10, REQ-M-65); 28 octets.

        BLE (gatt.md 5.4, REQ-G-12): one write with response of 28 octets to the ack
        characteristic; any other length is answered ATT_ERROR_RSP 0x0D, and 28 octets in
        any state but ACK_SENT after an ACK with a number of 1 to 65 534 is answered 0x80
        (no state change; state.md 6.1).  802.15.4 (ieee802154.md 9.6): the frame of type
        0x87 with 28 octets; a verified message ends the exchange at once (ExchangeClosed,
        and the wired device broadcasts again after its delay), another 0x87 frame is
        dropped by the core and changes nothing.
        """
        self.log.append(("b->w", "HELD", len(message)))
        if self.binding.pulled:
            if len(message) != HELD_LEN:
                return ("att_error", 0x0D)
            if (self.wired.state != "ACK_SENT" or self.wired.fetched_number is None
                    or not (1 <= self.wired.fetched_number <= MAX_APP_MESSAGE_NUMBER)):
                return ("att_error", 0x80)
            return ("ok", self.wired.on_held(message))
        accepted = self.wired.on_held(message)
        if accepted:
            self.wired.close_exchange()
        return ("ok", accepted)


# ---------------------------------------------------------------- the demo credentials and vectors

SPEC_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "spec"))
VECTORS_PATH = SPEC_DIR + "/scripts/ntl-vectors.json"
#: the gattServiceUUID of the demo wired device (conformance.md 3, TC-21), RFC 4122 order
DEMO_SERVICE_UUID = bytes.fromhex("1234567812345678123456789abcdef0")
DEMO_SERVICE_UUID_DASHED = "12345678-1234-5678-1234-56789abcdef0"
DEMO_PAN_ID = 0x4E54
DEMO_WIRED_EXT = bytes.fromhex("a1a2a3a4a5a60065")
DEMO_BATTERY_EXT = bytes.fromhex("b1b2b3b4b5b600ca")


class Demo:
    """The demo credentials of conformance.md 2.1 and 3 (test credentials, SEC-14)."""

    def __init__(self, doc: dict):
        self.doc = doc
        self.wired_id = doc["demo"]["wiredId"]
        self.battery_id = doc["demo"]["batteryId"]
        self.time = doc["demo"]["time"]
        self.latitude_e4 = doc["demo"]["latitudeE4"]
        self.longitude_e4 = doc["demo"]["longitudeE4"]
        self.wired_pub = bytes.fromhex(doc["demo"]["wiredPublicKey"])
        self.battery_pub = bytes.fromhex(doc["demo"]["batteryPublicKey"])
        self.platform_pub = bytes.fromhex(doc["demo"]["platformPublicKey"])
        self.d_wired = private_from_scalar(bytes.fromhex(doc["keys"]["d_wired"]))
        self.d_battery = private_from_scalar(bytes.fromhex(doc["keys"]["d_battery"]))
        self.d_platform = private_from_scalar(bytes.fromhex(doc["keys"]["d_platform"]))
        self.k_bc = bytes.fromhex(doc["keys"]["K_bc"])
        self.k_bw = bytes.fromhex(doc["keys"]["K_BW"])
        self.k_wb = bytes.fromhex(doc["keys"]["K_WB"])
        self.z = bytes.fromhex(doc["keys"]["Z"])
        self.wired_ext = bytes.fromhex(doc["demo"]["wiredExt"])
        self.battery_ext = bytes.fromhex(doc["demo"]["batteryExt"])
        self.pan_id = int(doc["demo"]["panId"], 16)

    def registry(self, version: int = 5) -> Registry:
        """The demo registry of conformance.md 3 (TC-21): 101 wired, 202 battery, version 5."""
        return Registry(version, [
            Entry(self.wired_id, ROLE_WIRED, self.wired_pub, DEMO_SERVICE_UUID, self.k_bc),
            Entry(self.battery_id, ROLE_BATTERY, self.battery_pub, bytes(16), None),
        ])


def load_vectors(path: str = VECTORS_PATH) -> dict:
    import json
    with open(path) as f:
        return json.load(f)


def demo(path: str = VECTORS_PATH) -> Demo:
    return Demo(load_vectors(path))


def selftest_vectors(path: str = VECTORS_PATH) -> tuple[bool, list[str]]:
    """Rebuild every field of V1 .. V7 from the parts of the vectors and compare (item 1).

    Checks: the two public keys, Z, PRK, K_BW, K_WB from the demo scalars (REQ-C-2, REQ-C-3);
    the broadcast, the nonce message and its code input, the data message and its AAD, the
    ACK and its AAD, the fetched data and its AAD, the last ACK and its AAD, the ACK without
    a download and its AAD (DEF-M-10); the pieces of V3;
    the sizes (24, 21, 36 + n, 18, 30 + n, 16; 87 on BLE and 88 on 802.15.4 for V2); the
    signed changes of V6 (signature verifies, sizes 125 and 141; a remove 75) and of V7 (one
    change of four entries, 272 octets, its registry before and after; the seven negative
    cases of V7 each refused with nothing applied); the negative
    cases: one bit flipped in each field makes its check fail.
    """
    doc = load_vectors(path)
    d = Demo(doc)
    ok = True
    lines = []

    def check(cond, what):
        nonlocal ok
        lines.append(("   ok   " if cond else "   FAIL ") + what)
        if not cond:
            ok = False

    check(public_compressed(d.d_wired) == d.wired_pub, "wired public key from d_wired")
    check(public_compressed(d.d_battery) == d.battery_pub, "battery public key from d_battery")
    check(public_compressed(d.d_platform) == d.platform_pub, "platform public key from d_platform")
    z = ecdh_shared(d.d_wired, d.battery_pub)
    check(z == d.z, "Z from the wired private key and the battery public key")
    check(ecdh_shared(d.d_battery, d.wired_pub) == d.z, "Z the same the other way")
    prk, k_bw, k_wb = key_schedule(z)
    check(prk.hex() == doc["keys"]["PRK"], "PRK (HKDF-Extract, salt 0^32)")
    check(k_bw == d.k_bw, "K_BW with the info string NTL-v1 B-to-W")
    check(k_wb == d.k_wb, "K_WB with the info string NTL-v1 W-to-B")
    check(keys_for_pair(d.d_battery, d.wired_pub) == (d.k_bw, d.k_wb),
          "the pair's keys are the same from the battery side")

    for name, v in doc["vectors"].items():
        w = bytes.fromhex(v["W"])
        b = bytes.fromhex(v["B"])
        payload = bytes.fromhex(v["pushPayload"])
        bc = broadcast_encode(d.k_bc, d.wired_id, d.time, d.latitude_e4, d.longitude_e4)
        got = {
            "broadcast": bc,
            "nonceCodeInput": nonce_code_input(d.wired_id, w),
            "nonceMessage": nonce_message(d.k_bc, d.wired_id, w),
            "dataAad": data_aad(d.battery_id, v["registryVersion"], d.wired_id, w, len(payload)),
            "data": data_message(d.k_bw, d.battery_id, v["registryVersion"], b, payload,
                                 d.wired_id, w),
            "ackAad": ack_aad(d.wired_id, w, payload, v["messageNumber"]),
            "ack": ack_message(d.k_wb, b, d.wired_id, w, payload, v["messageNumber"]),
        }
        if "fetchedMessage" in v:
            n = bytes.fromhex(v["N"])
            fp = bytes.fromhex(v["fetchedPayload"])
            got["fetchedAad"] = fetched_aad(d.wired_id, d.battery_id, b, v["messageNumber"],
                                            len(fp))
            got["fetchedMessage"] = fetched_message(k_wb, n, d.wired_id, d.battery_id, b,
                                                    v["messageNumber"], fp)
            got["ack8Aad"] = ack8_aad(d.battery_id, b, fp)
            got["ack8"] = ack8_message(k_bw, n, d.battery_id, b, fp)
        if "held" in v:
            # DEF-M-10, REQ-M-66, REQ-N-17: the ACK without a download, 28 octets
            h = bytes.fromhex(v["H"])
            got["heldAad"] = held_aad(d.battery_id, b, v["messageNumber"])
            got["held"] = held_message(k_bw, h, d.battery_id, b, v["messageNumber"])
        for field, value in got.items():
            check(value.hex() == v[field], "%s %s" % (name, field))
        if "pieces" in v:
            pl = pieces(bytes.fromhex(v["data"]), v["pieceSize"])
            check([p.hex() for p in pl] == v["pieces"], "%s pieces of %d octets" % (
                name, v["pieceSize"]))
        # the opens on the same octets
        if "fetchedMessage" in v:
            fp = bytes.fromhex(v["fetchedPayload"])
            opened, nn = fetched_open(k_wb, bytes.fromhex(v["fetchedMessage"]), d.wired_id,
                                      d.battery_id, b, v["messageNumber"])
            check(opened == fp, "%s fetched data opens to the payload" % name)
            check(ack8_verify(k_bw, bytes.fromhex(v["ack8"]), nn, d.battery_id, b, fp),
                  "%s last ACK verifies" % name)
        if "held" in v:
            msg = bytes.fromhex(v["held"])
            check(len(msg) == HELD_LEN, "%s ACK without a download 28 octets" % name)
            check(len(held_aad(d.battery_id, b, v["messageNumber"])) == HELD_AAD_LEN,
                  "%s AAD of the ACK without a download 19 octets" % name)
            check(held_verify(k_bw, msg, d.battery_id, b, v["messageNumber"]),
                  "%s ACK without a download verifies (H, B, message number)" % name)
            check(not held_verify(k_bw, msg, d.battery_id, b, v["messageNumber"] + 1),
                  "%s ACK without a download: another number is refused" % name)
        if v["messageNumber"] == 0:
            opened = data_message_open(k_bw, bytes.fromhex(v["data"]), d.wired_id, w)
            check(opened[0] == payload, "%s data opens to the payload" % name)
            number = ack_verify(k_wb, bytes.fromhex(v["ack"]), b, d.wired_id, w, payload)
            check(number == 0, "%s ACK verifies, message number 0" % name)

    # sizes (conformance.md 2.1, TC-77)
    v2 = doc["vectors"]["V2"]
    check(len(bytes.fromhex(v2["nonceMessage"])) == 21, "nonce message 21 octets")
    check(len(bytes.fromhex(v2["data"])) == 48, "data message 36 + 12 = 48 octets")
    check(len(bytes.fromhex(v2["ack"])) == 18, "ACK 18 octets")
    check(21 + 48 + 18 == 87, "87 octets on BLE after the broadcast (12 octets, nothing to fetch)")
    check(1 + 87 == 88, "88 octets on 802.15.4 with the 1-octet request")
    check(len(bytes.fromhex(doc["vectors"]["V4"]["fetchedMessage"])) == 50,
          "fetched data 30 + 20 = 50 octets")
    check(len(bytes.fromhex(doc["vectors"]["V5"]["fetchedMessage"])) == 30,
          "not ready is 30 octets")
    check(len(bytes.fromhex(doc["vectors"]["V6"]["fetchedPayload"])) == 266,
          "V6 list of two signed changes 266 octets")
    check(len(bytes.fromhex(doc["vectors"]["V7"]["fetchedPayload"])) == 272,
          "V7 list of one signed change of four entries 272 octets")
    check(DATA_OVERHEAD + MAX_PAYLOAD == 65571, "largest data message 65 571 octets")
    check(piece_count(DATA_OVERHEAD + MAX_PAYLOAD, 64) == 1025, "65 571 octets: 1025 pieces of 64")
    check(piece_count(DATA_OVERHEAD + MAX_PAYLOAD, IEEE154_MAX_PIECE) == 637,
          "65 571 octets: 637 pieces of 103")
    check(MAX_APP_MESSAGE_NUMBER == 65534 and REGISTRY_UPDATE_MESSAGE_NUMBER == 65535,
          "message numbers 1..65534 and 65535 (DEF-16)")
    check("TOO_LARGE" not in OUTCOME_VALUES and 0x05 not in OUTCOME_NAMES,
          "0x05 TOO_LARGE is removed and not produced (REQ-S-8)")
    check(outcome_name(0x07) == "NOT_READY" and outcome_value("PROTOCOL") == 0x0104,
          "outcomes NOT_READY 0x07, PROTOCOL 0x0104")

    # the signed changes of V6 (TC-87, TC-88): two changes of one entry each
    v6 = doc["vectors"]["V6"]
    ch = parse_change_list(bytes.fromhex(v6["fetchedPayload"]))
    check(len(ch) == 2, "V6 list parses to two signed changes")
    check([c.from_version for c in ch] == [5, 6] and [c.to_version for c in ch] == [6, 7],
          "V6 versions 5->6 and 6->7")
    check([c.count for c in ch] == [1, 1], "V6: one entry in each change (DEF-R-5)")
    check([[e.operation_name for e in c.entries] for c in ch] == [["add"], ["add"]], "V6 two adds")
    check([c.entries[0].entry.device_id for c in ch] == [303, 102],
          "V6 device 303 battery, 102 wired")
    check([c.entries[0].entry.role_name for c in ch] == ["battery", "wired"],
          "V6 roles battery, wired")
    check(all(c.verify(d.platform_pub) for c in ch), "every V6 signature verifies on the platform key")
    check([c.length for c in ch] == [125, 141],
          "signed change sizes: battery add 125, wired add 141")
    remove = signed_change_bytes(d.d_platform, 1, [change_entry(3, device_id=9)])
    check(len(remove) == 75 and change_length_at(remove, 0) == 75,
          "a signed remove is 75 octets (REQ-R-22)")
    reg = d.registry()
    check(reg.encode().hex() == v6["registryBefore"], "V6 starts at the registry of V6 before")
    reg2, applied, consumed, err = apply_changes(reg, d.platform_pub,
                                                 bytes.fromhex(v6["fetchedPayload"]))
    check(applied == 2 and err == "" and reg2.version == 7, "V6 applies to the demo registry: v5 -> v7")
    check(reg2.encode().hex() == v6["registryAfter"], "V6 leaves the registry of V6 after")
    check(reg2.lookup(303, ROLE_BATTERY) is not None and reg2.lookup(102, ROLE_WIRED) is not None,
          "after V6 both 303 (battery) and 102 (wired) are in the registry")
    check(reg2.lookup(102, ROLE_WIRED).broadcast_key == d.k_bc, "102's broadcast key kept")
    check(len(reg.encode()) == 134, "the demo registry is 134 octets (TC-21)")

    # the signed change of V7 (TC-107): one version holds several devices
    v7 = doc["vectors"]["V7"]
    ch7 = parse_change_list(bytes.fromhex(v7["fetchedPayload"]))
    check(len(ch7) == 1 and ch7[0].count == 4,
          "V7 list parses to one signed change of four entries")
    check([(e.operation_name, e.device_id) for e in ch7[0].entries] ==
          [("replace", 102), ("remove", 303), ("add", 404), ("add", 405)],
          "V7 entries: replace 102, remove 303, add 404, add 405, in ascending device-ID order")
    check(ch7[0].verify(d.platform_pub), "the V7 signature verifies on the platform key")
    check(len(ch7[0].raw) == 272 and len(ch7[0].sig_input) == 223,
          "the V7 signed change is 272 octets, its sigInput 223")
    reg7 = Registry.parse(bytes.fromhex(v7["registryBefore"]))
    reg8, applied7, _c7, err7 = apply_changes(reg7, d.platform_pub,
                                              bytes.fromhex(v7["fetchedPayload"]))
    check(applied7 == 1 and err7 == "" and reg8.version == 8,
          "V7 applies to its registry before: v7 -> v8")
    check(reg8.encode().hex() == v7["registryAfter"], "V7 leaves the registry of V7 after")
    check(reg8.lookup(102, ROLE_WIRED).broadcast_key.hex() == "102132435465768798a9bacbdcedfe0f",
          "V7 replaced 102 with its new broadcast key")
    check(reg8.lookup(303) is None and reg8.lookup(404, ROLE_BATTERY) is not None
          and reg8.lookup(405, ROLE_WIRED) is not None, "V7 removed 303 and added 404 and 405")

    # the negative cases of V7 (TC-108): each refused, nothing applied, the version stays
    for neg in doc.get("negativesV7", []):
        r_after, applied_n, _cn, err_n = apply_changes(reg7, d.platform_pub,
                                                       bytes.fromhex(neg["signed"]))
        check(applied_n == 0 and err_n != "" and r_after.version == 7
              and r_after.encode() == reg7.encode(),
              "negative V7: %s (rule %s) refused, nothing applied" % (neg["case"], neg["rule"]))

    # the negatives: one bit in each field makes its check fail (conformance.md 2.3)
    for neg in doc["negatives"]:
        changed = bytes.fromhex(neg["changed"])
        what = neg["message"]
        verdict_fail = True
        if what == "broadcast":
            v, _f = broadcast_verdict(d.registry(), changed)
            verdict_fail = v != "ACCEPT"
        elif what == "nonceMessage":
            errn, _w = nonce_message_validate(d.registry().lookup(d.wired_id, ROLE_WIRED),
                                              d.wired_id, changed)
            verdict_fail = errn is not None
        elif what == "data":
            v4 = doc["vectors"]["V4"]
            w4 = bytes.fromhex(v4["W"])
            try:
                data_message_open(k_bw, changed, d.wired_id, w4)
                verdict_fail = False
            except Exception:
                verdict_fail = True
        elif what == "ack":
            v4 = doc["vectors"]["V4"]
            try:
                ack_verify(k_wb, changed, bytes.fromhex(v4["B"]), d.wired_id,
                           bytes.fromhex(v4["W"]), bytes.fromhex(v4["pushPayload"]))
                verdict_fail = False
            except Exception:
                verdict_fail = True
        elif what == "fetchedMessage":
            v4 = doc["vectors"]["V4"]
            try:
                fetched_open(k_wb, changed, d.wired_id, d.battery_id, bytes.fromhex(v4["B"]),
                             v4["messageNumber"])
                verdict_fail = False
            except Exception:
                verdict_fail = True
        elif what == "ack8":
            v4 = doc["vectors"]["V4"]
            verdict_fail = not ack8_verify(k_bw, changed, bytes.fromhex(v4["N"]), d.battery_id,
                                           bytes.fromhex(v4["B"]),
                                           bytes.fromhex(v4["fetchedPayload"]))
        elif what == "held":
            v4 = doc["vectors"]["V4"]
            verdict_fail = not held_verify(k_bw, changed, d.battery_id,
                                           bytes.fromhex(v4["B"]), v4["messageNumber"])
        elif what == "signedChange":
            ch0 = doc["vectors"]["V6"]["changes"][0]
            sig = bytes.fromhex(ch0["signature"])
            sig_in = bytes.fromhex(ch0["sigInput"])
            if neg["field"] == "sigInput":
                verdict_fail = not ecdsa_verify(d.platform_pub, changed, sig)
            else:
                verdict_fail = not ecdsa_verify(d.platform_pub, sig_in, changed)
        check(verdict_fail, "negative: %s (%s)" % (neg["case"], neg["check"]))
    return ok, lines
