# 4. Registry: format, version, signed updates

The registry is the trust anchor (§8.1). It is a binary file, provisioned out of band, that each
device holds in full. Its entry layout is the *54-octet entry* with
the characteristic UUIDs derived from the service UUID, plus the 16-octet `broadcastKey` on wired
entries. The format is the same on both bindings; the 16-octet field of offset 38 is the binding
record that the BLE binding reads as its service UUID (DEF-10, `gatt.md` §5.1) and that the
802.15.4 binding does not use (`ieee802154.md` §9.5).

The registry can also be changed **over the air** by changes the platform signs (§4.6): a change
holds one or more *entries*, each of which adds, replaces or removes one device. The registry file
of this chapter is what is provisioned and what a signed change edits.

## 4.1 The file

**DEF-R-1 (registry file).** A registry file is a 10-octet header followed by `entryCount`
entries, in ascending device-ID order. All multi-byte fields of the file are **big-endian** (the
byte order of the wire messages does not apply to the file; REQ-B-1 is about messages and AADs).

| Offset | Size | Field | Type | Value |
|---|---|---|---|---|
| 0 | 4 | magic | octets | `4E 54 4C 52` (ASCII `NTLR`) |
| 4 | 1 | format version | u8 | `0x02` |
| 5 | 1 | reserved | u8 | `0x00` |
| 6 | 2 | registry version | u16be | DEF-R-3, §4.3 |
| 8 | 2 | entry count | u16be | number of entries that follow |

**REQ-R-1 (file validity).** A decoder MUST reject a registry whose magic is not `NTLR`, whose
format version is not `0x02`, whose reserved octet is not `0x00`, whose length is not exactly
`10 + Σ entry length` (no trailing octets, no truncation), or whose `entryCount` does not match
the entries present. A rejected registry is unusable: a device without a valid registry MUST
NOT start an exchange.

## 4.2 The entry

**DEF-R-2 (entry).** An entry has one of two lengths, fixed by its role octet:

| Offset | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 4 | device ID | u32be | DEF-3, never 0 |
| 4 | 1 | role | u8 | `0` wired, `1` battery |
| 5 | 33 | public key | octets | compressed P-256 point: prefix `0x02`/`0x03`, then X (32 octets) |
| 38 | 16 | binding record — `gattServiceUUID` | octets | on BLE the wired device's service UUID, RFC 4122 byte order (REQ-R-5, `gatt.md` §5.1); all zero on a battery entry and on a wired entry whose device has no BLE service; the 802.15.4 binding does not use the field |
| 54 | 16 | `broadcastKey` | octets | **present only if role = wired**; absent if role = battery |

A wired entry (role 0) is **70 octets**; a battery entry (role 1) is **54 octets**. No entry
carries a channel, a PAN identifier or a link-layer address: those are the application's
parameters of the binding (REQ-A-21, `ieee802154.md` §9.4) or the platform's.

**REQ-R-2 (order and duplicates).** Entries MUST be in strictly ascending device-ID order. A
decoder MUST reject a file whose device IDs are not strictly increasing (this rejects duplicates
and an unsorted file in one rule).

**REQ-R-3 (role).** The role octet MUST be `0` or `1`; a decoder MUST reject any other value. It
MUST reject an entry with device ID `0`.

**REQ-R-4 (battery entry fields).** On a battery entry the 16-octet binding record of offset 38
MUST be 16 zero octets and the entry ends at offset 54 (no `broadcastKey`). A decoder MUST reject
a battery entry whose 16 octets are not all zero.

REQ-R-5 (moved). The derived characteristic UUIDs of the BLE binding — **REQ-R-5**, octet 15 of
the service UUID replaced by `0xF1`, `0xF2`, `0xF3` — are a rule of the BLE binding and stand in
`gatt.md` §5.1 with their number. The 802.15.4 binding derives no identifier from the registry.

**REQ-R-6 (public key).** The 33-octet field is the SEC1 compressed form of the P-256 point. A
decoder MUST decompress it and apply the validation of REQ-C-1: the point is on P-256 and not
the point at infinity. A prefix other than `0x02`/`0x03`, or a decompression failure, makes the
registry invalid (REQ-R-1).

**REQ-R-7 (lookup).** A lookup by device ID returns the entry or "not found". A caller that
needs a wired device MUST also check the role: an entry with role battery is "not found" for a
wired lookup, and vice versa. There is no index and no hash table in the file; an
implementation MAY build one in memory.

## 4.3 The version and its comparison

**DEF-R-3 (registry version).** The `registryVersion` is a `u16` serial number at offset 6 of
the file, issued by the provisioning authority and raised by one for each registry it issues and
for each signed change applied (§4.6). It is the version of the *contents*; the format version at
offset 4 describes the layout. A device's *own* registry version is the value in the file it
holds: a battery device sends its own in the data message (DEF-M-4, REQ-M-62), where the tag
covers it.

**REQ-R-8 (serial comparison).** Two versions are compared with the serial-number arithmetic of
RFC 1982 §3.2 over 16 bits: `s1 < s2` if and only if `(s2 − s1) mod 2^16 < 2^15`. If
`(s2 − s1) mod 2^16 = 2^15` the comparison is undefined; the device MUST treat the new value as
**not newer**. Equality is not "newer". A battery device is *behind* a wired device when its own
version is older than the wired device's (REQ-R-21).

**REQ-R-9 (update acceptance).** A device accepts a registry it is provisioned with only if its
version is strictly newer than the version it holds (REQ-R-8); an equal or lesser version MUST be
refused and the refusal logged (a counter). Over the air the registry changes only through the
signed changes of §4.6, one step at a time: a device applies a change only from its own version
to the next (REQ-R-17). This makes both an out-of-band update safe — a device updated ahead of
the others carries a newer version and refuses the "older" registry a wired device might
otherwise deliver (R3.13) — and a signed step safe: none can be left out, mixed up or sent
again.

**REQ-R-10 (the file is not signed; the changes are).** The registry file itself carries no
signature and no device verifies one on it: it is the trust anchor, installed by the provisioning
authority (SEC-1, SEC-2). A device MUST refuse a registry it has not been provisioned with (there
is no "learn a registry from a peer" path). What is signed is each change of §4.6, by the
platform's signing key (REQ-C-13); a device MUST NOT change an entry except by a provisioned
registry or by a signed change.

## 4.4 Size

**DEF-R-4 (registry size).** `10 + 54·n_b + 70·n_w` octets for `n_b` battery entries and `n_w`
wired entries.

| Case | Size |
|---|---|
| 1 wired device + 9 999 battery devices | 10 + 70 + 539 946 = 540 026 octets (≈ 540 kB) |
| 10 000 battery devices | 10 + 540 000 = 540 010 octets |
| 10 000 wired devices | 10 + 700 000 = 700 010 octets |
| 1 wired device + 1 battery device (the demo registry, TC-21) | 10 + 70 + 54 = 134 octets |

v2 stores no private key in the registry.

## 4.5 Provisioning and re-provisioning

**REQ-R-11 (provisioning).** Provisioning is out of band, by the one organisation that runs the
network: the registry file, the device's own private key, the platform's public key
(REQ-R-14) and the parameters of its binding (REQ-A-21) are installed by the authority. The
provisioning authority MUST NOT put a private key in the registry file. The demo key pairs of
the public repository are test credentials and MUST NOT be provisioned in a deployment (SEC-14).

**REQ-R-12 (no other way to change an entry).** A device MUST NOT add, remove or edit an entry
except by installing a whole new registry that passes REQ-R-9 (provisioning) or by a signed change
of §4.6 (over the air). Re-provisioning installs a new registry and resets nothing else: the
protocol stores no value besides the registry itself and the platform's public key
(REQ-R-14), and a device whose storage was erased starts normally (SEC-13). A device that holds a
registry version and also keeps signed changes (the wired device, REQ-R-19) keeps them across a
re-provisioning when they still follow the provisioned version.

**REQ-R-13 (what a device provisions for its own role).** A battery device needs the entries of
the wired devices it may talk to, and the platform's public key; its own entry (role battery)
may be present (it is used by the wired device's registry to find the battery's public key). Both
devices hold the same file when they are provisioned from the same authority issue.

**REQ-R-14 (the platform's public key).** Both devices are provisioned with the platform's
public key: the 33-octet compressed form of the platform's P-256 signing key (REQ-C-13). It is
not in the registry file: it is a provisioned value of the set-up, beside the device's own
private key, held for the life of the registry, and it is the one key with which a signature of a
change is verified (REQ-R-16). A device without it cannot apply a change; a registry provisioned
without the key is usable and no update can be applied to it. The platform's signing key is the
most important secret of the network (SEC-12).

## 4.6 Signed registry updates

**DEF-R-5 (signed change).** A *change* edits the registry by one or more **entries**. An entry is
one operation and its body. A *signed change* is the step from version `n` to version `n + 1`, the
entries in strictly ascending order of device ID, and the platform's signature:

| Offset | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 2 | from version `n` | u16le | DEF-R-3 |
| 2 | 2 | to version `n + 1` | u16le | MUST be `n + 1` |
| 4 | 2 | count `k` of entries | u16le | at least 1 |
| 6 | `S` | the `k` entries | octets | each `u8(operation) ‖ body`, below |
| 6 + `S` | 64 | signature | octets | REQ-C-13 |

An entry is:

| Operation | Body | Entry length |
|---|---|---|
| `0x01` add | one registry entry (DEF-R-2): 54 octets for a battery device, 70 for a wired device | 55 or 71 |
| `0x02` replace | one registry entry (DEF-R-2), replacing the entry of that device ID | 55 or 71 |
| `0x03` remove | `u32be(deviceId)` | 5 |

`S` is the sum of the lengths of the `k` entries, so a signed change is `6 + S + 64` octets. The
entries are in **strictly ascending order of device ID**, as in the registry file (REQ-R-2): each
entry names the device it applies to, and a device ID appears at most once in a change. The
*change* of a signed change is `u16le(k) || entry(1) || ... || entry(k)`, the octets from offset 4
to the signature; the two versions are outside it.

**REQ-R-15 (the entries' content).** An *add* inserts the entry the body carries; a *replace*
replaces the entry of the device ID the body carries; a *remove* deletes the entry of the device
ID the body carries. The count `k` MUST be at least 1 and MUST be the number of entries the change
carries: after the `k` entries the signature of 64 octets follows and nothing else. The entries
MUST be in strictly ascending device-ID order; a decoder MUST reject a change whose entries are
not (this rejects the same device ID twice and an unsorted change in one rule). An entry of the
change MUST pass REQ-R-2, REQ-R-3, REQ-R-4 and REQ-R-6 as a file's entries do (device ID not 0,
role 0 or 1, a valid compressed P-256 point, the 16-octet record all zero on a battery entry, a
`broadcastKey` present on a wired entry). The bytes of the body are the bytes of the registry
file's entry (§4.2), in the file's big-endian order.

**REQ-R-16 (signature and verification).** The signature MUST be the ECDSA P-256 / SHA-256
signature of `sigInput = "NTL-v1 registry" || u16le(n) || u16le(n + 1) || u16le(k) || entry(1) ||
... || entry(k)` over the 64 octets `r || s` of REQ-C-13, verified with the platform's public key
(REQ-R-14). `change` is the change of DEF-R-5 — the count of offset 4 and the entries of offset 6 —
so the count and every entry are signed with the versions (76, 92 and 26 octets for a change of
one entry that adds a battery device, one that adds a wired device and a remove: 15 + 2 + 2 + 2 +
55, 15 + 2 + 2 + 2 + 71, 15 + 2 + 2 + 2 + 5). The battery device and the wired device MUST
verify it over exactly those octets before they apply the change, and MUST verify `to version =
from version + 1` (§4.3). A change whose signature does not
verify, whose versions are not `n` and `n + 1`, whose count or entries are not valid (REQ-R-15),
or of which one entry is not possible, is a **failed change**: nothing of it is applied and the
device stops (REQ-R-17).

**REQ-R-17 (all or nothing; stop at the first failure).** A device applies the changes it is
given one after the other, in the order given, starting from its own version. For each change it
checks, **before it changes anything**:

1. the change's **from version** MUST equal the device's own registry version → otherwise the
   device stops and applies nothing of it and of what follows (a change that is skipped, mixed
   up or repeated fails here);
2. `to version = from version + 1`, the count `k` and every entry are valid (REQ-R-15) and the
   signature verifies (REQ-R-16) → otherwise stops;
3. every entry is possible on the registry of version `n`: for *add*, the registry holds no entry
   of that device ID; for *replace* and *remove*, it holds one → otherwise stops;
4. the change is applied — all its entries together — and the registry's version becomes `n + 1`
   (REQ-R-18).

**All or nothing.** When one entry of a change fails, the whole change fails: nothing of it is
applied — none of its entries and not its version — and the device stops, as for a change whose
signature fails. After a change has been applied the device continues with the next one, and so
on. The device stops at the first change that fails and keeps the changes already applied. It
MUST NOT skip a change, reorder them or apply one twice. A list whose first change fails changes
nothing. A list may carry only the first part of the changes the device lacks (REQ-R-21): the
device applies them, and the rest follows in a further exchange, the device's new version being
sent in the next data message.

**REQ-R-18 (stored with its version: a loss of power leaves the old or the new state).** A
device MUST store the applied change **together with its version**, in one atomic write: after
any loss of power the stored registry is either the one of version `n` or the one of version
`n + 1` (with every entry of the change), never a mixture and never a registry of version `n + 1`
without the change. The write of the change and the write of the version are one commit: a device
MUST NOT expose a registry version whose change it has not stored. On the battery device the one
place that holds the file (§4.1) is written in one operation; on a store that cannot write
atomically the implementation writes a copy and commits the copy as the registry (the technique
`doc/implementing.md` §2.4 describes for a stored value). A failure of the store is a failed change:
the registry stays at version `n`, the device stops (REQ-R-17) and no change of the list is
applied after it.

**REQ-R-19 (the wired device checks and keeps the signed changes).** A wired device receives the
signed changes from the platform (out of band, like the mark of an offer, §7.4). It MUST verify
each signature and apply the changes to its own registry by REQ-R-17, and it MUST **keep** the
signed changes it holds, so that an update is ready at once. A wired device MUST NOT send a
change whose signature it has not verified, and MUST NOT make or change one (it has no signing
key). It serves the list to a battery device that is behind (§4.6, REQ-R-21).

**REQ-R-20 (the list of changes).** A *list of changes* (DEF-R-6) is the signed changes one
after the other, with no header, no count and no separator: the list is the octets of
`change(1) || change(2) || ...`. It is self-delimiting: a change's length is known from its own
octets (`6 + S + 64`: the count `k` of offset 4, then each of the `k` entries, 55 or 71 octets by
its operation and role octet, or 5 for a remove). A list is carried as the fetched payload of
message number `65 535` (DEF-16,
DEF-17, REQ-M-64); the length field of the fetched-data message is the length of the whole list
(2 octets, at most 65 535). A list carries as many whole changes as fit in one fetched payload
(REQ-R-21): a change of one entry is 141 octets at most (REQ-R-22), so at least 464 changes of
141 octets fit, oldest first, and a change is never split across two payloads.

**REQ-R-21 (when the wired device offers an update).** In the data message the battery device
sends its registry version (DEF-M-4), covered by the tag. The wired device compares it with its
own version under REQ-R-8. If the battery device is behind, the wired device offers the update:
the ACK carries message number `65 535` (REQ-M-63) and the fetch returns the list of the changes that
follow the battery's version (REQ-R-20). If both an application payload and a registry update are waiting, the registry update
goes first (REQ-M-63). If the battery device is not behind, no update is offered. A wired device
that holds no signed changes for the changes the battery device lacks sends no update (the
battery device needs another wired device, or its own cellular link, §8.3 SEC-13).

A battery device that is **far behind** is served in the same way: the wired device sends the
changes that follow the battery device's version **oldest first, as many whole changes as fit**
in one fetched payload (at most 65 535 octets, at least 464 changes of 141 octets, REQ-R-22),
that is, starting with the change from the battery device's own version to the next (REQ-R-17
step 1). **The rest follows in a further exchange**: the battery device that applied the list
sends its new registry version in the data message of its next exchange (DEF-M-4, REQ-M-62), so
the wired device then offers the changes that follow that version, and so on until the battery
device has reached the wired device's version. A change is never split across two payloads: a
list ends at a change boundary.

**REQ-R-22 (the size of a change).** A signed change of one entry that adds a device is **141
octets** for a wired device (2 + 2 + 2 + 1 + 70 + 64) and **125 octets** for a battery device
(2 + 2 + 2 + 1 + 54 + 64); a replace has the same size as an add of the same role; a remove is 75
octets (2 + 2 + 2 + 1 + 4 + 64). A change of `k` entries is `6 + S + 64` octets (DEF-R-5). A
whole signed change fits in one fetched payload of 65 535 octets and is never split: a platform
with more to change puts the rest into the next version. At least 464 changes of 141 octets fit
in one fetched payload (464 × 141 = 65 424; 465 × 141 = 65 565 > 65 535).

**DEF-R-6 (list of changes).** The list of the signed changes of §4.6, as REQ-R-20 defines its
octets; the payload of the fetch of message number `65 535`.
