# 3. Messages

Every message of DEF-7 with its exact layout, its validity rules and the payload length
arithmetic. Lengths are octets. Hex strings are octets in transmission order. The message type
octets are those of §1.4: `0x01` data, `0x02` ACK, `0x03` fetched data, `0x04` the code input of
the nonce message (not transmitted), `0x05` last ACK.

The layouts below are the messages themselves and name no radio. How a message is put on the air
(framing, addressing, the largest piece, a read or a request) is the binding's: `gatt.md` §5 for
BLE, `ieee802154.md` §9 for IEEE 802.15.4. Seven rules of this chapter are the BLE binding's and
stand there with their numbers: REQ-M-2 (§5.6), REQ-M-20, REQ-M-22 (§5.4), REQ-M-27, REQ-M-28,
REQ-M-29, REQ-M-30, REQ-M-31 (§5.3).

## 3.1 The broadcast payload

**DEF-M-1 (broadcast payload).** The broadcast payload is 24 octets: the 16-octet location block
followed by an 8-octet code. A binding carries these 24 octets as the message `broadcast`
(DEF-7); on BLE they are the manufacturer-specific data of the advertisement (`gatt.md` §5.6),
on 802.15.4 they are the body of a broadcast data frame (`ieee802154.md` §9.2).

| Offset | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 4 | wired device ID | u32le | DEF-3 |
| 4 | 4 | time | u32le | DEF-4, seconds since 1970-01-01T00:00:00Z |
| 8 | 4 | latitude × 10^4 | i32le | DEF-5 |
| 12 | 4 | longitude × 10^4 | i32le | DEF-5 |
| 16 | 8 | `code` | octets | the code, below |

**REQ-M-1 (broadcast code).** `code` is the first 8 octets of the AES-128-CMAC of the **first 16
octets** of the payload (NIST SP 800-38B), under `K_bc` = the `broadcastKey` of the wired
device's registry entry (§4.2):

```
code = AES-CMAC(K_bc, payload[0..15])[0..7]
```

The comparison at a receiver MUST be over all 8 octets, in constant time. `K_bc` is a
per-wired-device key: the compromise of one wired device's key allows forgeries of that
device's broadcasts and nonce messages only (§8.3, SEC-8).

**REQ-M-2 (moved).** The advertising structure — AD type `0xFF`, company identifier `0xFFFF`, the
28-octet AD structure, the 31-octet legacy limit, connectable advertising, no scan response — is
a rule of the BLE binding and stands in `gatt.md` §5.6 with its number.

**REQ-M-3 (exact length).** The broadcast payload MUST be exactly 24 octets. A receiver MUST reject
any other length with the verdict `BAD_LENGTH` (no optional fields exist, REQ-M-5).

**REQ-M-4 (fields).** The four fields of offsets 0–15 MUST be the wired device's own ID, its
time, and its E4 coordinates (DEF-4, DEF-5) at the moment the broadcast message is built: the
time its time source (REQ-A-1) gives then and the E4 coordinates its application last supplied
(REQ-A-20). The protocol does not judge the age, accuracy or origin of either (REQ-A-20). The
latitude and longitude MUST be rounded to nearest (halves away from zero), not truncated (DEF-5);
the position input of REQ-A-20 takes the E4 coordinates already rounded.

**REQ-M-5 (no optional fields).** The broadcast has no optional field: the payload is
full at 24 octets, and a receiver MUST reject any other length (REQ-M-3).

**REQ-M-6 (who broadcasts).** A wired device MUST broadcast only payloads whose `code` it has
computed with its own `broadcastKey`, MUST NOT broadcast at all when its registry entry has no
`broadcastKey`, and MUST NOT broadcast before its application has supplied a position
(REQ-A-20). It MUST NOT broadcast while an exchange is open (§6.4, REQ-K-2, REQ-B-7).

## 3.2 The acceptance rule of a broadcast

**REQ-M-7 (acceptance rule).** A battery device evaluates a received broadcast from device ID
`d` in this order; the first failing test is the verdict:

1. payload length = 24 octets → otherwise `BAD_LENGTH`;
2. `d` is in the registry with role wired → otherwise `UNKNOWN_DEVICE`;
3. `code` verifies under that entry's `broadcastKey` (REQ-M-1) → otherwise `BAD_MAC`;
4. all passed → `ACCEPT`.

There is no test of the time and no test of the position: the protocol stores no time, keeps no
clock and compares a broadcast with nothing.

**REQ-M-8 (verdict and counters).** The verdict is one of `ACCEPT`, `BAD_LENGTH`,
`UNKNOWN_DEVICE`, `BAD_MAC`. The verdicts other than `ACCEPT` are never transmitted: the battery
MUST drop the broadcast, MUST NOT open an exchange because of it, and MUST count the verdict (a
counter per reason; counts only, no field values in the log).

**REQ-M-10 (no range check).** The acceptance rule has no test on the coordinate ranges of
DEF-5: a value outside the range can only come from a holder of `K_bc`. A receiver MAY count
such a broadcast for the log and MUST otherwise treat it as accepted (OI-8).

**REQ-M-11 (when an exchange starts).** A battery device MUST NOT open an exchange with a
broadcaster unless a payload is pending (a `submit` call, §7.2) and the verdict is `ACCEPT`. An
accepted broadcast with no payload pending is counted and otherwise ignored. A battery device
with nothing to push sends empty data (REQ-M-25) to ask whether something is waiting (§7.2).

## 3.3 The nonce message

**DEF-M-2 (nonce message).** The nonce message is 21 octets:

| Offset | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 1 | protocol version (`0x01`, DEF-14) | u8 | REQ-B-4 |
| 1 | 4 | wired device ID | u32be | DEF-3, the issuer |
| 5 | 8 | `W` — the challenge of this exchange | octets | DEF-N-2, REQ-N-14 |
| 13 | 8 | `code` | octets | REQ-M-41 |

There is no length prefix, no time and no battery ID: the code is made with the broadcast key of the
wired device alone (REQ-M-41). The first 13 octets are the first 13 of the inputs of the code
(REQ-M-41).

**REQ-M-12 (when a nonce message is issued).** One nonce message is issued per exchange
(REQ-N-13), in answer to the first read of the exchange (message 2, REQ-N-7): on BLE the wired
device sends it in answer to a read of its characteristic (`gatt.md` §5.1); on 802.15.4 in answer
to the one-octet request (`ieee802154.md` §9.6). The wired device MUST draw a new `W` for it
(REQ-N-14) and send all 21 octets; no length of the message other than 21 octets is valid
(REQ-M-13 step 1). A read that would ask for a second nonce message in one exchange is refused
`NOT_NOW` (REQ-BC-7, REQ-N-13).

**REQ-M-13 (battery validation).** On the nonce message the battery device MUST check, in this
order; the first failing test is the outcome:

1. length = 21 octets → otherwise `PROTOCOL`;
2. the protocol version octet = `0x01` (REQ-B-4) → otherwise `UNSUPPORTED_VERSION` (REQ-M-16);
3. the wired device ID = `d`, the device ID of the wired device of the exchange → otherwise
   `BAD_NONCE`;
4. `code` = the code of REQ-M-41 under the broadcast key `K_bc(d)` of that registry entry, **all
   8 octets compared in constant time** → otherwise `BAD_NONCE`;
5. all passed → the battery device draws `B` (REQ-N-15), builds the data message with the AAD of
   REQ-M-19 and sends it (REQ-M-46).

A failure of 1, 2, 3 or 4 builds no data message and ends the exchange; nothing is stored and no
retry follows (REQ-S-6).

**REQ-M-41 (the code of the nonce message).**

```
codeInput = u8(0x04) || u8(0x01) || u32be(wiredId) || W(8)         14 octets
          = 0x04 || the first 13 octets of the message
code      = AES-128-CMAC(K_bc, codeInput)[0..7]                     8 octets
```

`wiredId` is the wired device's own ID, in big-endian order (REQ-B-1); `W` the challenge of this
message (REQ-N-14); `K_bc` the `broadcastKey` of that wired device's registry entry (§4.2) — the
same key as the code of the broadcast (REQ-M-1). `0x04` is the message type octet of the nonce
message (§1.4). The code is the first 8 octets of the CMAC (SP 800-38B), which is 16 octets long,
and covers no other octet. A wired device MUST NOT send a nonce message whose code it has not
computed with its own `broadcastKey`. The battery device MUST compare all 8 octets of the code in
constant time.

**REQ-M-16 (protocol version check).** The battery device checks the protocol version octet of the
nonce message: `0x01` (REQ-B-4), otherwise the outcome `UNSUPPORTED_VERSION` and no data message
(REQ-M-13 step 2).

## 3.4 The read message

**DEF-M-7 (read).** The read is the battery's request for the next message of the wired device.
It is message 2 of the exchange (the nonce message follows it) and message 6 (the fetched data
follows it). It has two forms, one per binding:

| Binding | Form of the read | NTL octets |
|---|---|---|
| BLE (`gatt.md` §5.1) | a plain ATT read of the readable characteristic | 0 |
| IEEE 802.15.4 (`ieee802154.md` §9.2) | the one-octet request `0x01` | 1 |

**REQ-M-44 (read on BLE).** On BLE the read is a normal read of the characteristic: no octet of
the protocol is written or read in its place, and the binding reports `Requested(kind)` to the
core (`gatt.md` §5.1, §5.4, REQ-BC-10). The octets returned are the message of the wired device
(REQ-M-12, REQ-M-55).

**REQ-M-45 (request on 802.15.4).** On 802.15.4 the read is the one-octet message `0x01`,
carried in a data frame with the frame-type octet of `ieee802154.md` §9.2. A request of any
other length or value is not a read: the wired device drops it and counts it
(`ieee802154.md` §9.6). The request carries no battery ID: the battery ID of the exchange is
taken from the data message (REQ-M-21 step 2).

## 3.5 The data message

**DEF-M-4 (data message).** The data message is

| Offset | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 4 | sender (battery) device ID | u32le | DEF-3 |
| 4 | 2 | registry version of the battery device | u16le | §4.3, DEF-R-3 |
| 6 | 12 | `B` — the nonce of this message | octets | DEF-N-1, REQ-N-15 |
| 18 | 2 | length `n` | u16le | the number of payload octets, `0 ≤ n ≤ 65 535` |
| 20 | `n` | ciphertext | octets | REQ-M-18 |
| 20 + `n` | 16 | GCM tag | octets | REQ-M-19 |

The value is `36 + n` octets: 20 octets of header (4 ID + 2 registry version + 12 `B` + 2
length), `n` octets of ciphertext and the 16-octet tag. `B` is in the message because the
wired device seals the ACK with it (REQ-N-10); it is not secret and is covered by the tag through
the nonce. The registry version is the battery device's own, carried where nobody can fake it:
it is in the AAD (REQ-M-19), so the tag covers it (REQ-M-62).

**REQ-M-18 (plaintext).** The plaintext is the payload and nothing else: no length octet, no
hash, no padding. `n` octets in, `n` octets of ciphertext out.

**REQ-M-19 (envelope).** Nonce = `B`, the battery device's value for this message (REQ-N-15), the
12 octets of offset 6. AAD = `0x01 || u32le(batteryId) || registry version(2) || u32be(wiredId)
|| W || length(2)` (21 octets, REQ-C-7): the first octet of the type, then the battery's device
ID, the battery's registry version, the wired device's ID of the exchange, the challenge `W` of
the nonce message of this exchange (DEF-M-2), and the length `n` of offset 18. Key `K_BW`
(REQ-C-3).

**REQ-M-20 (moved).** The 512-octet attribute value limit and the rule that a piece longer than
`maxPiece(MTU)` MUST NOT be written are the BLE binding's and stand in `gatt.md` §5.3 with their
number.

**REQ-M-21 (wired validation order).** The wired device processes a data message in this order;

   *before the last piece* it only concatenates the pieces (REQ-B-10, REQ-M-47);

   *after the last piece*, once for the whole message, the first failing step is the refusal
   byte (§3.8):

1. the total length is `36 + n` for the `n` of offset 18 and `20 ≤ 36 + n` → otherwise refused
   with the refusal byte `1` (`check failed`);
2. the sender ID of offset 0 is in the registry with role battery → otherwise the refusal byte
   `2` (`unknown battery`);
3. a challenge `W` is outstanding in this exchange and has not been used → otherwise the refusal
   byte `3` (`no open random value`);
4. the tag verifies with `K_BW` of that sender, the `B` of offset 6 and the AAD of REQ-M-19
   built from the outstanding `W` and the registry version and length of the message → otherwise
   the refusal byte `1` (`check failed`);
5. accepted: the `W` is used up (REQ-N-6); the ACK is sent (REQ-M-35); the payload is delivered
   to the application (REQ-A-12), with the sender ID and the battery's registry version.

Steps 2–4 are refusal paths: the outstanding `W` is used up (REQ-N-6) and the refusal byte of
§3.8 is sent. A data message whose sender ID is not a battery entry of the registry therefore
also spends the `W` of the exchange. A data message with no `W` outstanding is refused with the
refusal byte `3`. Nothing is handed to the application before step 5 (REQ-M-50).

**REQ-M-22 (moved).** The ATT answer to a write of the data characteristic — `ATT_WRITE_RSP` for
a value the binding accepts, `ATT_ERROR_RSP` `0x0D` for a value longer than the binding allows —
is the BLE binding's and stands in `gatt.md` §5.4 with its number.

**REQ-M-23 (sender binding).** The sender ID is the four octets of offset 0 and is bound to the
ciphertext by the AAD. A message whose offset-0 ID is unknown is refused with the refusal byte
`2` (before any cryptographic step: the key cannot be derived).

**REQ-M-24 (opaque payload).** The payload is application data (DEF-9). The protocol MUST NOT
interpret it, reorder it, pad it, truncate it or add anything to it; the receiver MUST deliver
exactly the octets the sender submitted, to the application and to the hash of the ACK
(REQ-C-10). No field of it has a protocol meaning: not the first octet, not a length, not a
sentinel, not a timestamp, not a position.

**REQ-M-25 (empty payload is allowed).** A payload of 0 octets is valid, and a data message with
`n = 0` (a 36-octet message) MUST be accepted like any other. A battery device with nothing to
push sends it to ask whether something is waiting (§7.2, REQ-B-11). The tag binds the length
through the GHASH length block (SP 800-38D §7.1), so an empty payload cannot be confused with a
truncated message: the length field and the tag fix `n`.

**REQ-M-26 (payload maximum).** The protocol sets one maximum: `n ≤ 65 535`, the largest value
of the 2-octet length field (REQ-M-42). No binding sets a smaller one: the binding's limit is the
size of a piece (REQ-BC-6), and a payload larger than a piece is sent in as many pieces as it
needs (REQ-M-46).

**REQ-M-42 (payload length).** `n` is the 2-octet length field at offset 18 (DEF-M-4), and `n =
len(data message) − 36`. The payload is `0 ≤ n ≤ 65 535`. A data message whose octets do not add
up to `36 + n` is refused: fewer octets is an incomplete message (REQ-M-49), more octets is a
message that does not fit its length (REQ-M-48).

### 3.5.1 The data message in pieces

**REQ-M-46 (pieces of the data message).** The data message MUST be sent in pieces (REQ-B-3):
consecutive pieces of its octets from octet 0, each of at most `MAX_PIECE` octets of the binding
(REQ-BC-6: `maxPiece(MTU)` on BLE, `gatt.md` §5.3; 103 on 802.15.4, `ieee802154.md` §9.3), the
last piece carrying the remainder. A message of `36 + n` octets that fits the largest piece is
one piece. A piece carries no length and no index of its own: the receiver appends it to the
octets it has.

**REQ-M-47 (when the data message is complete).** The data message is complete when its octets
add up to `36 + n`, `n` read from offset 18: 36 octets are needed at least (`n = 0`), so a
receiver knows the length only when it has 20 octets (the header) and is complete at `36 + n`.
The receiver MUST count the octets it has and MUST NOT run the check of REQ-M-21 before the
message is complete.

**REQ-M-48 (too many octets).** A piece that would take the octets of the message beyond
`36 + n` MUST be refused: the wired device sends the refusal byte `1` (`check failed`, §3.8),
discards the octets of the message in progress, uses up the outstanding `W` (REQ-N-6) and the
exchange ends (REQ-S-7). The rule is reached also through step 1 of REQ-M-21 (a message whose
octets do not add up to its length).

**REQ-M-49 (too few octets).** A message that is not complete when the exchange ends (the
battery device stops reading or writing, the connection is lost, a timer of §6.1 expires)
MUST NOT be accepted: the wired device discards its octets, sends no ACK and hands nothing to
its application; it MUST NOT send a refusal byte for it (the exchange is over). The battery
device knows nothing of it and gets no outcome from it: it reported its outcome already or its
read or write timed out (REQ-S-9).

**REQ-M-50 (the check once, after the last piece).** The wired device MUST verify the tag of a
data message **once**, after the last piece, over the whole message, and MUST NOT hand any octet
to its application before that check has passed (REQ-M-21 step 5). No plaintext octet is acted
upon, no length is acted upon and no state changes on a piece alone; the only state a piece
changes is the buffer of the message in progress (REQ-S-2). The same rule holds for the battery
device on the fetched-data message (REQ-M-55).

## 3.6 The fetched data

**DEF-M-8 (fetched-data message).** The fetched-data message is

| Offset | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 12 | `N` — the nonce of this message | octets | DEF-N-1, REQ-N-16 |
| 12 | 2 | length `n` | u16le | `0` = not ready (REQ-M-54); `1 ≤ n ≤ 65 535` a payload |
| 14 | `n` | ciphertext | octets | |
| 14 + `n` | 16 | GCM tag | octets | REQ-M-53 |

The value is `30 + n` octets. A length of `0` is a message of 30 octets: `N || 0x0000 || tag`,
with an empty plaintext — the message "not ready" (REQ-M-54). The message number is not in the
message: it is in the ACK of the exchange (REQ-M-33) and in the AAD (REQ-M-53), so the battery
device holds it from the ACK and it cannot be changed.

**REQ-M-52 (when the fetched data are sent).** After an ACK that carries a message number other
than `0`, the battery device sends the read (message 6, REQ-M-44), unless its application does not
want that number (REQ-A-25); the wired device answers with
the fetched-data message of that message number, in pieces (REQ-B-3, REQ-M-55). One fetched-data
message per exchange at most (REQ-B-11); after the last piece of it the wired device answers no
further read in this exchange (REQ-M-57). The wired device MUST send the fetched-data message
only for a battery whose data message it has accepted in this exchange.

**REQ-M-53 (envelope).** Nonce = `N`, the wired device's value for this message (REQ-N-16), the
12 octets of offset 0; key `K_WB`; AAD = `0x03 || u32le(wiredId) || u32le(batteryId) || B ||
message number(2) || length(2)` (25 octets, REQ-C-7). `wiredId` is the wired device's own ID,
`batteryId` the sender ID of the data message of this exchange, `B` the nonce of that data
message, `message number` the number the ACK carried, `length` the `n` of offset 12. The AAD
binds the fetched data to the exchange in which they were asked for: a fetched-data message of
another exchange carries another `B` and fails the tag (SEC-6).

**REQ-M-54 (length 0 is "not ready").** A fetched-data message whose length field is `0`
carries no payload: `N(12) || 0x0000 || tag(16)`, 30 octets, `n = 0`. Its tag is computed by
REQ-M-53 over an empty plaintext, with the message number of the ACK, the `B` of the exchange and
the length 0. The battery device MUST check it as any other fetched-data message (REQ-M-55);
when it verifies, the wired device has said "not ready": no payload is delivered, no registry
change is applied, and the battery may read again (REQ-M-56). A "not ready" is not an error and
no status value is produced for it. A payload of the fetch has at least one octet: `0` is
reserved for "not ready" and is never a payload (§1.3, DEF-9).

**REQ-M-55 (pieces and battery validation).** The fetched-data message is sent in pieces
(REQ-B-3): on BLE every plain read returns the next piece, of at most `maxPiece(MTU)` octets
(`gatt.md` §5.3), and the battery device reads until it has the length; on 802.15.4 one request
brings all the pieces (`ieee802154.md` §9.6). The battery device appends the pieces and
concatenates them in the order received; it sees the length in the first piece (`n` at offset 12,
REQ-M-58) and may stop at any time. The message is complete at `30 + n` octets; then, **once
for the whole message**, the battery device checks the tag with `K_WB`, the `N` of offset 0 and
the AAD of REQ-M-53 built from the `B` of its data message, the message number of the ACK and the
length `n` → otherwise the outcome is `BAD_TAG` and nothing is delivered. Only when the tag
verifies does it hand the payload (or the "not ready", or the registry update) on, and send the
last ACK (REQ-M-59). Nothing is handed to the application before that check (REQ-M-50).

**REQ-M-56 (reading again after "not ready").** After a "not ready" that verified, the battery
device may send the read again (message 6) in the same exchange: the wired device answers with another fetched-data message — another "not ready" with a new `N`, or the payload (REQ-M-52,
§4.6 for a registry update). The application sets how often and how long the battery waits: the
parameters `notReadyMax` and `notReadyWaitMs` (§7.1, REQ-A-21); after them the battery leaves
with the outcome `NOT_READY` (`0x07`, §6.3). A payload the platform has cancelled stays at
length 0: it has no message number and is not offered in the next exchange (REQ-A-23).

**REQ-M-57 (no further read after the last piece).** After the last piece of a fetched-data
message of length `n ≥ 1` the wired device MUST answer no further read in this exchange: the
read is refused `NOT_NOW` (REQ-BC-7; BLE: `ATT_ERROR_RSP` `0x80`, `gatt.md` §5.5; 802.15.4:
no answer, `ieee802154.md` §9.6). A payload is sent once per exchange, as the push is
(REQ-B-11); if it got lost the battery device starts a new exchange. This is the rule the formal
model asked the specification to fix: the wired device sends the data at most once per exchange
and "not ready" any number of times, and a battery device that reads again after the data (a
replayed "not ready", SEC-17) is refused.

**REQ-M-58 (the battery sees the length in the first piece).** The length `n` is at offset 12:
the first 14 octets of the message carry it. The battery device reads the length from the first
piece that contains offset 12–13 and from then on knows how many octets the whole message has
(`30 + n`); it may stop at any time (REQ-M-55). A first piece shorter than 14 octets gives no
length yet: the battery device reads once more.

**REQ-M-59 (the last ACK).** When the fetched-data message of length `n ≥ 1` has verified, the
battery device MUST send the last ACK (message 8, DEF-M-9, 16 octets) under `K_BW`, with the
nonce `N` of the fetched data and the AAD of REQ-M-53's counterpart:

```
AAD = 0x05 || u32le(batteryId) || B || SHA-256(fetched data)          49 octets
```

`SHA-256(fetched data)` is the hash over the fetched payload (REQ-C-10). A "not ready" gets no
last ACK: there is no payload to acknowledge (REQ-M-54). The battery device sends exactly one
last ACK per accepted fetched-data message and MUST NOT retransmit it (REQ-M-61).

**REQ-M-60 (wired validation of the last ACK).** On the 16-octet last ACK the wired device MUST
check the tag under `K_BW` of the battery device of the exchange, with the nonce `N` it used for
the fetched data and the AAD of REQ-M-59 built from the `B` of the exchange, the battery's ID and
the hash of the fetched payload it sent. Only when it verifies is the payload **delivered**: the
wired device reports `(batteryId, messageNumber, delivered)` to its application (REQ-A-27), which
may then mark the message as done (REQ-A-23). A last ACK that fails is refused and reported as a failed
delivery; the wired device does not retransmit the fetched data (REQ-M-57).

**REQ-M-61 (one last ACK per accepted fetched-data message).** The battery device MUST send
exactly one last ACK per fetched-data message it accepted, and MUST NOT retransmit it. The last
ACK is not acknowledged, at the link layer or otherwise (REQ-BC-5): if it is lost, the wired
device has no confirmation and the platform may offer the payload again; the battery device then
answers that it has the payload (REQ-M-65).

## 3.7 The ACK of the data message

**DEF-M-5 (ACK message).** 18 octets: `message number || tag`, where the tag is the GCM tag of an
empty plaintext:

| Offset | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 2 | message number | u16le | DEF-16: `0`, `1`…`65 534` or `65 535` |
| 2 | 16 | tag | octets | REQ-M-32 |

There is no sender prefix: the battery device knows the wired device of the exchange. The ACK
has no nonce of its own: its nonce is the `B` of the data message it acknowledges (REQ-N-10).

**REQ-M-32 (envelope).** Nonce = the 12 octets `B` of the data message that is acknowledged,
taken from octets 6–17 of that message (DEF-M-4, REQ-N-10); AAD = `0x02 || u32le(wiredId) || W ||
SHA-256(data) || message number(2)` (47 octets, REQ-C-7); key `K_WB`. The plaintext is empty: the
tag alone is the ciphertext. The ACK is the only message of `K_WB` besides the fetched data.

**REQ-M-33 (content).** The message number MUST be the number of the payload the wired device has
for this battery device: `0` when nothing is waiting, `1` to `65 534` an application payload,
`65 535` a registry update (DEF-16, REQ-M-62). `W` MUST be the challenge the wired device issued
in the nonce message of this exchange (REQ-N-14), the value it accepts the data message against
(REQ-M-21 step 4) and uses up in accepting it (REQ-N-6); the wired device sends no ACK in an
exchange whose `W` was not used. The hash MUST be SHA-256 over the payload octets delivered
(REQ-C-10), i.e. over the plaintext of the data message.

**REQ-M-34 (battery verification).** On receipt of an 18-octet ACK the battery device checks, in
this order: (a) the tag under `K_WB` with the AAD of REQ-M-32 and the 12 octets `B` it used for
its data message in this exchange, the `W` of the nonce message it accepted, the hash of the
payload it submitted and the message number the message carries (REQ-N-10); (b) nothing else.
Only then is the outcome `OK` reported — **only a valid ACK means "delivered"** (§7.2). A failure
of (a) is `BAD_TAG`. Neither the battery device nor the wired device has a counter or a window
to check: the ACK carries no counter, and the `B` and the `W` are the two values of this
exchange (REQ-N-5).

**REQ-M-35 (one ACK per accepted data message).** The wired device MUST send exactly one ACK
per accepted data message, and MUST NOT retransmit it. The ACK is not acknowledged at the link
layer (REQ-BC-5): a lost ACK is seen by the battery device as an ACK timeout (REQ-S-9).

**REQ-M-36 (order).** The wired device MUST send the ACK before it delivers the payload to its
application (REQ-A-13): the ACK depends on the validation of step 5 of REQ-M-21 only, not on the
application. On BLE the ATT write response precedes the ACK (`gatt.md` §5.4, REQ-M-22).

**REQ-M-37 (ACK out of the blue).** A battery device that receives an ACK when it has no data
message outstanding (it is not in state `WAIT_ACK`) MUST ignore it, count it, and change no
state.

## 3.8 The refusal byte

**DEF-M-6 (refusal byte).** One octet, a status code of §6.3, sent by the wired device when it
refuses a data message. It has no tag, no nonce and no type octet.

**REQ-M-38 (when and what).** A wired device MUST send exactly one refusal byte (1 octet) when
it refuses a data message, after the answer the binding gives to the request (BLE: the
`ATT_WRITE_RSP` of the last piece, REQ-M-22; 802.15.4: the MAC acknowledgement,
`ieee802154.md` §9.6). The value is the status code of the first failing step of REQ-M-21:

| Value | Name | Meaning |
|---|---|---|
| `0x01` | `BAD_TAG` | the check failed: the tag, or a length that does not fit (REQ-M-21 step 1, step 4; REQ-M-48) |
| `0x02` | `UNKNOWN_DEVICE` | the battery ID of the message is not a battery entry of the registry |
| `0x03` | `BAD_STATE` | no open random value: no `W` is outstanding in the exchange, or it was used (REQ-M-21 step 3) |

No other value is sent; `0x00` is never sent. **This byte is not protected**: any device within
range could send one. Its only effect is that the battery device ends the exchange (an outcome),
so the worst case is a denial of service (§8.3, SEC-11). A battery device MUST NOT use a refusal
byte as evidence about the wired device's state.

**REQ-M-39 (battery handling).** A battery device in state `WAIT_ACK` that receives a 1-octet
refusal byte takes the octet as the outcome and ends the exchange (`0x01` `BAD_TAG`, `0x02`
`UNKNOWN_DEVICE`, `0x03` `BAD_STATE`, §6.3). `0x00` or a value not in the table is the local
outcome `PROTOCOL` (`0x0104`).

**REQ-M-40 (unauthenticated).** The refusal byte has no tag and is not authenticated: a message
of another type (18 octets, 16 octets) cannot be taken for it, and it cannot be taken for a
message of another type, by its length alone (§1.4, REQ-C-8).

## 3.9 The last ACK, and the ACK without a download

**DEF-M-9 (last ACK).** 16 octets: the GCM tag of an empty plaintext under `K_BW` with the nonce
`N` (REQ-M-59). It carries no field of its own: the battery device's ID, the `B` of the exchange
and the hash of the fetched payload are in its AAD.

**DEF-M-10 (the ACK without a download, "already have it").** 28 octets: `H(12) || tag(16)`.
`H` is a random nonce of its own (REQ-N-17); the tag is the GCM tag of an empty plaintext under
`K_BW` with the nonce `H` and the AAD

```
AAD = 0x06 || u32le(batteryId) || B || message number(2)          19 octets
```

`B` is the nonce of the data message of this exchange and the message number is the one of its
ACK, little-endian. It takes the place of the read, the fetched data and the last ACK in an
exchange in which the battery device has the offered payload already.

**REQ-M-65 (the battery device says that it has the payload).** When an accepted ACK carries a
number of `1` to `65 534` and the application answers that it has received that payload
(REQ-A-25), the battery device MUST NOT send the read; it MUST send the message of DEF-M-10
once, and MUST NOT retransmit it. The outcome of the push stays `OK` whatever becomes of it. If
the random generator fails at the draw of `H` (REQ-C-12) nothing is sent and the exchange ends.
It is never sent for `0` or `65 535`, nor after a read of the fetched data was sent. The message is not acknowledged
(REQ-BC-5); if it is lost, the payload is offered again and the battery device says so again.

**REQ-M-66 (the wired device's check).** The wired device accepts the message of DEF-M-10 only
in `ACK_SENT`, that is after an ACK that carried a number of `1` to `65 534` and before it sent
any fetched-data message in this exchange. It MUST check the tag under `K_BW` of the battery
device of the exchange, with the received `H` and the AAD built from the battery's ID, the `B` of
the exchange and the number its ACK carried. When it verifies, the payload of that number is
**delivered**: the wired device reports `(batteryId, messageNumber, delivered)` once (REQ-A-27),
stops offering the payload and answers no further read in this exchange. When it fails, nothing
is delivered and the failure is reported as for a last ACK (REQ-M-60). The two messages the
battery device sends on this path are told apart by their length: 16 octets is the last ACK, 28
octets is this message.

**REQ-M-62 (the message number).** The message number is a `u16` in little-endian order, in the
ACK of the data message. The wired device takes it from the platform's offer for this battery
device (§7.4, REQ-A-23): `1` to `65 534` for an application payload, starting again at `1` after
`65 534`, and `65 535` for a registry update (DEF-17). A wired device with nothing to offer sends
`0`. If both an application payload and a registry update are waiting, the registry update goes
first: the ACK carries `65 535` (REQ-M-63).

**REQ-M-63 (which number the ACK carries).** The ACK carries `65 535` when the wired device has a
registry update for this battery device — the battery's registry version, from the data message,
is behind the wired device's own (§4.6, REQ-R-21) — and an application payload or a registry
update is waiting; otherwise the number of the offered application payload; otherwise `0`. The
battery device never ignores `65 535` as a repeat, because the version check does that (§4.6,
REQ-R-17).

**REQ-M-64 (the registry update in the fetch).** A fetched payload whose message number is
`65 535` is a list of signed registry changes (DEF-R-6) and is applied as §4.6 says; it is not
delivered to the battery device's application. A fetched payload whose message number is `1` to
`65 534` is an application payload and is delivered with its number (REQ-A-26).
