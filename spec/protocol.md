# 1. Protocol: roles, identifiers, messages, exchanges, bindings

This chapter fixes the vocabulary the rest of the spec uses: the two roles, the identifiers and
their byte order, the message set, the exchange, the binding contract, and the protocol
version. Nothing here is optional; the requirements `REQ-B-n` apply to both implementations.

A *binding* (DEF-15) is the radio that carries the nine messages of DEF-7. Two bindings exist:
`gatt.md` §5 (the BLE binding) and `ieee802154.md` §9 (the IEEE 802.15.4 binding). Everything in
§1–§8 other than those two chapters names no radio; where a rule is the binding's, this spec
says so and names the chapter that holds it.

## 1.1 Roles

**DEF-1 (roles).** An NTL network has two roles:

- a **wired device** (the *sink*): a mains-powered device that knows the time and its position,
  broadcasts, issues the nonce message, acknowledges a data message, receives the data, and
  offers the data it has for the battery device (the fetched data). It has a broadcast key
  (§3.1, §4.2).
- a **battery device** (the *tag*): a battery-powered device that listens for broadcasts,
  pushes its data, reads the fetched data and acknowledges it.

The roles are fixed by the registry entry of the device (`role`, §4.2): `0` wired, `1` battery.
A device MUST NOT act in a role other than its registry entry's.

## 1.2 Notation and byte order

**DEF-2 (notation).** `uN` is an unsigned N-bit integer, `iN` a two's-complement signed N-bit
integer. `u32le` is a 32-bit unsigned integer in **little-endian** byte order (least
significant octet first), `u32be` in big-endian order (most significant octet first), `i32le`
a signed 32-bit integer little-endian, `u16le` a 16-bit unsigned integer little-endian, `u8` one
octet. `||` is concatenation. Hex strings are octets in transmission order. "Octet 0" is the
first octet of a message or of a field.

**REQ-B-1 (byte order).** Every multi-byte field MUST be sent in the byte order given in the
layout that defines it, and in no other. The device ID is little-endian in the broadcast, in the
data message and in its AAD, and **big-endian** in the nonce message and in the code input of the
nonce message. The 2-octet fields — the registry version, the length and the message number —
are **little-endian**, in the message and in its AAD. The time is little-endian in the
broadcast. The challenge `W` and the nonces `B` and `N` are octet strings in the order of their
layouts. Registry fields in the registry file are big-endian (§4.1).

## 1.3 Identifiers

**DEF-3 (device ID).** A device ID is a `u32`. The value `0` is reserved and MUST NOT be
assigned. The device ID is not secret (it is in the clear in the broadcast and in the data
message).

**DEF-4 (time).** The time is a count of seconds since 1970-01-01T00:00:00Z as a `u32`
(unsigned); its last representable second is 2106-02-07T06:28:15Z. The time in the broadcast is
the wired device's clock at the moment the broadcast message is built. The battery device passes
the time to its application, which decides what to do with it (REQ-A-22); the protocol keeps
nothing about it: no time is stored and no clock is checked (§3.2).

**DEF-5 (E4 coordinate).** An E4 coordinate is `i32` equal to `round(x · 10^4)` where `x` is
degrees (latitude or longitude). Valid ranges: latitude −900 000 … 900 000, longitude
−1 800 000 … 1 800 000. One latitude unit is 11.06–11.17 m north–south and one longitude unit is
11.13·cos φ m east–west.

**DEF-8 (nonce).** The *nonce* is the 12-octet AES-GCM initialisation vector of a message. Two
values of it exist: `B`, drawn new and at random by the battery device for every data message
(REQ-N-15), and `N`, drawn new and at random by the wired device for every fetched-data message,
a "not ready" included (REQ-N-16). Neither device derives a nonce from an earlier one, and no
value on the air is a nonce (REQ-N-1). "Nonce" always means this 12-octet value; the word "IV"
is not used in this spec.

**DEF-9 (payload).** The *payload* is an octet string of application data supplied by the caller
of the battery API (§7.2) or by the wired device's application (§7.4). The protocol never
interprets it: it is encrypted, delivered and reported unchanged (§3.5). Its length in the push
is `0 ≤ n ≤ 65 535` (REQ-M-42); in the fetch it is `1 ≤ n ≤ 65 535`, and a length of `0` means
"not ready" (REQ-M-54). The protocol does not assign it a structure, a character set, a metre or
a clock.

**DEF-10 (registry).** The *registry* is the provisioned list of the devices of one network:
their device IDs, roles, public keys, the wired device's binding record and broadcast key, and
a version number (§4). It is the trust anchor (§8.1). It is installed by the provisioning
authority and changed only by a signed change of the platform (§4.6). The binding record is the
16-octet field that the BLE binding uses as its service UUID (REQ-R-4, REQ-R-5, `gatt.md`
§5.1); the 802.15.4 binding uses no registry field (`ieee802154.md` §9.5).

**DEF-11 (exchange record).** An *exchange record* is the wired device's one record of the
exchange it is serving: `{peer, state, outstanding W (or none), lastActivity, batteryId (or none),
registryVersion (or none), buffered octets (or none), fetched message (or none)}` (REQ-S-2). A wired device holds at most one (REQ-B-7,
`MAX_SESSIONS` = 1); the record is created when the binding reports `ExchangeOpened` and cleared
when it reports `ExchangeClosed`. The record is keyed by the peer the binding names (REQ-BC-9).
`buffered octets` is the message the wired device is receiving in pieces (REQ-B-10).

**DEF-12 (exchange).** The *exchange* is the sequence of §1.6: broadcast found, read, nonce
message, data, ACK, and — only if the ACK carries a message number — read and fetched data and
last ACK. It is delivered when the battery has validated an ACK for its data message (REQ-M-34).
When an exchange starts and ends is the binding's (REQ-B-8, `gatt.md` §5.7.1, `ieee802154.md`
§9.5).

**DEF-13 (outcome).** An *outcome* is the value the protocol reports to its caller: a status code
(`0x00`–`0x07`, §6.3) or a local code (`0x0100`–`0x0104`, §7.3).

**DEF-14 (protocol version).** The *protocol version* of this specification is `0x01`. It is
carried, as one octet, in the nonce message (§3.3) and changed only by a major version of this spec
(README, change rule). A battery device refuses a nonce message that carries another value
(REQ-M-16).

**DEF-15 (binding).** A *binding* is one radio together with the rules that carry the nine
messages of DEF-7 over it: how a message becomes a frame, how a message is split into pieces,
what a receiver checks before it delivers a frame to the core, when an exchange starts and ends,
and what the largest piece is. A binding is part of this specification: `gatt.md` §5 (BLE) and
`ieee802154.md` §9 (IEEE 802.15.4).

**DEF-16 (message number).** A *message number* is a `u16` that names one payload a platform has
for one battery device. The values are: `0` nothing waiting; `1` to `65 534` an application
payload; `65 535` a registry update (DEF-17). The platform gives the number of an application
payload, counts onwards with every new payload, so that two payloads one after the other never
have the same number, and starts again at `1` after `65 534` (REQ-M-62); `65 535` is reserved and is never an
application payload's number. The number travels in the ACK (message 5) and in the AAD of the
fetched data and of the last ACK, so the battery device knows which payload it is reading.

**DEF-17 (registry update).** A *registry update* is a list of signed registry changes (DEF-R-5,
§4.6) that the wired device fetches to a battery device under message number `65 535`. A signed
change holds one or more entries (one operation each: add, replace or remove a device), all
applied together or not at all (REQ-R-17). It is a
fetched payload like any other: one payload in the fetch of one exchange (REQ-B-11).

## 1.4 Message set

**DEF-7 (message set).** NTL has nine messages. Each has a fixed place in the exchange:

| # | Message | Direction | Size (octets) | Defined in |
|---|---|---|---|---|
| 1 | broadcast | wired → all | 24 | §3.1 |
| 2 | read | battery → wired | 0 (BLE: a normal read) or 1 (802.15.4: `0x01`) | §3.4 |
| 3 | nonce message | wired → battery | 21 | §3.3 |
| 4 | data | battery → wired | 36 + `n`, `0 ≤ n ≤ 65 535` | §3.5 |
| 5 | ACK | wired → battery | 18 | §3.7 |
| 6 | read | battery → wired | 0 or 1, as 2 | §3.4 |
| 7 | fetched data | wired → battery | 30 + `n`, `0 ≤ n ≤ 65 535` | §3.6 |
| 8 | ACK | battery → wired | 16 | §3.9 |
| 9 | ACK without a download ("already have it"), in place of 6, 7 and 8 | battery → wired | 28 | §3.9 |

The wired device also sends the **refusal byte** (1 octet, §3.8) when it refuses a data message.
It has no place in these steps: it ends the exchange instead. A binding MAY put octets of
its own in front of a message (for example the frame-type octet of `ieee802154.md` §9.2); they
are the binding's, are not part of the message, and MUST NOT change any of its bytes.

The message type octets are the first octet of the associated data (REQ-C-7): `0x01` data,
`0x02` ACK, `0x03` fetched data, `0x05` last ACK, `0x06` ACK without a download; `0x04` is the first octet of the code input of
the nonce message (REQ-M-41). No other message type octet exists. The refusal byte carries no
type octet: it is one octet long and no message of this protocol is one octet long.

**REQ-B-2 (message set).** A conforming implementation MUST implement every message of DEF-7
that its role sends or receives: a battery device sends the read, the data, the last ACK and the ACK without a download
and receives the broadcast, the nonce message, the ACK, the fetched data and the refusal byte; a
wired device sends the broadcast, the nonce message, the ACK, the fetched data, the last ACK and
the refusal byte and receives the read, the data and the ACK without a download.

**REQ-B-3 (pieces).** A data message (36 + `n` octets) and a fetched-data message (30 + `n`
octets) are sent **in pieces**: the octets of the message are cut into consecutive pieces, in
order, from octet 0, each of at most the largest piece of the binding (REQ-BC-6, `gatt.md` §5.3,
`ieee802154.md` §9.3); the last piece carries the remainder. No other message is split, and no
piece carries a length of its own: a receiver concatenates the pieces in the order received. A
message is one piece when it fits the largest piece (REQ-M-46). A piece MUST NOT be split or
joined in a frame, and two messages MUST NOT share a piece.

**REQ-B-4 (protocol version).** The protocol version octet of the nonce message MUST be `0x01`.
A battery device that receives any other value MUST end the exchange with the outcome
`UNSUPPORTED_VERSION` and MUST NOT send a data message. A wired device MUST NOT send any other
value.

**REQ-B-10 (a message in pieces).** A receiver MUST concatenate the pieces of a message in the
order received and keep no piece after the message ends. A message is **complete** when its
octets add up to the length its own fields announce (REQ-M-47 for the data message, REQ-M-55 for
the fetched data). Until then the receiver MUST NOT verify, accept or hand anything to its
application (REQ-M-50). A receiver MUST refuse a piece that would carry more octets than the
message has (REQ-M-48, REQ-M-49) and MUST discard the pieces of a message that is not completed
in the exchange.

**REQ-B-11 (one payload in each direction per exchange).** One exchange carries one data message
(the push; it may be empty, REQ-M-25) and at most one fetched-data message (the fetch). A message
sent in several pieces counts as one. If more is waiting, the battery device may start another
exchange at once with an empty push (REQ-M-25); the application decides.

## 1.5 The two implementations

The Android implementation and the Nordic implementation expose the same operations (§7) and are
held to the same conformance tests (`conformance.md`). Neither is privileged: where this spec and
an implementation disagree, this spec is right (README, change rule). Implementation notes are in
`doc/implementing.md`. Each implementation implements at least one binding (REQ-BC-1).

## 1.6 The exchange

The exchange has eight steps:

1. The wired device broadcasts the 24-octet broadcast payload at the period its application
   supplies (§6.4, REQ-A-21).
2. The battery device listens at the listening policy of §6.4, which is its application's
   (REQ-A-21). For each broadcast it evaluates the acceptance rule (§3.2): the wired device is in
   its registry and the code verifies. If a payload is pending (a `submit` call, §7.2) and the
   verdict is `ACCEPT`, it becomes a candidate and asks its binding to open an exchange with that
   wired device (§1.7, REQ-BC-2). The time of an accepted broadcast is passed to the
   application; the protocol stores nothing about it (REQ-A-22).
3. The battery sends the read (message 2): on BLE a normal read, which carries no NTL octet; on
   802.15.4 the one-octet request `0x01` (§3.4).
4. The wired device answers with the nonce message: `u8(0x01) || u32be(wiredId) || W(8) ||
   code(8)` (21 octets, §3.3). A new `W` is drawn for it (REQ-N-14); one nonce message is issued
   per exchange (REQ-N-13). The battery checks the version octet, the wired device ID and the
   code (REQ-M-13); if any fails no data message is built.
5. The battery draws its nonce `B` (12 new random octets, REQ-N-15) and sends the data message:
   `u32le(batteryId) || registry version(2) || B(12) || length(2) || ciphertext || tag(16)`
   (36 + `n` octets, in pieces, §3.5), with the AAD `0x01 || u32le(batteryId) || registry
   version(2) || u32be(wiredId) || W || length(2)`.
6. The wired device concatenates the pieces; after the last piece it checks once (REQ-M-21): the
   length, the battery ID in the registry, that an exchange nonce `W` is outstanding and unused,
   and the tag. If it accepts, it sends the ACK (message 5, 18 octets: the message number and a
   tag, §3.5) and delivers `(senderId, payload, registryVersion)` to its application (§7.4); if
   it rejects, it sends the refusal byte (§3.8). Any data message uses up the outstanding `W`
   (REQ-N-6).
7. The battery verifies the ACK (tag under `K_WB` with the `B` of its data message, the `W` of
   the exchange, the hash of its payload and the message number; REQ-M-34). **Only a valid ACK
   means "delivered"** to the application (§7.2). A message number of `0` ends the exchange
   there; a number `1` to `65 534` or `65 535` tells the battery that a payload is waiting. A
   number of `1` to `65 534` that its application received last is not fetched: the battery answers
   with the ACK without a download (message 9, 28 octets, §3.9), the wired device reports the
   payload as delivered (REQ-M-66), and the exchange ends; `65 535` is always fetched (REQ-A-25).
8. Otherwise the battery sends the read again (message 6, as 2) and receives the fetched data (30 + `n`
   octets, in pieces, §3.6): the wired device's nonce `N`, the length, the ciphertext and the
   tag. A length of `0` is "not ready": the battery may read again (REQ-M-56). When the message
   is complete the battery checks it once (REQ-M-55), hands the payload to its application
   (message numbers `1` to `65 534`) or applies the registry changes it carries (`65 535`,
   §4.6), and sends the last ACK (message 8, 16 octets, §3.9). Only a valid last ACK means, to
   the wired device, that the battery has the data (§7.4).

The exchange ends as the binding defines (REQ-B-8); the wired device returns to broadcasting
after the delay its application supplies (REQ-A-21). The state machines, the timeouts and every
failure transition are normative in `state.md`.

## 1.7 The binding contract

**REQ-BC-1 (a binding is complete).** An implementation MUST implement at least one binding of
this specification and MUST implement it in full: every rule of its chapter and every rule the
core delegates to it.

**REQ-BC-2 (what a binding provides).** A binding MUST provide the core with the operations and
the events of this table. "The core asks" is the command of the state machine (`state.md` §6.1,
§6.2); the binding carries it out and reports the event when it is done.

| | Operation or event | What the core asks or receives | BLE (`gatt.md` §5) | 802.15.4 (`ieee802154.md` §9) |
|---|---|---|---|---|
| 1 | **broadcast** | `StartBroadcast`, `StopBroadcast`, `RestartBroadcast(delay)`: the 24-octet payload of §3.1 to all | one advertisement per period, connectable (REQ-G-7, REQ-G-16) | one broadcast data frame per period, no MAC acknowledgement (§9.6) |
| 2 | **open and close an exchange** | `OpenExchange(peer)`, `CloseExchange(peer)`; reports `ExchangeOpened(peer)` and `ExchangeClosed(peer)` | a connection is opened and closed (§5.7.1) | a record is opened by the peer's first frame and closed by the timer or after the last message (§9.5) |
| 3 | **deliver a message** | `SendMessage(kind, bytes)`: one message of DEF-7, or one piece of a message in pieces, to the peer; `MessageReceived(peer, kind, bytes)`: one message or one piece received; `MessageDelivered(kind)`: a message or piece the core asked to send has been issued by the binding; `Requested(kind)`: the battery asks for the next message (the read; pulled bindings, REQ-BC-10). `kind` is `READ`, `NONCE_MESSAGE` (wired), `DATA` (wired), `ACK`, `FETCHED_DATA`, `ACK8` (battery) | a read, a write or a notification of a characteristic (§5.1) | one unicast data frame per message or piece, one frame-type octet in front of it (§9.2) |
| 4 | **largest piece** | the constant `MAX_PIECE` (REQ-BC-6): the largest number of octets of a message in one piece | `maxPiece(MTU)` = min(MTU − 3, 512) (§5.3) | 103 octets (§9.3) |
| 5 | **report a failure** | `DeliveryFailed(kind, issued)` and `RadioUnavailable` | a failed write, a lost connection, the adapter's radio error (§5.7) | MAC retries used up, a refused transmit, a radio error (§9.6) |
| — | **broadcast received** (battery only) | `BroadcastReceived(payload, peer, rssi)`: the 24-octet payload of a broadcast, the peer's link-layer address, the signal level | a scan report (§5.7.2) | a received broadcast frame (§9.7) |
| — | **timers** | the core's timers of REQ-S-3 and REQ-S-9 are run by the binding; it reports `TimerFired(timer)` | §5.7 | §9.6, §9.7 |
| — | **store** | the store of REQ-N-5 (one write of a change, atomic, §4.6); the wired device stores the registry and the signed changes it holds (§4.6) | unchanged | unchanged |

**REQ-BC-3 (the binding does not interpret a message).** A binding MUST NOT alter, pad,
truncate, split or join the octets of a message that the core hands it: the octets handed to
`SendMessage` are the octets of a piece of the message and the octets reported by
`MessageReceived` are the octets that were sent. Cutting a message into pieces and
concatenating them is the core's (REQ-B-3, REQ-B-10). A binding MAY put octets of its own in
front of a message (DEF-7) and states exactly where in its chapter.

**REQ-BC-4 (what the binding refuses).** A binding MUST drop and count a frame that fails its
own checks — framing, length, type, direction, addressing, the exchange's peer, a duplicate —
and MUST NOT report it to the core: no state of the core changes and no outcome follows. The
counters are per reason and carry counts only, no field values (REQ-M-8). Each binding lists its
checks and its counters (`gatt.md` §5.4, `ieee802154.md` §9.6).

**REQ-BC-5 (a link-layer acknowledgement is not the NTL ACK).** No acknowledgement or delivery
confirmation of the radio layer is acceptance of a data message or of an ACK: the two bindings
name theirs (`gatt.md` §5.4, `ieee802154.md` §9.6). Acceptance of a data message is the wired
device's validation of REQ-M-21; acceptance of an ACK is the battery's verification of REQ-M-34;
acceptance of the last ACK is the wired device's verification of REQ-M-60, and of the ACK
without a download that of REQ-M-66. A lower-layer
confirmation MAY be used to end a retry of the binding's own, and for nothing else.

**REQ-BC-6 (the largest piece).** A binding MUST state one constant, fixed by its chapter:
`MAX_PIECE`, the largest number of octets of a message that one piece of its binding carries.
The values are: BLE — `maxPiece(MTU)` = min(MTU − 3, 512) (§5.3, REQ-G-22); 802.15.4 — 103
(`ieee802154.md` §9.3, REQ-I-9). The largest payload is 65 535 octets on both bindings: the
length fields of the data message and of the fetched data are 2 octets (REQ-M-42).

**REQ-BC-7 (a refusal).** Where the wired device's state machine decides that a request is not
served and no NTL message is sent (the command `Refuse(kind)`), the binding expresses the refusal
as its chapter defines. A binding that can answer a request with an error does so (BLE: an ATT
error response, `gatt.md` §5.5); a binding that cannot leaves the request unanswered (802.15.4:
nothing is sent, `ieee802154.md` §9.6). A refusal changes no state of the core (REQ-BC-4).

**REQ-BC-8 (timers and state are the core's).** The states of `state.md` §6 and their timers
(REQ-S-3, REQ-S-9) are the core's. A binding runs the timers it is asked to run and reports
`TimerFired`; it has no timer of its own that changes a state of the core. A wait that belongs to
the binding alone is named as a binding-level wait in its chapter and ends in a core event or in
a core outcome.

**REQ-BC-9 (peer identity).** A binding identifies the peer by its link-layer address — opaque
to the core, at most 8 octets — and reports it with `ExchangeOpened`, `ExchangeClosed` and
`MessageReceived`. The wired device keys its record on the peer its binding reports (REQ-B-7,
REQ-S-2). The NTL device ID in a message is not a peer identity: a binding MUST NOT deliver a
message whose link-layer address is not the one it expects (REQ-BC-4).

**REQ-BC-10 (the read: pulled or pushed).** On every binding the read (messages 2 and 6) is the
battery's request for the next message, and the message that answers it belongs to the wired
device: a *pulled* binding delivers the nonce message and the pieces of the fetched data in
answer to a read of the battery (BLE: a read of the characteristic, `gatt.md` §5.1); on
802.15.4 the one-octet request is a message of its own, which the wired device answers
(`ieee802154.md` §9.6). One nonce message is issued per exchange (REQ-N-13).

## 1.8 One exchange at a time

**REQ-B-7 (one exchange at a time).** A wired device MUST serve one exchange at a time
(`MAX_SESSIONS` = 1, REQ-K-1). A second peer that asks for an exchange while one is open MUST
NOT be served: the binding drops its messages and counts them (REQ-BC-4) and MUST NOT alter the
record of the open exchange (BLE: a second connection is disconnected at once, REQ-G-6; 802.15.4:
a frame from another address is dropped, `ieee802154.md` §9.5). A battery device MUST NOT open a
second exchange with the same wired device while one is open.

**REQ-B-8 (start and end of an exchange).** Each binding defines when an exchange starts and
when it ends: the BLE binding in `gatt.md` §5.7.1 (a connection), the 802.15.4 binding in
`ieee802154.md` §9.5 (a record opened by the peer's first frame). An exchange starts with
`ExchangeOpened` and ends with `ExchangeClosed`. After `ExchangeClosed` the wired device returns
to broadcasting after the delay its application supplies (REQ-K-2), and the battery reports its
outcome once (REQ-S-10).
