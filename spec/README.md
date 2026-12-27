# NTL — protocol specification

Version **1.0.0**, the first published version. Its changes are recorded in `CHANGELOG.md`.

A battery device sends a payload to a wired device it hears (the push), and may take a payload
waiting for it (the fetch), which can be a signed update of the device registry:

| Message | Octets | Carries |
|---|---|---|
| broadcast | 24 | the wired device's ID, time and position, and an 8-octet code |
| read | 0 on BLE, 1 on 802.15.4 | asks for the nonce message |
| nonce message | 21 | protocol version, the wired device's ID, the challenge `W`, an 8-octet code |
| data | 36 + n | the battery device's ID and registry version, the nonce `B`, the encrypted payload |
| ACK | 18 | the message number of what is waiting, and a tag |
| fetched data | 30 + n | the nonce `N`, the encrypted payload; length 0 means "not ready" |
| last ACK | 16 | a tag |
| ACK without a download | 28 | the battery device has that payload already |

Neither device stores a time, a counter or a nonce.

This folder is the **normative specification** of the NTL protocol: the messages, the
cryptographic suite, the key schedule, the nonce and replay rules, the registry and its signed
updates, the state machines, the constants, the application programming interface, the security
statements, the conformance tests, and the two bindings that carry the protocol over a radio —
BLE (`gatt.md`) and IEEE 802.15.4 (`ieee802154.md`). It is one document set with one target: the
Android implementation (Kotlin) and the Nordic implementation (C, PSA Crypto) are both written
against this text and against nothing else. An implementation is conformant when it passes the
tests of `conformance.md` and meets every requirement marked MUST.

## What the spec covers

| § | File | Content |
|---|---|---|
| 1 | `protocol.md` | the roles, the identifiers and their byte order (DEF-n), the message set, the exchange, **the binding contract** (§1.7, DEF-15, REQ-BC-n), the protocol version |
| 2 | `crypto.md` | the crypto suite (P-256, ECDH, HKDF-SHA-256, AES-128-GCM, AES-128-CMAC, ECDSA), the key schedule and the two keys `K_BW`, `K_WB` (REQ-C-n), the challenge `W` and the nonces `B`, `N` (REQ-N-n), the random generator (REQ-C-12), the authenticated envelope and the associated data, the registry signature (REQ-C-13) |
| 3 | `messages.md` | the broadcast and its acceptance rule (REQ-M-n), the read, the nonce message, the data message in pieces, the ACK, the fetched data and "not ready", the last ACK, the refusal byte, the message number |
| 4 | `registry.md` | the registry file, the version and the serial-number comparison, the signed registry change and the list of changes, the size of a change, provisioning |
| 5 | `gatt.md` | **the BLE binding**: service, three characteristics, derived UUIDs, ATT behaviour, MTU, the pieces, the binding's states, its parameters (REQ-G-n, and the BLE rules REQ-M-2, REQ-M-20, REQ-M-22, REQ-M-27…REQ-M-31, REQ-K-6, REQ-R-5) |
| 5b | `ieee802154.md` | **the IEEE 802.15.4 binding**: the frame, frame-type octets, sizes, the exchange record, the state tables, duplicates and MAC acknowledgements, the parameters, the cases TC-41…TC-51 and TC-56 (DEF-I-n, REQ-I-n) |
| 6 | `state.md` | the state machines (REQ-S-n), the status codes, the constants and the timing (REQ-K-n) |
| 7 | `api.md` | the API surface both implementations expose (REQ-A-n), the parameters the application supplies (REQ-A-21), the fetch handler, the outcome values |
| 8 | `security.md` | the trust anchor, what the protocol does and does not protect, the residual threats, the out-of-scope list, the formal model (§8.6) |
| — | `conformance.md` | what conformance means, the vectors V1 to V7 (§2.1), the cases TC-1…TC-111 |
| — | `doc/implementing.md` | where the code lives, what each implementation must provide |
| — | `CHANGELOG.md` | the version history of this spec |

## Reading order

1. `protocol.md` — the roles and the exchange in one page.
2. `crypto.md` and `messages.md` — read together: the keys, the nonces, then the bytes.
3. `state.md` — the state machines an implementer codes and the constants.
4. `gatt.md` — the BLE binding: how the messages are carried. Then `ieee802154.md`.
5. `registry.md` — what is provisioned, and the signed changes.
6. `api.md` — the surface the application calls.
7. `conformance.md` — the tests you must pass, then `doc/implementing.md`.
8. `security.md` — the claims the spec makes, and what it does not stop.

## Normative words

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT** and **MAY** are to be
interpreted as in RFC 2119. `MUST` marks a requirement a conforming implementation has to meet;
`SHOULD` marks a requirement whose breach is allowed only with a written reason in the
implementation's conformance report; `MAY` marks an option. Everything that is not marked is
explanatory.

## Identifier scheme

| Prefix | Where | Meaning |
|---|---|---|
| `DEF-n` | `protocol.md` §1 | a definition (identifiers, byte order, the message set) |
| `REQ-B-n` | `protocol.md` §1 | a requirement on the protocol as a whole |
| `REQ-BC-n` | `protocol.md` §1.7 | a requirement of the binding contract |
| `REQ-I-n`, `DEF-I-n` | `ieee802154.md` §9 | a requirement, a definition, of the IEEE 802.15.4 binding |
| `REQ-C-n` | `crypto.md` §2 | a requirement on the suite, the key schedule or the envelope |
| `REQ-N-n` | `crypto.md` §2.4 | a requirement on the challenge `W`, the nonces `B`, `N` and the replay rules |
| `REQ-M-n` | `messages.md` §3 | a requirement on a message |
| `REQ-R-n` | `registry.md` §4 | a requirement on the registry and its signed changes |
| `REQ-G-n` | `gatt.md` §5 | a requirement on the GATT profile |
| `REQ-S-n` | `state.md` §6 | a requirement on a state machine or on a status code |
| `REQ-K-n` | `state.md` §6.4 | a requirement on a constant or a timing value |
| `REQ-A-n` | `api.md` §7 | a requirement on the API surface |
| `SEC-n` | `security.md` §8 | a security statement the spec makes |
| `OOS-n` | `security.md` §8.4 | an item declared out of scope |
| `TC-n` | `conformance.md` | a test case with its exact inputs and expected bytes |

Some numbers are not used. A number is never given to another requirement.

## The rule that makes the spec the source of truth

1. **This spec is normative.** Code that disagrees with it is a bug in the code. A test that
   disagrees with it is a bug in the test.
2. **A change to the spec is a version bump.** Any change to a `DEF`, `REQ`, `SEC` rule or
   test vector bumps the spec version — **major** for a change that alters bytes on the air, the
   accepted inputs, the state machines or a status value; **minor** for a clarification that does
   not — and records the change in `CHANGELOG.md`. The spec version's major number is the protocol
   version: protocol version `0x01` (DEF-14) is spec `1.x.y`.
3. **A version bump updates both implementations in the same change.**
4. **The versions that produced a result are recorded with the result.**

## Points settled by this specification

| Item | Question | Answer |
|---|---|---|
| OI-1 | the HKDF info strings | the two strings are `NTL-v1 B-to-W` and `NTL-v1 W-to-B` (REQ-C-3) |
| OI-2 | registry version comparison and an update | the battery sends its registry version in the data message; a wired device that sees it behind offers the signed changes (REQ-R-21) |
| OI-3 | a request that is not allowed in the current state | an ATT application error `0x80` (§5.5) |
| OI-4 | outcomes that never appear on the air | local codes `0x0100`–`0x0104` (§7.3) |
| OI-5 | BLE link parameters | implementation note (`doc/implementing.md` §3.2) |
| OI-6 | MTU and payload length | the limit bounds a **piece**, not a payload: `maxPiece(MTU)` = min(MTU − 3, 512), minimum MTU 67 (`gatt.md` §5.3); the largest payload is 65 535 octets (REQ-M-42) |
| OI-7 | is an empty payload allowed? | allowed, and it is how a battery device asks whether something is waiting (REQ-M-25) |
| OI-8 | the coordinate ranges of the broadcast | no range rejection (§3.2); a receiver MAY count it |
| OI-9 | persistence | a device stores the registry, the platform's public key and, on a wired device, the signed changes; nothing of an exchange is stored (REQ-N-5, REQ-R-18) |
| OI-10 | the protocol version octet | `0x01` (DEF-14, REQ-B-4) |
| OI-11 | the vendor values | parameters of the application (REQ-A-21) |
| OI-12 | the 802.15.4 parameters | the application's (REQ-I-10) |
| OI-13 | the invocation limit of SP 800-38D §8.3 | 1.0.0 keeps no count: the nonces are random 96-bit values and the risk is the birthday bound (REQ-C-5) |
| OI-14 | a citation of RFC 9175 | closed: DEF-N-2 cites RFC 9175 §5 |
| OI-15 | re-provisioning | installs a new registry; the signed changes of a wired device that still follow it are kept (REQ-R-12) |
