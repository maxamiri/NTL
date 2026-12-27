# Implementing NTL (spec 1.0.0)

Notes for an implementer. The normative text is §1–§8 and the binding chapter of the
implementation (`gatt.md` §5 for BLE, `ieee802154.md` §9 for 802.15.4); this file says where the
code lives, what the protocol core has to look like, and which platform details need care. The BLE-specific platform notes are in `gatt.md` §5.9; the 802.15.4 ones in
`ieee802154.md`.

## 1. Where the code lives

- **Android:** the existing modules `Common`, `BatteryApp`, `WiredApp` of this repository, and
  the pure-JVM module `protocol/` (package `io.github.maxamiri.link.protocol`). The protocol core
  lives in `protocol/`; the Android services are adapters.
- **Nordic:** one Zephyr application in `nordic/` (NCS v3.4.3), one C protocol
  core (`ntl_core`) with no Zephyr types, and thin adapters for the radio stack of the binding,
  PSA Crypto and the storage.

- **ESP32-C6:** one ESP-IDF application in `esp/`, with the same C protocol core.

## 2. The protocol core

**2.1 The units.** Both implementations split the core the same way (names are suggestions; the
grouping is the requirement). The units name no radio; the binding's units are in its chapter.

| Unit | Content | Spec |
|---|---|---|
| `Broadcast` | the 24-octet payload encode/decode, the code under `K_bc`, the acceptance rule (no stored time: `ACCEPT`, `BAD_LENGTH`, `UNKNOWN_DEVICE`, `BAD_MAC`), the time passed to the application | §3.1, §3.2 |
| `Read` | the read message: 0 octets on BLE, the 1-octet `0x01` on 802.15.4 | §3.4 |
| `NonceMessage` | 21 octets: parse/build, the 14-octet code input and the 8-octet code under `K_bc`, the checks of REQ-M-13 | §3.3 |
| `DataMessage` | the 36 + n octets: header (ID, registry version, `B`, length), the AAD of 21 octets, the plaintext; assembled from pieces | §3.5 |
| `FetchedData` | the 30 + n octets: `N`, length, ciphertext, tag; length 0 = "not ready"; the AAD of 25 octets | §3.6 |
| `AckMessage` | the 18-octet ACK: the message number and the tag over the AAD of 47 octets | §3.7 |
| `LastAck` | the 16-octet tag over the AAD of 49 octets | §3.9 |
| `Refusal` | the 1-octet refusal byte (`0x01`, `0x02`, `0x03`) | §3.8 |
| `Pieces` | cutting a message into pieces of at most `MAX_PIECE` and concatenating them; the "complete" rule (`36 + n`, `30 + n`); too many / too few octets | §3.5.1, REQ-B-10 |
| `Registry` | the binary codec, the version compare, the signed change (a count `k` and `k` entries), the list of changes, the apply rule (all or nothing; stop at the first failure), the atomic store | §4 |
| `KeyDerivation` | ECDH, HKDF, `K_BW`, `K_WB` (two strings) | §2.2, §2.3 |
| `Aead` | encrypt/decrypt with AAD, tag check, the outcome value | §2.5 |
| `Challenge` | `W`: drawn for every nonce message (REQ-N-14), held in RAM, used once (REQ-N-6); no persist, no counter | §2.3, §2.4 |
| `Nonces` | `B` (battery, every data message) and `N` (wired device, every fetched-data message): 12 new random octets each time (REQ-N-15, REQ-N-16); nothing kept, nothing stored | §2.4 |
| `BatterySession` | the state machine `DEF-S-2` (`LISTENING`, `CANDIDATE`, `READ_NONCE`, `SENDING`, `WAIT_ACK`, `READ_FETCH`, `DONE`, `END_EXCHANGE`, `COOLDOWN`), the timers, retry | §6.2 |
| `WiredSession` | the state machine `DEF-S-1` (`BROADCASTING`, `EXCHANGE_OPEN`, `NONCE_ISSUED`, `RECEIVING`, `VALIDATED`, `ACK_SENT`, `FETCHING`, `REJECTED`), the exchange record, the buffer of the message in pieces | §6.1 |
| `Outcome` | the values of §6.3 (`0x00`–`0x03`, `0x06`, `0x07`, `0x0100`–`0x0104`) | §7.3 |

The position input of REQ-A-20 (`setPosition` in Kotlin, `ntl_wired_set_position` in C): the record
is built from the last value supplied, there is no age rule and no fallback position, and no
broadcast message is built before the first value (REQ-A-20, REQ-M-6).

The binding's units are separate from these and talk to the core through the events and commands
of REQ-BC-2 only: the BLE binding's GATT service and client (`gatt.md` §5.9); the 802.15.4
binding's frame codec (`frame154Encode`, `frame154Decode`) and its broadcast and listening
schedules (`ieee802154.md` §9.2, §9.9).

**2.1b Broadcast notes (implementation, not protocol).** These are left to the implementation by
REQ-K-2 and REQ-A-21:

- the broadcast message is rebuilt at each second boundary of the wired device's time (DEF-4) and
  sent at the period the application supplies (`broadcastPeriodMs`);
- the broadcast is restarted only when the payload changes or after an exchange has ended; it
  MUST NOT be stopped and restarted for every new position value it is given;
- a failed broadcast start is retried after 1000, 2000, 4000 ms and then every 8000 ms, without
  limit, until it succeeds or the device is stopped; the "broadcasting" flag is set only on
  success. (BLE platform notes in `gatt.md` §5.9.)

**2.2 Three random values, and nothing kept.** The core draws from the platform's cryptographic
random generator in three places and only there (REQ-C-12): the challenge `W` of every nonce
message (8 octets, REQ-N-14), the `B` of every data message of the battery device (12 octets,
REQ-N-15) and the `N` of every fetched-data message of the wired device (12 octets, REQ-N-16). The
C core is given `int ntl_random(uint8_t *out, size_t len)` (0 = filled) through its platform
interface, the Kotlin core a `RandomSource` interface with a `SecureRandom` implementation; a test
injects the values there and nowhere else. A generator that does not fill the buffer, or an
all-zero value, is a failure (wired: no message, `NOT_NOW`; battery: no data message, `PROTOCOL`);
no fixed value and no partly filled value may be used in its place. No value is kept across
messages and none is stored. One other value of a radio is drawn outside the core and is not NTL's:
the first MAC sequence number of the 802.15.4 binding (REQ-I-16, `ieee802154.md` §9.8).

**2.3 Direction of the calls.** `BatterySession` and `WiredSession` are driven by events and emit
commands; they perform no I/O. A binding adapter translates: (battery) received frames, the
binding's confirmations, timers ↔ events; (wired) received messages, the opening and closing of
the exchange, the binding's confirmations, timers ↔ events. The timer interface is a start/cancel
pair with the values the application supplies (REQ-A-21); the store interface is get/put with a
"durable before return" contract (REQ-R-18).

Notes on the adapter:

- `ReportOutcome` is the return value of `handle()`; the adapter reads it from the command list;
- an adapter that holds a notification its platform reports before the result of the write it
  answers must feed it after that result: the two callbacks of one exchange arrive in either order
  on BLE (`gatt.md` §5.9), and REQ-M-37 then holds;
- a piece of a data message the binding refuses at once — its send call returns failure and nothing
  was sent — is reported to the core as a transport failure (`DISCONNECTED`, `issued` = false), not
  as a refusal; the core may retry only that case and the states before the data message (REQ-S-6);
- the buffer of a message in pieces is part of the wired device's exchange record (REQ-S-2): it is
  emptied when the exchange closes and never written to the store.

**2.3a The timers of the two roles (REQ-S-3, REQ-S-9).** The wired adapter runs two timers whose
durations are the application's parameters `setupTimeoutMs` (default 30 000 ms) and `idleTimeoutMs`
(default 10 000 ms): the first from `ExchangeOpened` to the first NTL operation (a read or a data
piece), the second from that operation on, restarted by every NTL operation and by every message
the adapter sends in answer to one. It feeds the core each of the NTL operations as an event.
Binding-level events are not NTL operations: a BLE adapter MUST NOT let the MTU response or the
discovery responses restart either timer; a 802.15.4 adapter MUST NOT let a MAC acknowledgement, a
transmission confirm or a broadcast transmission restart either timer. The battery adapter reports
each message received in the current state to the core, so that the state's timer of REQ-S-9
restarts on it. The BLE binding's own two timers (connect, discover) are the adapter's and are in
`gatt.md` §5.7.

**2.4 The store.** The persistent values of 1.0.0 are: the registry file (§4), the platform's
public key (REQ-R-14) and, on a wired device, the signed changes it holds (REQ-R-19). **Nothing of
an exchange is stored**: no time, no counter, no nonce. A device
whose storage was erased starts normally (SEC-13).

A signed registry change is stored with its version in one atomic write (REQ-R-18): write the new
registry file (its header carries the new version) to a second slot and commit it, or write the
change and the version in one put; after a power loss the device holds the old registry with
version `n` or the new one with version `n + 1`. A store that cannot write atomically uses the
two-copy technique: the file is kept in two copies written in the same commit, the valid copy with
the larger version is taken at load, and the battery role stops on a store it cannot read.

A change holds one or more entries (DEF-R-5, §4 of the spec): the implementation parses the count
`k` and the `k` entries (`u8(operation) || body`, entries in strictly ascending device-ID order),
checks the versions, the signature and every entry on a copy of the registry, and writes the new
registry in one commit only when all of them passed (REQ-R-17, REQ-R-18). A change in which one
entry fails leaves the registry and its version as they were.

**2.5 The cryptographic interface (HAL).** Six operations, no more (the random generator of
REQ-C-12 is a separate platform service):

```
agree(ownPrivateKey, peerPublicKey) -> 32-octet Z          (x-coordinate only)
aeadEncrypt(key, nonce, aad, plaintext) -> ciphertext‖tag
aeadDecrypt(key, nonce, aad, ciphertext‖tag) -> plaintext | failure
cmac(key, message) -> 16 octets                            (the broadcast's code and the nonce message's code: the first 8)
sha256(payload) -> 32 octets
ecdsaVerify(platformPublicKey, sigInput, signature64) -> true | false   (the registry change, REQ-C-13)
```

and the random generator, separate from these:

```
ntl_random(uint8_t *out, size_t len) -> 0 when filled        (REQ-C-12; Kotlin: RandomSource)
```

**2.6 The start-up line.** An implementation of this version prints at its start the specification
version it implements — `spec 1.0.0` — and the numbers of REQ-K-1 by which a reader tells two
versions apart: `NTL_PROTOCOL_VERSION` `0x01`, `NTL_CHALLENGE_LEN` 8, `NTL_NONCE_LEN` 12,
`NTL_DATA_OVERHEAD` 36, `NTL_FETCH_OVERHEAD` 30, `NTL_MAX_PAYLOAD` 65535. The line is the same on
the Kotlin and the C core; a conformance report quotes it.

## 3. Platform notes

**3.1 Android (Kotlin, JCA).**

- `KeyAgreement.getInstance("ECDH")` returns the 32-octet big-endian x-coordinate; check the length
  is 32.
- `Cipher.getInstance("AES/GCM/NoPadding")` with `GCMParameterSpec(128, nonce)` and `updateAAD(aad)`;
  the plaintext is not padded; the tag is appended by the JCA. `doFinal` throws
  `AEADBadTagException` on a bad tag → outcome `BAD_TAG`.
- HKDF: `HMAC-SHA-256` via `Mac.getInstance("HmacSHA256")`; the two info strings of REQ-C-3 (13
  octets each); `L = 16` in one block per key.
- CMAC: `Mac.getInstance("AESCMAC")` or a CMAC implementation; the code of the broadcast and of the
  nonce message is the first 8 octets of the 16-octet CMAC (REQ-M-1, REQ-M-41).
- ECDSA: `Signature.getInstance("SHA256withECDSA")` gives a DER signature; the wire form is the 64
  octets `r ‖ s` (REQ-C-13), so convert in both directions (decode the DER of a received signature
  into `r`, `s`, each 32 octets big-endian).
- The private key handle is in the Android Keystore: `KeyAgreement` on API ≥ 31; the wrapped
  software key for API 26–30.
- No secret in any `Log.*` call. The codes are MACs, not keys, but they are not logged either.
- The BLE binding's GATT client and server notes are in `gatt.md` §5.9.

**3.2 Nordic (C, PSA Crypto, NCS v3.4.3).**

- Enable `CONFIG_NRF_SECURITY=y` and the driver for the board, and the algorithms:
  `CONFIG_PSA_WANT_ALG_ECDH`, `CONFIG_PSA_WANT_ECC_SECP_R1_256`, `CONFIG_PSA_WANT_ALG_GCM`,
  `CONFIG_PSA_WANT_ALG_SHA_256`, `CONFIG_PSA_WANT_ALG_CMAC`, `CONFIG_PSA_WANT_ALG_HKDF`,
  `CONFIG_PSA_WANT_ALG_ECDSA` and `CONFIG_PSA_WANT_ECC_SECP_R1_256`.
- `psa_raw_key_agreement(PSA_ALG_ECDH, …)` with `PSA_ECC_FAMILY_SECP_R1` / 256: check that the
  output is 32 octets and is the x-coordinate.
- HKDF: `psa_key_derivation_*` with `PSA_ALG_HKDF(SHA_256)`; pass the 32 zero octets as the salt
  explicitly; the info strings are REQ-C-3's (two, 13 octets each); `L = 16`.
- AES-GCM: a 96-bit nonce only (the CRACEN constraint of nRF54L15; the nRF52840 runs GCM in
  software). The tag is 16 octets; `psa_aead_decrypt` returns `PSA_ERROR_INVALID_SIGNATURE` on a bad
  tag → `BAD_TAG`.
- CMAC: `psa_mac_compute` with `PSA_ALG_CMAC`; over the 16-octet record of the broadcast and over
  the 14-octet code input of the nonce message, take the first 8 octets (REQ-M-1, REQ-M-41).
- ECDSA verification: `psa_verify_hash` (or `psa_verify_message`) with `PSA_ALG_ECDSA(PSA_ALG_SHA_256)`
  and the 64-octet `r ‖ s` signature converted to the raw PSA form; a failure is a failed change
  (REQ-R-17).
- Storage: PSA ITS (`psa_its_set`/`psa_its_get`) or the Trusted Storage library where TF-M is not
  used. The registry file, the platform's public key and, on a wired device, the signed changes are
  stored (REQ-R-18, REQ-R-19); nothing of an exchange is.
- The BLE binding's advertising, scanning, GATT server and link-parameter notes are in `gatt.md`
  §5.9. The 802.15.4 binding's platform notes are in `ieee802154.md`: the radio's MCPS primitives,
  the duplicate check and the MAC attributes (§9.6, §9.7).

**3.3 Both.**

- The time is unsigned 32-bit on the air (DEF-4). An implementation that keeps a time in store
  keeps a 64-bit value, so that the 2038 limit of a signed 32-bit integer does not apply; the
  protocol asks nothing of the time.
- Coordinates are rounded to nearest, halves away from zero (DEF-5). The position input of REQ-A-20
  takes E4 values already rounded and keeps them unchanged.
- The broadcast carries no registry version (REQ-M-5); the battery sends its own registry version in
  the data message (DEF-M-4).
- One exchange record, keyed by the peer the binding names (REQ-S-2); there is no single "current
  nonce" field shared by clients, and no requester field (REQ-N-12).
- The message length of a data message is at offset 18 and of a fetched-data message at offset 12
  (2 octets, little-endian); a piece carries no length of its own.

## 4. Mistakes of v1.0.0 that this spec forbids

The AES key as the first 16 octets of `Z` (REQ-C-3); no AAD (REQ-C-7); no acknowledgement
(REQ-M-35); the SHA-256 inside the plaintext (REQ-M-18); a single client's nonce overwritten by a
second client (REQ-S-2); no response to a request (REQ-G-11); a silent drop of malformed input
(REQ-G-12); no idle timer (REQ-S-3); an exchange opened with the registry unchecked (REQ-M-7 step
2, REQ-S-4); the epoch-gated state of the battery (REQ-S-4 of v1.0.0); the `Int` epoch and the
truncated coordinates (DEF-4, DEF-5); secrets in the log (REQ-A-19); a private key in the registry
(REQ-R-11).

## 5. Running the tests

See `testing.md`.

## 6. Values of the prototypes (informative)

**These are values of the prototypes, not part of the protocol.** They are the values the Android
and the Nordic prototypes use today; the protocol sets none of them (REQ-A-21), and a conformance
test supplies its own values. The BLE binding's three parameters are in `gatt.md` §5.8; the
802.15.4 values are in `ieee802154.md` §9.4.

| Parameter of REQ-A-21 | Prototype value |
|---|---|
| `broadcastPeriodMs` | 1000 ms |
| `broadcastRestartAfterExchangeMs` | 2000 ms |
| `setupTimeoutMs` (the default) | 30 000 ms |
| `idleTimeoutMs` (the default) | 10 000 ms |
| broadcast retry backoff (implementation, §2.1b) | 1000, 2000, 4000 ms; then 8000 ms |
| `scanWindowMs` | 1000 ms |
| `scanPeriodMs` | 10 000 ms (1 s in 10 s) |
| `readTimeoutMs` | 5000 ms |
| `writeTimeoutMs` | 5000 ms |
| `ackTimeoutMs` | 5000 ms |
| `cooldownMs` | 8000 ms |
| `retryMax` | 2 |
| `backoffMs` | 2000 ms, then 4000 ms |
| `notReadyMax` | 2 |
| `notReadyWaitMs` | 2000 ms |
| BLE binding (`gatt.md` §5.8): `connectTimeoutMs`, `discoverTimeoutMs`, `preferredMtu` | 10 000 ms, 10 000 ms, 247 octets (largest piece 244) |
| BLE link parameters (implementation, `gatt.md` §5.9) | chosen by the central; the Nordic battery device connects with interval 1000 ms, peripheral latency 0, supervision timeout 4000 ms |

Notes of the prototypes that go with the table:

- the broadcast is rebuilt at each second boundary of the wired device's time, and the BLE
  controller's advertising interval is the broadcast period;
- the listening runs one window at a time, with no window over an exchange and no listening in
  `COOLDOWN` (REQ-K-3);
- the wired device's fixed constants of REQ-K-1 (`MAX_SESSIONS` 1, `MAX_NONCE_ISSUES_PER_EXCHANGE`
  1, `MAX_PAYLOAD` 65 535) are **not** in this table: they are part of the protocol; nor are the
  BLE binding's (`MIN_MTU` 67, `MAX_ATTRIBUTE_VALUE` 512, `MAX_PIECE` 512).
