# 7. API surface

Both implementations expose the same operations with the same meaning. The names are given in
the two languages used in this repository — Kotlin (Android) and C (Nordic) — and a conforming
implementation MUST provide those operations (different spelling of a name is allowed if
`doc/implementing.md` records the mapping; the semantics are normative). The protocol core is
free of platform types: the platform layers — the bindings — are adapters that feed the state
machine events and carry out its commands.

## 7.1 What the caller provides once, at start-up

**REQ-A-1 (configuration).** Each implementation is given, once: its own device ID (DEF-3); its
role; the registry (§4) and its version; the platform's public key (REQ-R-14); access to its own
private key by handle (the key never leaves the platform's store: Android Keystore, PSA ITS); a key
agreement and AEAD implementation (the platform's: JCA `KeyAgreement`/`Cipher`, or PSA
`psa_raw_key_agreement`/`psa_aead_*`); a cryptographic random generator (REQ-C-12: `ntl_random` in
C, `RandomSource` in Kotlin); a persistent store for the registry (and, on a wired device, the
signed changes it holds, REQ-R-19) — **no value of an exchange is stored**: no time, no counter and
no nonce; a source of time — a clock for the wired device's time (DEF-4) — the battery device needs
no clock; the parameters of REQ-A-21 (the core's and those of its binding); and a logger that
accepts counts, not field values (REQ-M-8). The API MUST NOT expose the private key or any derived
key to the caller.

**REQ-A-21 (the parameters the application supplies).** A value that is a vendor's choice is not a
constant of this protocol: the application supplies it. The parameters are those of the table;
they are supplied once per role at start-up (REQ-A-1), before the first exchange. Two of them —
the wired device's two time limits — have a default (§6.1, REQ-S-3):
the default applies when the application supplies no value; every other parameter has no default,
and the protocol MUST NOT replace a missing value by one of its own.

| Role | Parameter | Unit | Meaning |
|---|---|---|---|
| wired device | `broadcastPeriodMs` | ms | the period of the broadcast (REQ-K-2, REQ-M-6) |
| wired device | `broadcastRestartAfterExchangeMs` | ms | the delay before broadcasting resumes after an exchange has ended (REQ-S-1, REQ-K-2, REQ-B-8) |
| wired device | `setupTimeoutMs` | ms | the first limit: from `ExchangeOpened` to the first read; default **30 000** (REQ-S-3) |
| wired device | `idleTimeoutMs` | ms | the second limit: inactivity in an open exchange; default **10 000** (REQ-S-3) |
| battery device | `scanWindowMs` | ms | the length of one listening window (REQ-K-3) |
| battery device | `scanPeriodMs` | ms | the period between two listening windows (REQ-K-3) |
| battery device | `readTimeoutMs` | ms | the battery's wait for the nonce message and for the fetched data (REQ-S-9) |
| battery device | `writeTimeoutMs` | ms | the battery's wait for the delivery of a piece of its data message (REQ-S-9) |
| battery device | `ackTimeoutMs` | ms | the battery's wait for the ACK or the refusal byte (REQ-S-9) |
| battery device | `cooldownMs` | ms | how long the device stays in `COOLDOWN` after a `DONE` or a final outcome (REQ-S-5) |
| battery device | `retryMax` | count | how many times one submission is retried after a transport outcome before the data message is sent; `0` = no retry (REQ-S-6) |
| battery device | `backoffMs` | ms, a list | the wait before retry 1, 2, … (`retryMax` values; REQ-S-6) |
| battery device | `notReadyMax` | count | how many reads after a "not ready" the battery device makes before it leaves with `NOT_READY`; `0` = one read only (REQ-M-56) |
| battery device | `notReadyWaitMs` | ms | the wait between a "not ready" and the next read (REQ-M-56) |

The parameters a binding adds are supplied with the same rule and are listed in its chapter:
`gatt.md` §5.8 (BLE: `connectTimeoutMs`, `discoverTimeoutMs`, `preferredMtu`) and
`ieee802154.md` §9.4 (802.15.4: `channel`, `panId`, and the device's extended address).

The battery device's listening policy is also the application's: when it listens, for how long
and in what shape (REQ-K-3). The protocol sets no value for it and no rule on the shape of the
listening.

The protocol sets no further constraint on these values: a wait longer than the wired device's
own limits (`setupTimeoutMs`, `idleTimeoutMs`, REQ-S-3) is ended by the wired device's close, so
the battery reports `DISCONNECTED` in place of `TIMEOUT` (REQ-S-4). The broadcast period and
restart delay, the listening policy, the cooldown and the retry policy are the application's
(SEC-11 (f)).

Kotlin:

```kotlin
/** REQ-A-21: the parameters the wired device's application supplies. */
data class NtlWiredConfig(
    val broadcastPeriodMs: Long,
    val broadcastRestartAfterExchangeMs: Long,
    val setupTimeoutMs: Long = 30_000,   // REQ-S-3: the default
    val idleTimeoutMs: Long = 10_000,
)

/** REQ-A-21: the parameters the battery device's application supplies. */
data class NtlBatteryConfig(
    val scanWindowMs: Long,
    val scanPeriodMs: Long,
    val readTimeoutMs: Long,
    val writeTimeoutMs: Long,
    val ackTimeoutMs: Long,
    val cooldownMs: Long,
    val retryMax: Int,
    val backoffMs: LongArray,
    val notReadyMax: Int,                // REQ-M-56
    val notReadyWaitMs: Long,
)

/** gatt.md §5.8: the BLE binding's parameters. */
data class NtlBleConfig(
    val connectTimeoutMs: Long,
    val discoverTimeoutMs: Long,
    val preferredMtu: Int,
)

/** ieee802154.md §9.4: the 802.15.4 binding's parameters. */
data class NtlIeee802154Config(
    val channel: Int,                 // 11..26
    val panId: Int,                   // 0x0000..0xFFFF
    val extendedAddress: ByteArray,   // 8 octets, the device's own
)
```

C:

```c
/* REQ-A-21: the parameters the wired device's application supplies. */
struct ntl_wired_config {
    uint32_t broadcast_period_ms;
    uint32_t broadcast_restart_after_exchange_ms;
    uint32_t setup_timeout_ms;           /* 0 = the default 30000 (REQ-S-3) */
    uint32_t idle_timeout_ms;            /* 0 = the default 10000 */
};

/* REQ-A-21: the parameters the battery device's application supplies. */
struct ntl_battery_config {
    uint32_t scan_window_ms;
    uint32_t scan_period_ms;
    uint32_t read_timeout_ms;
    uint32_t write_timeout_ms;
    uint32_t ack_timeout_ms;
    uint32_t cooldown_ms;
    uint32_t retry_max;
    const uint32_t *backoff_ms;          /* retry_max values */
    uint32_t not_ready_max;              /* REQ-M-56 */
    uint32_t not_ready_wait_ms;
};

/* gatt.md §5.8: the BLE binding's parameters. */
struct ntl_ble_config {
    uint32_t connect_timeout_ms;
    uint32_t discover_timeout_ms;
    uint16_t preferred_mtu;
};

/* ieee802154.md §9.4: the 802.15.4 binding's parameters. */
struct ntl_ieee802154_config {
    uint8_t channel;                 /* 11..26 */
    uint16_t pan_id;
    uint8_t extended_address[8];     /* the device's own, in transmission order */
};
```

`backoffMs` has `retryMax` entries (REQ-S-5).

## 7.2 Battery device

**REQ-A-2 (submit).** The battery device's one operation is: **submit a payload for the next
exchange and return its outcome**.

Kotlin:

```kotlin
interface NtlBattery {
    /** Hand [payload] to the protocol for the next exchange; returns when the exchange is over. */
    fun submit(payload: ByteArray): Outcome
    /** Cancel the pending submit: it returns CANCELLED. */
    fun cancel()
    /** REQ-A-26: the fetched payload of the exchange, "not ready", or the fetch's failure. */
    fun setFetchHandler(handler: NtlFetchHandler)
    /** REQ-A-25: asked with the number of the ACK, before the read; false = this payload was received already. */
    fun setFetchDecision(decision: NtlFetchDecision)
    /** REQ-A-22: the time of every accepted broadcast (DEF-4), for the application to judge. */
    fun setBroadcastHandler(handler: NtlBroadcastHandler)
}

/** REQ-A-26: outcome OK with the message number and the payload; NOT_READY; or the failure. */
fun interface NtlFetchHandler {
    fun onFetch(outcome: Outcome, messageNumber: Int, payload: ByteArray?)
}

/** REQ-A-25: true = fetch it; false ONLY when the payload of this number was received already. */
fun interface NtlFetchDecision {
    fun wants(messageNumber: Int): Boolean
}

/** REQ-A-22: the time and the position of an accepted broadcast, octets unchanged. */
fun interface NtlBroadcastHandler {
    fun onBroadcast(time: Int, latitudeE4: Int, longitudeE4: Int)
}
```

C:

```c
/* Hand a payload to the protocol for the next exchange; returns when the exchange is over. */
enum ntl_outcome ntl_battery_submit(const uint8_t *payload, size_t len);
void ntl_battery_cancel(void);

/* REQ-A-26 */
typedef void (*ntl_fetch_handler_t)(enum ntl_outcome outcome, uint16_t message_number,
                                    const uint8_t *payload, size_t len);
void ntl_battery_set_fetch_handler(ntl_fetch_handler_t handler);

/* REQ-A-25 */
typedef bool (*ntl_fetch_decision_t)(uint16_t message_number);
void ntl_battery_set_fetch_decision(ntl_fetch_decision_t decision);

/* REQ-A-22 */
typedef void (*ntl_broadcast_handler_t)(uint32_t time, int32_t latitude_e4, int32_t longitude_e4);
void ntl_battery_set_broadcast_handler(ntl_broadcast_handler_t handler);
```

- **REQ-A-3.** `submit` copies the payload octets before it returns or blocks, so the caller may
  reuse or free its buffer at once. The bytes delivered to the wired device are those of the
  copy, in order (REQ-M-24). A payload of 0 octets is valid (REQ-M-25): the exchange then only
  asks whether something is waiting.
- **REQ-A-4.** `submit` returns exactly one outcome (REQ-S-10): `OK` (§6.3), or the failure
  that ended the exchange (a status code or a local code). It returns `OK` only when an ACK has
  been verified for the data message of this payload (REQ-M-34). **Only a valid ACK means
  "delivered".** Anything else, or nothing, means "not delivered".
- **REQ-A-5.** A payload of any length 0 to 65 535 octets is accepted (REQ-M-42): no binding sets a smaller maximum. A length above 65 535 cannot be a
  payload of this protocol: `submit` MUST NOT accept it (the length field is 2 octets). A
  payload larger than the binding's largest piece is sent in pieces (REQ-M-46); the binding's
  `MAX_PIECE` is not a limit of the payload (REQ-BC-6).
- **REQ-A-6.** A second `submit` while a submission is pending returns `BAD_STATE` at once and
  leaves the pending one untouched. `submit` may be called from any thread; it blocks the caller
  (an awaitable variant is allowed). `cancel` makes a pending `submit` return `CANCELLED`; with
  no submission pending it does nothing.
- **REQ-A-7.** While a submission is pending the device is in the states of §6.2 up to
  `COOLDOWN`; a transport failure before the data message is sent may be retried for the same
  `submit` (REQ-S-6, `retryMax` of REQ-A-21), and from the data message on every outcome is
  final. So the caller sees one outcome per `submit` call, not one per attempt.
- **REQ-A-8 (delivery is unknown from the data message on).** A `TIMEOUT` or `DISCONNECTED`
  outcome of `SENDING` (a piece of the data message was issued) or of `WAIT_ACK` means the wired
  device may or may not have accepted the payload (REQ-S-6) and is not retried. An application
  that needs to detect a duplicate carries its own identifier inside the payload; the protocol
  does not add one (REQ-M-24). After such an outcome the application decides: it may submit the
  same payload again, and if only the ACK was lost the same data arrives twice.
- **REQ-A-9 (outcome type).** The outcome is the small integer of §6.3, or a type that carries
  it: Kotlin may use a sealed type with two cases (a status code and a local code), C uses
  `enum ntl_outcome` with those values. The values are the wire-level identities of §6.3 and
  MUST NOT be renumbered.

**REQ-A-22 (the time of an accepted broadcast).** For every broadcast whose verdict is `ACCEPT`
(REQ-M-7) the battery device MUST pass the time, the latitude and the longitude of the broadcast to
the application's handler, once, unchanged (DEF-4, DEF-5), before it requests an exchange. The
protocol stores nothing of them and judges nothing; the application decides what to do with the
time. The handler is called also for an accepted broadcast that starts no exchange (no payload
pending, REQ-M-11).

**REQ-A-26 (the fetched payload and "not ready").** In `READ_FETCH` the battery device reports
the fetched payload to the application's fetch handler once per accepted fetched-data message:
`(outcome OK, messageNumber, payload)` for a payload of message number `1` to `65 534`
(REQ-M-64); `(NOT_READY, messageNumber, no payload)` after the last "not ready" the application
allows (REQ-M-56); `(BAD_TAG, …)` if the tag check fails (REQ-M-55); `(TIMEOUT, …)` or
`(PROTOCOL, …)` if the read ends without an answer. The payload is delivered before the last ACK
is sent, in the same acceptance (REQ-M-59). A fetched payload of message number `65 535` is a
registry update and is NOT reported to the application (REQ-M-64). A "not ready" that is followed
by another read is not reported; only the last one sets `NOT_READY`.

**REQ-A-25 (the battery device decides before the fetch).** The ACK carries only the message
number, never the size of the payload: the wired device may not know the size yet. When an accepted
ACK carries a number of `1` to `65 534`, the battery device MUST ask the application with that number, before it
sends the read, whether the payload is wanted. If it is not, no read is sent, nothing is fetched, the
outcome of the push stays `OK`, the battery device tells the wired device that it has the payload
(REQ-M-65) and the exchange ends. "Not wanted" therefore means exactly "received already": the
wired device reports the payload as delivered, so an application MUST NOT answer so for any other
reason. The
application keeps only the message number of the payload it received last (a fetch reported with
`OK`) and does not want exactly that one (§1.3, DEF-16): so a payload is not fetched twice when the
last ACK was lost (REQ-M-61), and a lower number, for example after the numbers have started again
at 1, is fetched. An application that sets no such handler wants every number. The number `65 535`
(a registry update) is always fetched and the application is not asked, because the version check
decides there (REQ-R-17).

- **REQ-A-14 (buffer lifetime).** The payload buffer passed to a handler is valid for the
  duration of the call only; the application that keeps it copies it.

## 7.3 Outcome values

**REQ-A-10.** The values are those of REQ-S-8: `0x00` `OK`, `0x01` `BAD_TAG`, `0x02`
`UNKNOWN_DEVICE`, `0x03` `BAD_STATE`, `0x04` `BAD_NONCE`, `0x06` `UNSUPPORTED_VERSION`, `0x07`
`NOT_READY`, `0x0100` `TIMEOUT`, `0x0101` `DISCONNECTED`, `0x0102` `CANCELLED`, `0x0103` `RADIO`,
`0x0104` `PROTOCOL`. `0x05` is reserved and is not produced. An implementation MUST NOT add values
and MUST NOT renumber these.

## 7.4 Wired device

**REQ-A-11 (onData).** The wired device's operation is the delivery of an accepted data message
to the application: `(senderId, payload, registryVersion)`, the payload unchanged (REQ-M-24).

Kotlin:

```kotlin
fun interface NtlDataHandler {
    fun onData(senderId: Int, payload: ByteArray, registryVersion: Int)
}
interface NtlWired {
    fun setDataHandler(handler: NtlDataHandler)
    /** REQ-A-27: (batteryId, messageNumber, delivered): the battery's last ACK, verified. */
    fun setDeliveryHandler(handler: NtlDeliveryHandler)
    /** REQ-A-23: the payload waiting for this battery device, with its message number. */
    fun offer(batteryId: Int, messageNumber: Int, payload: ByteArray)
    /** REQ-A-23: withdraw the offer; the payload is not offered again. */
    fun withdrawOffer(batteryId: Int)
    /** REQ-A-24: the signed registry changes the platform gives this wired device. */
    fun giveRegistryChanges(signedChanges: ByteArray): Outcome
    /** REQ-A-20 */
    fun setPosition(latitudeE4: Int, longitudeE4: Int): Boolean
}

/** REQ-A-27: the wired device's "delivered" of a fetched payload. */
fun interface NtlDeliveryHandler {
    fun onDelivery(batteryId: Int, messageNumber: Int, delivered: Boolean)
}
```

C:

```c
typedef void (*ntl_data_handler_t)(uint32_t sender_id, const uint8_t *payload, size_t len,
                                   uint16_t registry_version);
void ntl_wired_set_handler(ntl_data_handler_t handler);

typedef void (*ntl_delivery_handler_t)(uint32_t battery_id, uint16_t message_number, bool delivered);
void ntl_wired_set_delivery_handler(ntl_delivery_handler_t handler);

void ntl_wired_offer(uint32_t battery_id, uint16_t message_number, const uint8_t *payload, size_t len);
void ntl_wired_withdraw_offer(uint32_t battery_id);
enum ntl_outcome ntl_wired_give_registry_changes(const uint8_t *signed_changes, size_t len);
```

- **REQ-A-12.** The handler is called **exactly once per accepted data message** — a message
  whose tag, registry lookup and nonce state all pass (REQ-M-21 step 5) — with the sender ID of
  the data header, the payload octets as the battery submitted them and the registry version of
  the data message. A refused message is never delivered. Nothing is delivered before the check
  of the last piece (REQ-M-50).
- **REQ-A-13.** The ACK is sent **before** the handler is called (REQ-M-36). An exception or
  error raised by the handler MUST NOT change the outcome of the exchange (the ACK is already
  sent), MUST NOT cause a retransmission, and MUST be logged. The handler MUST NOT call back
  into the protocol (an exchange started from the handler is refused with `BAD_STATE`).
- **REQ-A-15.** Delivery is at most once per accepted data message, and a battery retry
  (REQ-S-6) re-sends only a payload no octet of which was issued — the previous message cannot
  have been accepted — so the protocol adds no duplicate; a duplicate can still arrive if the
  battery's application submits the same payload again (REQ-A-8). The protocol adds no message
  identifier (REQ-M-24).

**REQ-A-23 (the offered payload, and its message number).** The wired device's application gives
a payload for one battery device with `offer(batteryId, messageNumber, payload)`: `messageNumber`
is `1` to `65 534` (DEF-16), given by the platform, and `payload` is 0 to 65 535 octets. A payload of
0 octets announces the message number while its payload is not ready yet: the ACK carries the
number and every read is answered "not ready" (REQ-M-54). A later `offer` with the same number
supplies the payload, also while an exchange is open. If the offer is withdrawn or replaced by
another number while an exchange is open, the reads of that exchange are answered "not ready"
for the number its ACK carried. One offer
per battery device at a time: a second `offer` for the same battery device replaces the first.
`withdrawOffer(batteryId)` cancels the offer: a payload the platform has cancelled **stays at 0**
(the ACK carries `0` or another number) **and has no number in the next exchange**. The payload
is offered in the ACK of the exchange whose data message the wired device accepts for that
battery device (REQ-M-62, REQ-M-63); `offer` does not start an exchange. A message number that
is not in `1`…`65 534` is refused: the call fails (`BAD_STATE` or the implementation's error of
an invalid argument; the protocol sends nothing). The platform gives the number and the protocol
never chooses one. **The platform MUST count onwards: a new payload never has the number of the
payload before it**, because the battery device would answer that it has it (REQ-M-65) and the new
payload would be reported as delivered. `65 535` is never passed to `offer` (it is the registry update, REQ-R-21).

**REQ-A-27 (the "delivered" of a fetched payload).** (`NtlDeliveryHandler`, above.) When the last
ACK of a fetched-data message verifies (REQ-M-60), the wired device reports
`(batteryId, messageNumber, delivered = true)` to the application **once**, and only then may the
platform mark the message as done and refuse a second wired device for it. A verified ACK without a
download (REQ-M-66) is reported in the same way. A last ACK that does
not verify is reported with `delivered = false`. A payload marked delivered is not offered again.

**REQ-A-24 (the signed registry changes).** The platform gives the wired device the signed changes
(list of changes, REQ-R-20) out of band, through `giveRegistryChanges`: the wired device verifies
and applies them by REQ-R-17, keeps them (REQ-R-19) and returns the outcome (`OK`, or the outcome
of the first change that failed). It offers them to a battery device that is behind
(REQ-R-21). A change holds one or more entries (DEF-R-5, §4.6): the wired device checks every
entry of a change before it changes anything, and a change of which one entry fails is applied in
nothing. The call does not sign anything: the wired device has no signing key.

**REQ-A-20 (the application supplies the position and the time).** The application of the wired
device supplies the position; the time is the wired device's clock (REQ-A-1). The protocol does
not choose or compute either value and does not judge their age, accuracy or origin: it encodes
the latest values it was given — the time its time source gives at the moment the broadcast
message is built, and the E4 coordinates last supplied — in the broadcast (DEF-M-1, REQ-M-4),
authenticates them (the `code` of REQ-M-1) and carries them. No rule limits the age of a
position, and none judges the accuracy of the time. The time belongs to the application: the
protocol asks nothing of it. A wired device MUST NOT broadcast before its application has
supplied a position (REQ-M-6, REQ-K-2); from the first value on it broadcasts the latest value it
was given. A position stays in force until the operation is called again; calling it with the
same value changes nothing. The operation takes the coordinates in the E4 encoding of DEF-5 and
keeps them unchanged; a value outside the ranges of DEF-5 (latitude −900 000…900 000, longitude
−1 800 000…1 800 000) is refused: the call has no effect and the previous position stays.

Kotlin:

```kotlin
interface NtlWired {
    fun setDataHandler(handler: NtlDataHandler)
    /**
     * REQ-A-20: supply the position the next broadcast carries, in the E4 encoding of
     * DEF-5. The latest call replaces the previous value; returns false, and leaves the
     * previous value in place, when a value is outside the ranges of DEF-5.
     */
    fun setPosition(latitudeE4: Int, longitudeE4: Int): Boolean
}
```

C:

```c
/* REQ-A-20: supply the position the next broadcast carries; E4 coordinates (DEF-5).
 * Returns true when taken, false (no effect) when a value is outside the ranges of DEF-5. */
bool ntl_wired_set_position(int32_t latitude_e4, int32_t longitude_e4);
```

## 7.5 Registry, codec and helpers

**REQ-A-16 (registry).** Both implementations provide: `lookup(deviceId) -> Entry?`, which
returns the entry only if it exists with the role the caller needs (REQ-R-7), and the validated
public key; `registry() -> {version: u16, entries}`; `encode()/decode()` of §4; the comparison
`isNewer(a, b)` of REQ-R-8; and the registry update: `applyChanges(list)` by REQ-R-17. A decoder
MUST enforce REQ-R-1, REQ-R-2, REQ-R-3, REQ-R-4 and REQ-R-6.

**REQ-A-17 (codec functions).** Both implementations provide, as pure functions on byte arrays
and with no I/O: `encodeBroadcast(record, broadcastKey) -> 24 octets` and
`decodeBroadcast(bytes) -> (record, verdict)` (§3.1, §3.2); `nonceMessage(wiredId, W, k_bc) -> 21
octets` and `nonceMessageCodeInput(wiredId, W) -> 14 octets` (§3.3, REQ-M-41);
`dataMessage(...)`, `decodeDataMessage(...)` (§3.5); `ackMessage(...)`, `decodeAck(...)` (§3.7);
`fetchedMessage(...)`, `decodeFetchedMessage(...)` (§3.6); `lastAck(...)`, `decodeLastAck(...)`
(REQ-M-59); `maxPiece() -> int` (the `MAX_PIECE` of the binding, REQ-BC-6: `maxPiece(mtu)` on
BLE, 103 on 802.15.4); `mac8(key, first16)` (REQ-M-1); `signedChange(...)`,
`verifyChange(platformKey, signedChange) -> bool` and `parseChangeList(bytes)` (§4.6); and the
binding's own frame functions (`ieee802154.md` §9.2: `frame154Encode(...)`,
`frame154Decode(...)`). These are the functions the conformance tests of `conformance.md` call.

**REQ-A-18 (no nonce and no challenge chosen by the caller).** No function of the API returns a
nonce or a challenge, or lets the caller supply one: the nonce `B` (REQ-N-15), the challenge `W`
(REQ-N-14) and the nonce `N` (REQ-N-16) are internal to the protocol core and come from its
random generator (REQ-C-12). Tests inject the three values through the platform
interface of REQ-C-12 and through no function of this API.

## 7.6 What the API must not do

**REQ-A-19.** The API MUST NOT let the caller supply a device ID for a message other than its
own, a key, a nonce, a challenge or a registry version; MUST NOT return any key material; and
MUST NOT log a payload, a key, a nonce, a challenge, a plaintext or a ciphertext.
