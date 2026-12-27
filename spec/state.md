# 6. State machines, status codes, timeouts, constants

The two state machines are the protocol core; they hold no I/O and name no radio. An
implementation codes them once and the platform layers — the bindings — only feed them events and
carry out their commands. The state names are normative: an implementation's state enumeration
MUST contain exactly these names.

The unit is the **exchange** (DEF-11, DEF-12): one exchange at a time, one nonce message per
exchange, an exchange record keyed by the peer the binding names (REQ-BC-9). In 1.0.0 the
exchange carries the fetch after the push (REQ-B-11), and the messages in pieces (REQ-B-3): the
wired device has the states `RECEIVING` and `FETCHING` for the two directions in pieces, and the
battery device the state `READ_FETCH` for the fetched data.

**Note — event granularity and transient states.** A row whose Event column names a combined
condition may be driven by finer events of the binding, and a row whose Action column names
several commands may be carried out as several operations, provided that the state sequence and
the outcome of every row are those of the tables. The finer events are the binding's
(REQ-BC-2): `ExchangeOpened`, `ExchangeClosed`, `MessageReceived`, `Requested`,
`MessageDelivered`, `DeliveryFailed`, `BroadcastReceived`, `BroadcastFailed`, `RadioUnavailable`,
`TimerFired`. `CANDIDATE` and `DONE` (DEF-S-2) and `VALIDATED` (DEF-S-1) are transient: they are
states of the state enumeration, the action that enters them is carried out in the same handling,
and no event is handled while the machine is in one of them.

## 6.1 The wired device

**DEF-S-1 (wired states).** `BROADCASTING`, `EXCHANGE_OPEN`, `NONCE_ISSUED`, `RECEIVING`,
`VALIDATED`, `ACK_SENT`, `FETCHING`, `REJECTED`.

`RECEIVING` is the state in which the wired device accumulates the pieces of a data message
(REQ-B-10); `VALIDATED` is the transient state in which the message is complete and checked
(REQ-M-21 step 5); `ACK_SENT` is the state in which the ACK was sent and a read for the fetched
data may come; `FETCHING` is the state in which the fetched data are sent, in pieces, and the
last ACK is awaited; `REJECTED` is the state after a refusal byte was sent.

**REQ-S-1 (wired transitions).** The wired device starts in `BROADCASTING` and follows this
table. `ExchangeOpened(peer)` and `ExchangeClosed(peer)` are the binding's reports (REQ-BC-2);
a *message* is one of the two the wired device receives, a read (`READ`) or a piece of a data
message (`DATA`, REQ-B-2), delivered as `MessageReceived(kind, bytes)`; `Requested(kind)` is the
battery asking for the next message, which exists only on a *pulled* binding (REQ-BC-10; BLE: a
read, `gatt.md` §5.1); `MessageDelivered(kind)` is the binding's report that a message or piece
it was asked to send was issued (REQ-BC-2, REQ-BC-5). An **NTL operation** is the receipt of a
read or of a piece of a data message or a `Requested`; "idle" is the expiry of `idleTimeoutMs`
and "setup timer expired" the expiry of `setupTimeoutMs` (REQ-S-3). A refusal is the command
`Refuse(kind)` of REQ-BC-7. "The refusal byte `v`" is the command of §3.8 (DEF-M-6): one octet,
sent to the battery device; the state becomes `REJECTED`.

| State | Event | Action | Next |
|---|---|---|---|
| `BROADCASTING` | `ExchangeOpened(peer)` | stop broadcasting; start the setup timer | `EXCHANGE_OPEN` |
| `BROADCASTING` | `BroadcastFailed` | retry the broadcast start (the retry policy is the implementation's, `doc/implementing.md` §2.1b) | `BROADCASTING` |
| `EXCHANGE_OPEN` | `Requested(NONCE_MESSAGE)` (the first read of the exchange, REQ-N-7) | draw `W` (REQ-N-14); send the 21-octet nonce message of `W` and the code (REQ-M-41); the record keeps `W` (REQ-S-2) | `NONCE_ISSUED` |
| `EXCHANGE_OPEN` | `Requested(NONCE_MESSAGE)`, the random generator failed or returned all zeros (REQ-N-14, REQ-C-12) | `Refuse(NOT_NOW)`; no nonce message; no `W` outstanding | `EXCHANGE_OPEN` |
| `EXCHANGE_OPEN` | a piece of a data message | start the buffer; the message is received with no `W` outstanding: `RECEIVING` collects it, and at its last piece the refusal byte `3` is sent (REQ-M-21 step 3) | `RECEIVING` |
| `EXCHANGE_OPEN` | idle | close the exchange | `BROADCASTING` |
| `EXCHANGE_OPEN` | setup timer expired | close the exchange | `BROADCASTING` |
| `NONCE_ISSUED` | `Requested(NONCE_MESSAGE)` (a second read, REQ-N-13) | `Refuse(NOT_NOW)`; no second nonce message; the outstanding `W` is unchanged | `NONCE_ISSUED` |
| `NONCE_ISSUED` | `Requested(FETCHED_DATA)` (a read before any data message) | `Refuse(NOT_NOW)` | `NONCE_ISSUED` |
| `NONCE_ISSUED` | a piece of a data message | start the buffer; the message is not complete | `RECEIVING` |
| `NONCE_ISSUED` | idle | close the exchange | `BROADCASTING` |
| `RECEIVING` | a further piece; the octets are fewer than `36 + n` | append the piece (REQ-B-10, REQ-M-47) | `RECEIVING` |
| `RECEIVING` | a piece that takes the octets beyond `36 + n` (REQ-M-48) | use up the `W` (REQ-N-6); send the refusal byte `1`; discard the buffer | `REJECTED` |
| `RECEIVING` | the last piece: the octets are `36 + n` | the check of REQ-M-21, once: pass → the message is accepted (step 5), the `W` is used up (REQ-N-6) → `VALIDATED`; fail → use up the `W`; send the refusal byte of the first failing step (`2`, `3` or `1`) → `REJECTED` | `VALIDATED` or `REJECTED` |
| `RECEIVING` | idle | close the exchange; discard the buffer | `BROADCASTING` |
| `VALIDATED` | immediately | send the ACK: the 18-octet message under `K_WB` with the `B` of the data message (REQ-M-32), its message number the number of the payload waiting for this battery device (REQ-M-33, REQ-M-63); then deliver `(senderId, payload, registryVersion)` to the application (REQ-A-12) | `ACK_SENT` |
| `ACK_SENT` | `Requested(FETCHED_DATA)`, the ACK carried a message number other than `0`, no fetched-data message sent yet in this exchange | draw `N` (REQ-N-16); send the first piece of the fetched-data message of that number (REQ-M-53); the record keeps `N`, the message number and the octets sent | `FETCHING` |
| `ACK_SENT` | `Requested(FETCHED_DATA)`, the random generator failed or returned all zeros at the draw of `N` (REQ-N-16, REQ-C-12) | `Refuse(NOT_NOW)`; no fetched-data message | `ACK_SENT` |
| `ACK_SENT` | `Requested(FETCHED_DATA)`, the ACK carried number `0` (nothing to fetch) or no data message was accepted | `Refuse(NOT_NOW)` | `ACK_SENT` |
| `ACK_SENT` | the ACK without a download (28 octets), the ACK carried a number of `1` to `65 534`, the check of REQ-M-66 verifies | report `(batteryId, messageNumber)` as delivered to the application (REQ-A-27); nothing more is sent in this exchange, a read is refused `NOT_NOW` | `FETCHING` |
| `ACK_SENT` | the ACK without a download, the check fails | report the failure to the application (REQ-A-27) | `ACK_SENT` |
| `ACK_SENT` | a piece of a data message | `RECEIVING`; at its last piece the refusal byte `3` is sent (no `W` open) | `RECEIVING` |
| `ACK_SENT` | idle | close the exchange | `BROADCASTING` |
| `FETCHING` | `Requested(FETCHED_DATA)`, pieces remain (BLE: one piece per read, REQ-M-55) | send the next piece of the fetched-data message | `FETCHING` |
| `FETCHING` | `Requested(FETCHED_DATA)`, all pieces of a message of length `n ≥ 1` are sent (REQ-M-57) | `Refuse(NOT_NOW)`; no further fetched data in this exchange | `FETCHING` |
| `FETCHING` | `Requested(FETCHED_DATA)`, all pieces of a "not ready" (`n = 0`) are sent (REQ-M-56) | draw a new `N`; send another fetched-data message of the same message number: another "not ready", or the payload | `FETCHING` |
| `FETCHING` | the last ACK (16 octets), the check of REQ-M-60 verifies | report `(batteryId, messageNumber)` as delivered to the application (REQ-A-27) | `FETCHING` |
| `FETCHING` | the last ACK (16 octets), the check fails | report the failure to the application (REQ-A-27); nothing retransmitted (REQ-M-57) | `FETCHING` |
| `FETCHING` | a piece of a data message | at its last piece the refusal byte `3` is sent (no `W` open) | `REJECTED` |
| `FETCHING` | idle | close the exchange | `BROADCASTING` |
| `REJECTED` | a read | `Refuse(NOT_NOW)` | `REJECTED` |
| `REJECTED` | a piece of a data message | complete it; send the refusal byte `3` (no `W` open) | `REJECTED` |
| `REJECTED` | `ExchangeClosed(peer)` | restart broadcasting after the delay the application supplies (REQ-A-21) | `BROADCASTING` |
| `REJECTED` | idle | close the exchange; restart broadcasting after the delay the application supplies (REQ-A-21) | `BROADCASTING` |

An exchange that ends in any state returns the device to `BROADCASTING` (after the restart
delay). A message of a second peer while an exchange is open is dropped and counted by the
binding (REQ-B-7) and does not touch the table. A message the state does not expect is dropped
by the binding, or — if the binding delivers it — is answered as the table says for that state;
the binding's chapter lists the drops (`gatt.md` §5.4, `ieee802154.md` §9.6). A `MessageDelivered`
or `DeliveryFailed` report that arrives for a message the state has already left — a transmission
confirm older than the state — is ignored and counted (REQ-S-11).

**REQ-S-2 (wired exchange record).** The wired device's exchange record is `{peer, state,
outstanding W (or none), lastActivity, batteryId (or none), registryVersion (or none), buffered
octets (or none), fetched message (or none)}`; there is one record (one exchange, `MAX_SESSIONS` =
1). `peer` is the identity the binding reports for the other device (REQ-BC-9): the connection on
BLE (`gatt.md` §5.2), the peer's link-layer address on 802.15.4 (`ieee802154.md` §9.5). The wired
device keeps no counter and stores nothing for an exchange; the `W` of the record is what the data
message of the exchange is checked against (REQ-M-19, REQ-M-21 step 4). `batteryId` is the sender ID
of the accepted data message (REQ-M-21 step 2, REQ-N-12); `registryVersion` the battery device's
version from that message, compared with the wired device's own at the ACK (REQ-R-21). `buffered
octets` is the data message being received in pieces (REQ-B-10); `fetched message` is what the wired
device sends in the fetch (REQ-M-52), held for the exchange only. An implementation MUST NOT hold a
single nonce for all clients: the record is keyed by the peer, and a second client cannot overwrite
the outstanding `W` of the first because it is not served while an exchange is open (REQ-B-7).

**REQ-S-3 (wired time limits).** `setupTimeoutMs` (**30 000 ms** by default) runs from
`ExchangeOpened` until the first NTL operation (REQ-S-1) and is cancelled by it: it closes an
exchange whose battery device does not read within the first limit. `idleTimeoutMs` (**10 000 ms**
by default) runs in every open state from the first NTL operation and restarts on every such
operation received and on every message the wired device sends in answer to one (the nonce
message, the ACK, the fetched data, a refusal byte, a refusal). On the expiry of either timer the
wired device closes the exchange (REQ-S-1). A refused request (`NOT_NOW`) is an NTL operation and
its refusal is an answer to one: it restarts `idleTimeoutMs` too. Binding-level events that are
not NTL operations MUST NOT restart either timer: on BLE the MTU exchange response and the
discovery responses (`gatt.md` §5.4); on 802.15.4 a MAC acknowledgement and a transmission
confirm (`ieee802154.md` §9.6). **Both limits are the application's** (REQ-A-21): the values
above are the defaults of 1.0.0 (30 s and 10 s), and an application that
supplies other values replaces them. These are the only timers of the wired device besides the
broadcast scheduler.

## 6.2 The battery device

**DEF-S-2 (battery states).** `LISTENING`, `CANDIDATE`, `READ_NONCE`, `SENDING`, `WAIT_ACK`,
`READ_FETCH`, `DONE`, `END_EXCHANGE`, `COOLDOWN`.

`READ_FETCH` is the state in which the battery device reads the fetched data, after an ACK that
carried a message number other than `0` (REQ-M-52). The BLE binding's steps between `CANDIDATE`
and `READ_NONCE` (`CONNECTING`, `DISCOVERING`) are binding states (`gatt.md` §5.7.2) and not
states of the core.

**REQ-S-4 (battery transitions).**

| State | Event | Action | Next |
|---|---|---|---|
| `LISTENING` | broadcast, verdict `ACCEPT`, payload pending (REQ-M-11) | record the candidate `(d, time, lat, lon, peer, RSSI)`; pass the time to the application (REQ-A-22); nothing stored; ask the binding to open an exchange (`OpenExchange(peer)`) | `CANDIDATE` |
| `LISTENING` | broadcast, verdict `ACCEPT`, no payload pending | count the verdict; nothing stored | `LISTENING` |
| `LISTENING` | broadcast, verdict other than `ACCEPT` | count the verdict | `LISTENING` |
| `LISTENING` | no payload pending | no exchange (REQ-M-11); the listening policy is the application's (REQ-A-21) | `LISTENING` |
| `CANDIDATE` | `ExchangeOpened(peer)` | send the read (message 2; REQ-M-44, REQ-M-45); start the read timer | `READ_NONCE` |
| `CANDIDATE` | `DeliveryFailed(kind, issued=false)` before the exchange is open | outcome `DISCONNECTED` (retry, REQ-S-6) | `END_EXCHANGE` |
| `CANDIDATE` | a binding-level timeout or failure (BLE: `gatt.md` §5.7.2) | outcome `TIMEOUT`, `DISCONNECTED`, `RADIO` or `PROTOCOL` as the binding defines (REQ-S-6) | `END_EXCHANGE` |
| `READ_NONCE` | 21-octet nonce message, version `0x01`, wired device `d`, `code` verifies under the broadcast key of `d` (REQ-M-13) | draw `B` (REQ-N-15); build the data message of REQ-M-19; send it in pieces (REQ-M-46) | `SENDING` |
| `READ_NONCE` | the protocol version octet is not `0x01` | outcome `UNSUPPORTED_VERSION` (REQ-M-16) | `END_EXCHANGE` |
| `READ_NONCE` | length not 21 octets | outcome `PROTOCOL` (REQ-M-13 step 1) | `END_EXCHANGE` |
| `READ_NONCE` | wired device ID not `d`, or the `code` does not verify | outcome `BAD_NONCE` (REQ-M-13 step 3, step 4); nothing stored | `END_EXCHANGE` |
| `READ_NONCE` | the random generator failed or returned all zeros at the draw of `B` (REQ-N-15, REQ-C-12) | outcome `PROTOCOL`; no data message; no `B` held | `END_EXCHANGE` |
| `READ_NONCE` | the read is refused (NOT_NOW where the nonce message was expected) | outcome `PROTOCOL` | `END_EXCHANGE` |
| `READ_NONCE` | the caller's read timeout expired (REQ-A-21) | outcome `TIMEOUT` (retry, REQ-S-6) | `END_EXCHANGE` |
| `READ_NONCE` | `DeliveryFailed` | outcome `DISCONNECTED` (retry, REQ-S-6) | `END_EXCHANGE` |
| `READ_NONCE` | a message that is not the nonce message | ignored and counted by the binding (REQ-BC-4); state unchanged | `READ_NONCE` |
| `SENDING` | a piece delivered (`MessageDelivered(DATA)`), pieces remain (REQ-M-46) | send the next piece of the data message | `SENDING` |
| `SENDING` | the last piece delivered (`MessageDelivered(DATA)`) | start the ACK timer | `WAIT_ACK` |
| `SENDING` | an 18-octet ACK or a 1-octet refusal byte arrives before the delivery report of the last piece | process the message as the `WAIT_ACK` rows do; the delivery report of the data message that follows is ignored (REQ-S-11) | as in `WAIT_ACK` |
| `SENDING` | the binding refused the first piece at once: no octet of the data message was issued (REQ-S-6) | outcome `DISCONNECTED` (retry allowed: no data message was on the air) | `END_EXCHANGE` |
| `SENDING` | a piece was issued and then `DeliveryFailed`, or the caller's write timeout expired | outcome `TIMEOUT` or `DISCONNECTED`; **no retry** (REQ-S-6): delivery unknown | `END_EXCHANGE` |
| `WAIT_ACK` | 18-octet ACK, checks of REQ-M-34 pass, message number `0` | outcome `OK`; nothing to fetch | `DONE` |
| `WAIT_ACK` | 18-octet ACK, checks of REQ-M-34 pass, message number `65 535`, or `1`…`65 534` and the application has not received it (REQ-A-25) | outcome `OK`; send the read (message 6, REQ-M-52); start the read timer | `READ_FETCH` |
| `WAIT_ACK` | 18-octet ACK, checks of REQ-M-34 pass, message number `1`…`65 534` and the application has received it (REQ-A-25) | outcome `OK`; no read is sent; send the ACK without a download (message 9, REQ-M-65) | `DONE` |
| `WAIT_ACK` | 18-octet ACK, the tag check fails | outcome `BAD_TAG` | `END_EXCHANGE` |
| `WAIT_ACK` | 1-octet refusal byte | outcome = the value of the byte (REQ-M-39) | `END_EXCHANGE` |
| `WAIT_ACK` | an ACK or a refusal byte of another length, or a message of another kind that is not a nonce message | outcome `PROTOCOL` | `END_EXCHANGE` |
| `WAIT_ACK` | a nonce message (a late copy) | dropped and counted (REQ-S-12); the ACK timer goes on | `WAIT_ACK` |
| `WAIT_ACK` | the caller's ACK timeout expired (REQ-A-21) | outcome `TIMEOUT`; **no retry** (REQ-S-6) | `END_EXCHANGE` |
| `READ_FETCH` | pieces of the fetched-data message; the octets are fewer than `30 + n` | append the piece; read again where the binding needs a read per piece (BLE, REQ-M-55) | `READ_FETCH` |
| `READ_FETCH` | complete at `30 + n`, tag verifies, `n = 0` (not ready, REQ-M-54) | count a "not ready"; if fewer than `notReadyMax` reads since the ACK: wait `notReadyWaitMs`, send the read again (REQ-M-56) | `READ_FETCH` |
| `READ_FETCH` | complete at `30 + n`, tag verifies, `n = 0`, `notReadyMax` reads done | report `NOT_READY` to the application (REQ-A-26); the push outcome stays `OK` | `END_EXCHANGE` |
| `READ_FETCH` | complete at `30 + n`, tag verifies, `n ≥ 1`, message number `1`…`65 534` | deliver `(messageNumber, payload)` to the application (REQ-A-26); send the last ACK (REQ-M-59) | `DONE` |
| `READ_FETCH` | complete at `30 + n`, tag verifies, `n ≥ 1`, message number `65 535` | apply the list of signed changes (REQ-R-17); send the last ACK (REQ-M-59) | `DONE` |
| `READ_FETCH` | the tag check of the fetched data fails (REQ-M-55) | outcome `BAD_TAG`; nothing delivered; no last ACK | `END_EXCHANGE` |
| `READ_FETCH` | the read is refused (NOT_NOW where the fetched data were expected) | outcome `PROTOCOL` | `END_EXCHANGE` |
| `READ_FETCH` | the caller's read timeout expired (REQ-A-21) | outcome `TIMEOUT` (no retry, the data message was sent) | `END_EXCHANGE` |
| `READ_FETCH` | a message that is not the fetched data | ignored and counted by the binding (REQ-BC-4); state unchanged | `READ_FETCH` |
| `DONE` | immediately | report the outcome to the caller (REQ-S-10) | `END_EXCHANGE` |
| `END_EXCHANGE` | the exchange is closed (`CloseExchange`; BLE: the connection closed, `gatt.md` §5.7.1) | — | `COOLDOWN` |
| `COOLDOWN` | timer expires (REQ-S-5) | — | `LISTENING` |
| `any state` | radio unavailable (`RadioUnavailable`; no permission, adapter error), submission pending | outcome `RADIO`; no retry (REQ-S-6); one report (REQ-S-10) | `END_EXCHANGE` |
| `any state` | radio unavailable, no submission pending | no outcome, no command, no state change | unchanged |

A row whose State column reads `any state` applies in every state of DEF-S-2, whatever the rows
of that state say. `RADIO` is a final outcome: REQ-S-6 does not retry it and REQ-S-10 requires
one report; the exchange ends as REQ-S-7 says. With no submission pending there is no outcome to
report; the event changes nothing and the device stays in its state (`LISTENING` is the state in
which a battery device without a pending submission rests).

**REQ-S-11 (a confirmation older than the state).** A `MessageDelivered(kind)` or
`DeliveryFailed(kind, …)` report of a message or a piece that the state machine has already left
MUST be ignored: it changes no state and produces no outcome. On a binding whose link layer
confirms after the answer (an IEEE 802.15.4 MAC acknowledgement that is lost while the wired
device has already answered, `ieee802154.md` §9.7) the answer can arrive while the message is
still being confirmed: the battery MUST process the ACK or refusal byte exactly as in `WAIT_ACK`
and report `MessageDelivered(DATA)` with it, and the transmission confirm of the last piece that
arrives afterwards — good or bad — is ignored. The rule applies to both roles: a confirmation
that is older than the state is ignored.

**REQ-S-12 (a message the state does not expect).** In `SENDING` the battery device MUST drop a
message of a kind other than `ACK` or a refusal byte and count it: nothing in the message is
used, nothing is stored, no message is sent, the state does not change, and one counter is
incremented. Such a message may be the wired device's answer to a repeated read or a forged
message, and nothing in it is trusted. No timer restarts on a dropped message (REQ-S-9). In
`READ_FETCH` the same holds for a message that is not the fetched data (REQ-S-4), and in `WAIT_ACK`
for a nonce message.

**REQ-S-5 (cooldown).** `COOLDOWN` lasts the value the application supplies, `cooldownMs`
(REQ-A-21), after a `DONE` or after a final outcome, and `backoffMs[retry − 1]` between retries
(REQ-S-6). No exchange is opened in `COOLDOWN`. A `submit` call made while the device is in a
state other than `LISTENING` waits for `LISTENING` (the payload is accepted and pending at once,
§7.2).

**REQ-S-6 (retry).** A retry is allowed only while the data message has not been sent: that is,
in `CANDIDATE`, `READ_NONCE`, and in `SENDING` when the binding refused the **first** piece
before it was issued (no octet of the data message was on the air). *Issued* means that the
binding accepted a piece for transmission: on BLE the platform accepted the write and an ATT
write request was sent; on 802.15.4 the frame was handed to the radio (`ieee802154.md` §9.7).
A retry is allowed only for a **transport** outcome — `TIMEOUT` or `DISCONNECTED`. Whether a
submission is retried, how many times and after what wait is the application's (REQ-A-21):
`retryMax` is the number of retries of one submission (`0` = no retry) and `backoffMs[retry − 1]`
the wait before retry `retry`. The per-device counter `retry[d]` starts at 0. On such an outcome
before the data message is sent: if `retry[d] < retryMax` then `retry[d] += 1`, the payload stays
pending, the device waits `backoffMs[retry[d] − 1]` in `COOLDOWN` and goes to `LISTENING`;
otherwise the outcome is reported, `retry[d] = 0`, `COOLDOWN` for `cooldownMs`, then `LISTENING`.
On any other outcome (a status code, `PROTOCOL`, `UNSUPPORTED_VERSION`, `BAD_NONCE`, `RADIO`,
and every outcome after the data message was sent, and of `WAIT_ACK` and `READ_FETCH`) the
outcome is reported at once, `retry[d] = 0`, and the device goes to `COOLDOWN`.

**No retry from the data message on.** An outcome after the first piece of the data message was
issued — `TIMEOUT`, `DISCONNECTED`, `BAD_TAG`, `PROTOCOL`, a refusal byte — is final: it is
reported and MUST NOT be retried, whatever `retryMax` is. A `TIMEOUT` or `DISCONNECTED` outcome
from there means **delivery unknown**. REQ-A-15 (delivery at most once per accepted data message
from a retry of the protocol) depends on this rule. After that the **application decides**: it
may submit the same payload again, and if only the ACK was lost the same data can therefore
arrive twice (§7.2, SEC-10).

**Why the rule stops at the data message.** The wired device can accept the data message and
deliver the payload to its application (REQ-M-21 step 5) while its ACK is lost — a link loss, or
the battery's ACK timeout. A retry from `WAIT_ACK` would then send the payload again and the
application would receive it twice. With the rule, the protocol's own retry re-sends only a
payload no octet of which was ever issued, so the wired device cannot have accepted it (the
application that needs exactly-once handling carries its own identifier in the payload, REQ-M-24,
§7.4).

**REQ-S-7 (any error ends the exchange).** Every outcome other than `OK` leads to
`END_EXCHANGE`, then `COOLDOWN`, then `LISTENING`, as the table shows; there is no path that
leaves an exchange open. Every error of the wired device leads to a refusal byte (`REJECTED`) or a
refusal (REQ-BC-7); no error leaves the wired device without its answer.

## 6.3 Status codes and outcomes

**REQ-S-8 (values).** The outcome values are fixed:

| Value | Name | Produced by | On the air | When |
|---|---|---|---|---|
| `0x00` | `OK` | battery | never | the ACK verified (REQ-M-34); the push is delivered |
| `0x01` | `BAD_TAG` | wired: refusal byte `0x01`; battery: local | refusal byte | a tag fails, or a length does not fit: data message (wired, REQ-M-21, REQ-M-48) or ACK, fetched data (battery, REQ-M-34, REQ-M-55) |
| `0x02` | `UNKNOWN_DEVICE` | wired: refusal byte `0x02`; battery: local | refusal byte | the sender ID is not a registry entry of the role required (data message step 2; a broadcast's verdict; a registry lookup) |
| `0x03` | `BAD_STATE` | wired: refusal byte `0x03`; battery: local | refusal byte | no open random value: no `W` outstanding or the `W` was used (REQ-M-21 step 3) |
| `0x04` | `BAD_NONCE` | battery only | never | the nonce message is not acceptable: the wired device ID is not the exchange's, or the code does not verify under the broadcast key (REQ-M-13) |
| `0x05` | — | *reserved* | never | the value is not produced and MUST NOT be used |
| `0x06` | `UNSUPPORTED_VERSION` | battery only | never | the protocol version octet of the nonce message is not `0x01` (REQ-B-4, REQ-M-16) |
| `0x07` | `NOT_READY` | battery only | never | the wired device answered "not ready" on every read the application allows (REQ-M-56, REQ-A-21) |
| `0x0100` | `TIMEOUT` | battery only | never | a timer of REQ-S-9 expired |
| `0x0101` | `DISCONNECTED` | battery only | never | the message could not be delivered; the exchange was lost or could not be opened; the attempt failed |
| `0x0102` | `CANCELLED` | battery only | never | the caller cancelled the pending submission (§7.2) |
| `0x0103` | `RADIO` | battery only | never | the radio is unavailable: no permission, adapter error; a final outcome in any state with a submission pending (REQ-S-4 `any state`) |
| `0x0104` | `PROTOCOL` | battery only | never | the peer violated this spec: a message of a kind or length the state does not allow, a refusal byte of `0x00` or of a value not in this table, a refusal where none is allowed, a nonce message whose length is not 21 octets (REQ-M-13 (1)); or the battery's own random generator failed (REQ-N-15, REQ-C-12) |

`0x00`–`0x03` and `0x06` are the status codes; `0x07` `NOT_READY` is the battery's report of "not
ready" (§3.6). `0x0100`–`0x0104` are local outcomes: they never appear in a message (OI-4). The
refusal byte carries `0x01`, `0x02` or `0x03` and nothing else (§3.8, REQ-M-38).

**REQ-S-9 (timers).** The battery device's timers: the read timer in `READ_NONCE` and
`READ_FETCH`, the write timer in `SENDING` and the ACK timer in `WAIT_ACK`. Their durations are
the values the application supplies (REQ-A-21). A timer starts when the state is entered (or, for
`WAIT_ACK`, when `MessageDelivered(DATA)` of the last piece is reported), restarts on every
message received in that state and on every `MessageDelivered` reported in it — except a message
that REQ-S-12 drops, which MUST NOT restart the timer of the state — and is cancelled on the event
that leaves the state. A binding has timers of its own only for its own steps (BLE: the connect
and discover waits, `gatt.md` §5.7.2); they are not timers of this section.

**REQ-S-10 (no silent error).** An implementation MUST report exactly one outcome for each
`submit` call (one of the values of REQ-S-8), and MUST NOT report two.

## 6.4 Constants and timing

**REQ-K-1 (the constants).** These are the constants of the protocol. An implementation MUST
define them in one place of the protocol core with these names (or the exact Kotlin/C spelling)
and these values; they are fixed by this spec and a device MUST NOT change them. Every other
time, size and retry value a rule of this spec uses is supplied by the application (REQ-A-21) or
is left to the implementation (`doc/implementing.md`). The size constant of the BLE binding
(`MAX_PIECE`, and with it `MIN_MTU`, `MAX_ATTRIBUTE_VALUE`) is in `gatt.md` §5.3 (REQ-G-19, REQ-K-6)
and the size constant of the 802.15.4 binding in `ieee802154.md` §9.3.

| Name | Value | Meaning |
|---|---|---|
| `MAX_SESSIONS` | 1 | exchanges a wired device serves at a time (REQ-B-7) |
| `MAX_NONCE_ISSUES_PER_EXCHANGE` | 1 | nonce messages a wired device issues in one exchange (REQ-N-13) |
| `CHALLENGE_LEN` | 8 | octets of the challenge `W` (DEF-N-2, REQ-N-14) |
| `NONCE_LEN` | 12 | octets of a nonce `B`, `N` (DEF-N-1) |
| `DATA_OVERHEAD` | 36 | octets of a data message that are not payload (DEF-M-4, REQ-M-42) |
| `FETCH_OVERHEAD` | 30 | octets of a fetched-data message that are not payload (DEF-M-8) |
| `MAX_PAYLOAD` | 65535 | the largest payload of the push and of the fetch (REQ-M-42) |
| `MAX_APP_MESSAGE_NUMBER` | 65534 | the largest message number of an application payload (DEF-16) |
| `REGISTRY_UPDATE_MESSAGE_NUMBER` | 65535 | the message number of a registry update (DEF-16, DEF-17) |
| `PROTOCOL_VERSION` | `0x01` | the protocol version octet of the nonce message (DEF-14, REQ-B-4) |

The two time limits `idleTimeoutMs` (default 10 000) and `setupTimeoutMs` (default 30 000) are
**application parameters** (REQ-A-21, REQ-S-3), not constants of the protocol.

**REQ-K-2 (broadcast).** The wired device broadcasts the broadcast payload (§3.1) at the period
its application supplies and restarts broadcasting after the delay its application supplies
(REQ-A-21, REQ-B-8); it MUST NOT broadcast while an exchange is open (REQ-B-7) and MUST NOT
broadcast before its application has supplied a position (REQ-A-20, REQ-M-6). When the payload
is rebuilt and how a failed broadcast start is retried are the implementation's
(`doc/implementing.md` §§2.1b, 3.2).

**REQ-K-3 (listening policy).** The listening policy of the battery device — when it listens,
the length of a window and the period between windows, and the shape of the listening — is the
application's (REQ-A-21). The protocol sets no value for it and no rule on its shape; the
parameters of the prototype are in `doc/implementing.md` §6.

REQ-K-6 (moved). The Client Rx MTU the battery device asks for, the minimum of 67 and the
largest possible MTU of 515 are the BLE binding's and stand in `gatt.md` §5.3 with their number.

**REQ-K-9 (`MAX_NONCE_ISSUES_PER_EXCHANGE`).** `MAX_NONCE_ISSUES_PER_EXCHANGE` = 1 (REQ-K-1): a
wired device issues at most one nonce message in an exchange (REQ-N-13). The value is fixed by
this spec.
