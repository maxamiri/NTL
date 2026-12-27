# 5. The BLE binding (GATT)

This chapter is the binding (DEF-15) that carries the nine messages of DEF-7 over Bluetooth Low
Energy as a GATT server and client. It is normative. A wired device is a GATT server with one
primary service and three characteristics; a battery device is the GATT client. This chapter
fixes the UUIDs, the properties, the ATT behaviour, the MTU rules, the size arithmetic and the
two binding-level states of the battery, and it holds every rule of the core chapters that is
this binding's own: REQ-M-2 (§5.6), REQ-M-20 and REQ-M-22 (§5.4), REQ-M-27, REQ-M-28, REQ-M-29,
REQ-M-30 and REQ-M-31 (§5.3), REQ-K-6 (§5.3), REQ-R-5 (§5.1) stand here with their numbers;
the core chapters point to them. References are to the Bluetooth Core Specification v5.4 (HTML
edition, as published at bluetooth.com): Vol 3 Part F is ATT, Vol 3 Part G is GATT. The
binding is coverage of the core's §1–§8 and changes nothing in it; the core's exchange (DEF-12)
is a GATT connection here (REQ-G-17).

In 1.0.0 the binding carries the data message and the fetched-data message **in pieces**
(REQ-B-3): every ATT write of the data characteristic is one piece, of at most `maxPiece(MTU)`
octets, and every ATT read of the first characteristic is one piece of the nonce message or of the
fetched data, of the same largest size (REQ-G-22, REQ-G-23). There is no INFO request and no INFO
response: the write of the first characteristic is gone with the info messages.

## 5.1 The service and its characteristics

**REQ-G-1 (service).** A wired device MUST host exactly one NTL primary service: the primary
service whose UUID is the `gattServiceUUID` of its registry entry (16 octets, RFC 4122 byte
order). It contains exactly three characteristics:

| Characteristic | UUID | Properties | Value |
|---|---|---|---|
| nonce / fetch | service UUID with octet 15 = `0xF1` | Read | the 21-octet nonce message (§3.3) on the first read of an exchange; then the pieces of the fetched-data message (§3.6): `30 + n` octets, at most `maxPiece(MTU)` octets per read |
| data | service UUID with octet 15 = `0xF2` | Write (with response) | one piece of the data message (§3.5): 1 to `maxPiece(MTU)` octets |
| ack | service UUID with octet 15 = `0xF3` | Notify, with a Client Characteristic Configuration descriptor; Write (with response) | notified by the wired device: the ACK message (§3.7, 18 octets) or the refusal byte (§3.8, 1 octet); written by the battery device: the last ACK (DEF-M-9, 16 octets) or the ACK without a download (DEF-M-10, 28 octets) |

**REQ-G-2 (UUIDs).** The three characteristic UUIDs are derived as REQ-R-5 says and are not
stored in the registry. A battery device MUST discover the service by its UUID (GATT §4.4.2
*Discover Primary Service by Service UUID*) and then its characteristics (GATT §4.6.1 *Discover
All Characteristics of a Service*); it MUST NOT assume handles.

**REQ-R-5 (derived characteristic UUIDs).** A wired device hosts one GATT service whose UUID is
the entry's `gattServiceUUID`. Its three characteristics have the UUIDs obtained by replacing
octet 15 (the last octet) of the service UUID with `0xF1` (nonce / fetch), `0xF2` (data) and
`0xF3` (ack). No characteristic UUID is stored. The provisioning authority MUST NOT assign a
service UUID whose octet 15 is `0xF1`, `0xF2` or `0xF3`.

**REQ-G-3 (properties and permissions).** The first characteristic MUST be readable and MUST NOT be
writable; the data characteristic MUST be writable with a response (not write-without-response
only); the ack characteristic MUST support notifications and MUST be writable with a response: the
battery device writes the last ACK there (DEF-M-9), in one write of 16 octets, or the ACK without a
download (DEF-M-10), in one write of 28 octets. No characteristic has an encryption, authentication
or authorization permission: the NTL layer protects the payload, and the link layer is not used for
security (§5.6, SEC-3, SEC-10). The attribute permissions are "read, no authentication or
authorization required" for the first characteristic and "write, no authentication or authorization
required" for the data characteristic and for the CCC descriptor. The ack characteristic's value is
write-only: its permission is write without authentication or authorization, so a read is answered
`0x02` (REQ-G-12).

**REQ-G-4 (CCC).** The ack characteristic MUST have a Client Characteristic Configuration
descriptor (UUID `0x2902`, GATT §3.3.3.3), value two octets. The battery device MUST write
`0x0001` (notifications enabled) to it during `DISCOVERING`, before the first read, and MUST keep
it enabled for the connection. A wired device MUST NOT send a notification to a client that has
not enabled the CCC (GATT §4.10.1). If the client has not enabled the CCC when a data message is
accepted, the wired device MUST suppress the ACK notification, deliver the payload as REQ-A-12
says, and keep the exchange in `ACK_SENT` until the idle timeout or the disconnect.

**REQ-G-5 (no other attributes).** No characteristic other than the three above, no indication,
no broadcast, no alternate service. A service that differs in its attribute table is not an NTL
service: a battery device MUST end the exchange with the outcome `PROTOCOL` (REQ-G-18).

## 5.2 Connections and exchanges

**REQ-G-6 (one connection).** A wired device MUST serve one connection at a time: one exchange
per connection (DEF-11, REQ-B-7). If a second connection is established while one is active, the
wired device MUST disconnect the new connection at once, without answering any request on it,
and MUST keep the state of the active exchange. A battery device MUST NOT open a second
connection to the same wired device.

**REQ-G-7 (advertising while connected).** The wired device stops advertising when a connection
is established and restarts it after the delay its application supplies (REQ-A-21, REQ-K-2) once
the connection has ended. A battery device MUST close its connection when the exchange ends
(`state.md` §6.2, `END_EXCHANGE`).

## 5.3 ATT MTU and the length arithmetic

**REQ-G-8 (MTU exchange).** A battery device MUST send `ATT_EXCHANGE_MTU_REQ` (Core v5.4 Vol 3
Part F §3.4.2.1) with a Client Rx MTU that its application supplies (REQ-A-21, §5.8) immediately
after the connection is established, and MUST wait for `ATT_EXCHANGE_MTU_RSP` before any other
ATT request (the request is sent once per connection). The negotiated ATT MTU is the minimum of
the two values (§3.4.2.2). The wired device MUST answer the request with its own receive MTU; it
SHOULD be as large as its platform allows. A battery device that cannot negotiate an MTU of at
least 67 MUST end the exchange with `PROTOCOL` before any read or write (REQ-M-28).

**REQ-G-9 (pieces above the MTU).** A data message and a fetched-data message are carried in
pieces (REQ-B-3, REQ-B-10, REQ-M-46, REQ-M-55): every write value is one piece, at most
`min(ATT_MTU − 3, 512)` octets; every read value is one piece, at most the same. Prepared writes
(GATT §4.9.4) and long reads (GATT §4.8.3) are not used.

**REQ-G-10 (timeouts).** The GATT procedure timeout is not relied on. The battery device's own
timeouts (REQ-S-9, REQ-A-21, §5.8) are the normative ones.

**REQ-M-27 (formula).** With `MTU` = the negotiated ATT MTU (Core v5.4 Vol 3 Part F §3.2.8):

```
maxPiece(MTU) = min(MTU − 3, 512)           octets
```

Derivation: an ATT write request carries the value in the PDU after the 1-octet opcode and the
2-octet attribute handle, so the value is at most `ATT_MTU − 3` octets (Core v5.4 Vol 3 Part F
§3.4.5.1, Table "Attribute Value 0 to (ATT_MTU-3)"; §3.4.5.3 for the write command); a read response
(ATT_READ_RSP, 1-octet opcode) carries a value of at most `ATT_MTU − 1` octets (§3.4.4.1), which is
more than `ATT_MTU − 3`. The value is also limited by the attribute value limit of 512 octets
(§3.2.9). So the piece is `min(ATT_MTU − 3, 512)` octets for both directions. It bounds a piece, not
a message (REQ-BC-6).

**REQ-M-28 (minimum MTU).** The negotiated ATT MTU MUST be at least **67** octets. If it is less,
the battery device MUST NOT read and MUST NOT write a piece and MUST end the exchange with the
outcome `PROTOCOL`; the wired device MUST likewise refuse every request (`ATT_ERROR_RSP` `0x80`,
§5.5) on a connection whose MTU is below 67. 67 gives a piece of `maxPiece(67)` = 64 octets: the
largest piece of the smallest connection setting (REQ-M-29). The MTU the
battery device asks for is the value its application supplies (REQ-A-21, REQ-K-6).

**REQ-M-29 (table).** `maxPiece(MTU) = min(MTU − 3, 512)`:

| MTU | maxPiece | note |
|---|---|---|
| 23 | 20 | default MTU; below the required minimum: no exchange |
| 66 | 63 | below the required minimum: no exchange |
| 67 | 64 | the required minimum (REQ-M-28) — the largest piece of the smallest setting |
| 68 | 65 | |
| 100 | 97 | |
| 247 | 244 | (MTU 247 is what the prototypes ask for, `doc/implementing.md` §6) — the largest piece of the prototypes |
| 512 | 509 | |
| 515 | 512 | the largest possible: a write value of 512 octets is the attribute value limit (Core v5.4 Vol 3 Part F §3.2.9) — the largest piece at all |

**REQ-M-30 (no length prefix in a piece).** A piece carries no length of its own: its length is
the length of the ATT PDU that carries it (Core v5.4 Vol 3 Part F §3.2.4: "the length of a
variable length field in those PDUs is implicitly given by the length of the packet that carries
this PDU"). The length of the **message** is its own field: 2 octets at offset 18 of the data
message (DEF-M-4) and at offset 12 of the fetched-data message (DEF-M-8), REQ-M-42.
A receiver concatenates the pieces and counts the octets (REQ-M-47, REQ-M-55).

**REQ-M-31 (pieces, not fragmentation).** A message is sent in as many writes (or, from the wired
device, as many reads) as its length requires, each at most `maxPiece(MTU)` octets, in order from
octet 0 (REQ-B-3, REQ-M-46). A write value that is longer than `maxPiece(MTU)` is refused with
`ATT_ERROR_RSP` `0x0D` (REQ-M-22). The largest payload is 65 535 octets on this binding like on
every binding (REQ-M-26, REQ-M-42).

**REQ-M-20 (piece length).** `1 ≤ len(write value) ≤ min(MTU − 3, 512)`; `0 ≤ len(read value) ≤
min(MTU − 3, 512)`. A write value of 0 octets MUST NOT be written (it is no piece of a message);
the wired device refuses it with `ATT_ERROR_RSP` `0x0D`. No payload is refused for size: a
payload longer than one piece is sent in several (REQ-M-26).

**REQ-K-6 (MTU).** The Client Rx MTU the battery device asks for is the value its application
supplies (REQ-A-21); the protocol sets no preferred MTU. The required minimum is `MIN_MTU`
(67); the maximum possible ATT MTU follows from `MAX_ATTRIBUTE_VALUE` (512): 515. The largest
piece is `maxPiece(MTU)` (§5.3).

**REQ-G-19 (the constants of the BLE binding).** These constants belong to this binding:

| Name | Value | Meaning |
|---|---|---|
| `MIN_MTU` | 67 | the required minimum (REQ-M-28) |
| `MAX_ATTRIBUTE_VALUE` | 512 | the ATT limit (Core v5.4 Vol 3 Part F §3.2.9) |
| `MAX_PIECE` | 512 | the largest piece at the largest MTU: `maxPiece(515)` (REQ-BC-6, REQ-M-27) |
| `MAX_PIECE_AT_MIN_MTU` | 64 | `maxPiece(67)` (REQ-M-29) |

## 5.4 ATT behaviour

**REQ-G-11 (answer every request).** A wired device MUST answer every ATT request it receives
with a response or an error response (Core v5.4 Vol 3 Part F §3.4.1.1; a request is answered,
a command is not). It MUST NOT drop a request silently, and MUST NOT pass an exception of the
application to the stack.

**REQ-G-12 (error table).** The response to each request on the NTL service:

| Request | Condition | Response |
|---|---|---|
| `ATT_READ_REQ` (nonce / fetch char) | state `EXCHANGE_OPEN`, no nonce message issued yet in this exchange, MTU ≥ 67 | `ATT_READ_RSP`, the 21-octet nonce message (§3.3) |
| `ATT_READ_REQ` (nonce / fetch char) | state `EXCHANGE_OPEN`, no nonce message yet, the random generator failed or returned all zeros (REQ-N-14, REQ-C-12) | `ATT_ERROR_RSP` `0x80`; no nonce message; no state change |
| `ATT_READ_REQ` (nonce / fetch char) | a nonce message was already issued in this exchange and no data message was accepted (`NONCE_ISSUED`, `RECEIVING`, or `ACK_SENT` with number `0`) | `ATT_ERROR_RSP` `0x80` (REQ-N-13, REQ-M-12) |
| `ATT_READ_REQ` (nonce / fetch char) | state `ACK_SENT`, the ACK carried a number other than `0`, no fetched-data message sent yet | `ATT_READ_RSP`, the first piece of the fetched-data message (§3.6), at most `maxPiece(MTU)` octets |
| `ATT_READ_REQ` (nonce / fetch char) | state `ACK_SENT`, the ACK carried a number other than `0`, the generator failed at the draw of `N` (REQ-N-16) | `ATT_ERROR_RSP` `0x80` |
| `ATT_READ_REQ` (nonce / fetch char) | state `FETCHING`, pieces remain | `ATT_READ_RSP`, the next piece of the fetched-data message |
| `ATT_READ_REQ` (nonce / fetch char) | state `FETCHING`, all pieces of a message of length `n ≥ 1` are sent (REQ-M-57) | `ATT_ERROR_RSP` `0x80`; no further fetched data in this exchange |
| `ATT_READ_REQ` (nonce / fetch char) | state `FETCHING`, all pieces of a "not ready" (`n = 0`) are sent (REQ-M-56) | `ATT_READ_RSP`, the first piece of another fetched-data message with a new `N`: another "not ready", or the payload |
| `ATT_READ_REQ` (nonce / fetch char) | state `BROADCASTING` or `REJECTED` | `ATT_ERROR_RSP` `0x80` |
| `ATT_READ_REQ` (nonce / fetch char) | MTU < 67 | `ATT_ERROR_RSP` `0x80` (REQ-M-28) |
| `ATT_WRITE_REQ` (data char) | a value of 1 to `maxPiece(MTU)` octets, state `EXCHANGE_OPEN`, `NONCE_ISSUED` or `RECEIVING` | `ATT_WRITE_RSP`; the piece is appended; at the last piece or an overrun the notification of §3.7, §3.8 or §3.6 follows (REQ-M-22) |
| `ATT_WRITE_REQ` (data char) | a value longer than `maxPiece(MTU)` (only possible with a wrong MTU) | `ATT_ERROR_RSP` `0x0D`; no notification; no state change |
| `ATT_WRITE_REQ` (data char) | a value of 0 octets | `ATT_ERROR_RSP` `0x0D` (REQ-M-20); no notification; no state change |
| `ATT_WRITE_REQ` (data char) | state `ACK_SENT`, `FETCHING` or `REJECTED` (a data message after the first one) | `ATT_WRITE_RSP` on the last piece; then the refusal byte `3` (REQ-S-1) |
| `ATT_WRITE_REQ` (data char) | state `BROADCASTING` (no exchange open) | `ATT_ERROR_RSP` `0x80` |
| `ATT_WRITE_REQ` (data char) | MTU < 67 | `ATT_ERROR_RSP` `0x80` (REQ-M-28) |
| `ATT_WRITE_REQ` (nonce / fetch char) | any | `ATT_ERROR_RSP` `0x03` Write Not Permitted (read-only, REQ-G-3) |
| `ATT_WRITE_CMD` (data char) | any | no response (a command); no notification; no state change (REQ-M-22) |
| `ATT_WRITE_CMD` (nonce / fetch char) | any | no response; no state change |
| `ATT_READ_REQ` (data or ack char) | any | `ATT_ERROR_RSP` `0x02` Read Not Permitted |
| `ATT_WRITE_REQ` (ack char) | 16 octets, state `FETCHING`, all pieces of a message of length `n ≥ 1` are sent | `ATT_WRITE_RSP`; the last ACK goes to the check of REQ-M-60; no notification follows |
| `ATT_WRITE_REQ` (ack char) | 28 octets, state `ACK_SENT`, the ACK carried a number of `1` to `65 534` | `ATT_WRITE_RSP`; the message goes to the check of REQ-M-66; no notification follows |
| `ATT_WRITE_REQ` (ack char) | any other length | `ATT_ERROR_RSP` `0x0D`; no state change |
| `ATT_WRITE_REQ` (ack char) | 16 or 28 octets in any other state | `ATT_ERROR_RSP` `0x80`; no state change |
| `ATT_WRITE_REQ` (CCC descriptor) | `0x0001` or `0x0000` | `ATT_WRITE_RSP`; not an NTL operation: restarts neither timer |
| `ATT_WRITE_REQ` (CCC descriptor) | any other value or length | `ATT_ERROR_RSP` `0x0D` |
| `ATT_READ_REQ` (CCC descriptor) | any | `ATT_ERROR_RSP` `0x02` (write-only, REQ-G-3) |
| `ATT_PREPARE_WRITE_REQ` | any | `ATT_ERROR_RSP` `0x06` Request Not Supported |
| `ATT_READ_BLOB_REQ` | any | `ATT_ERROR_RSP` `0x0B` Attribute Not Long |
| `ATT_READ_BY_TYPE_REQ`, `ATT_FIND_INFORMATION_REQ` | any | answered by the GATT database discovery, per ATT |
| read or write on a handle not in the NTL service | any | left to the GATT database (`0x01` Invalid Handle if no such attribute) |
| any request while the MTU is < 67 other than the MTU exchange | | `ATT_ERROR_RSP` `0x80` |

The last row takes precedence over the rows above it: it is answered `0x80` whatever the request
is, except the MTU exchange itself. The error codes are those of Core v5.4 Vol 3 Part F
§3.4.1.1 in the set §3.4.9 permits for the request.

**REQ-M-22 (the ATT answer to a data write).** A write of the data characteristic with a value of
1 to `maxPiece(MTU)` octets MUST be answered with `ATT_WRITE_RSP` (success) at the ATT level; the
NTL outcome of the message follows as a notification on the ack characteristic (§3.7, §3.8,
§3.6) once the message is complete. A write whose value is longer than `maxPiece(MTU)` or is 0
octets MUST be answered with `ATT_ERROR_RSP` code `0x0D` (Invalid Attribute Value Length); it
produces no notification and changes no state. The write MUST be an `ATT_WRITE_REQ` (write with
response), not an `ATT_WRITE_CMD`: a write command produces no ATT response and no notification.

## 5.5 Application error `0x80`

**REQ-G-14 (application error).** The ATT error code `0x80` (Core v5.4 Vol 3 Part F §3.4.1.1:
*Application Error*, `0x80`–`0x9F`: an application error code defined by a higher layer
specification) is used by NTL for these conditions: **a request that the wired device's state
does not allow** (§6.1); a request on a connection whose MTU is below 67 (§5.3); a read that
cannot be served because the wired device's random generator failed or returned all zeros
(REQ-N-14, REQ-N-16, REQ-C-12); a second read for a nonce message in one exchange (REQ-N-13); a
read before any data message was accepted, or a read after the last piece of the fetched data
(REQ-M-57); a read with nothing to fetch (number `0`); a data write with no exchange open. It
means "not now": the request is well formed and the characteristic supports it, but the exchange
state (or the MTU) does not permit it at this moment. No status code is carried by it (a status
code travels only as the 1-octet refusal byte, §3.8, or as the ACK's message number). The
binding's refusal command `Refuse(kind)` (REQ-BC-7) is answered with `0x80`.

## 5.6 Link layer and advertising data

**REQ-G-15 (no link-layer security).** NTL does not require pairing, bonding or link encryption;
no characteristic has an encryption permission. The device ID and the broadcast are in the clear
(SEC-10), the payload is protected by NTL's own encryption. A deployment MAY enable link-layer
encryption as an additional measure; it MUST NOT change any message of this spec.

**REQ-G-16 (service data).** The only advertising data is the broadcast payload of §3.1: one
manufacturer-specific AD structure (company identifier `0xFFFF`) and the Flags AD. No name, no
service UUID list, no scan response. The Flags AD is written by the platform's advertising
stack, not by NTL: the Nordic implementation's 31-octet `ntl_ad_encode()` writes `02 01 06`, the
Android implementation hands the 24-octet payload to the stack as manufacturer data of company
`0xFFFF` and the stack writes the Flags AD itself. The Flags AD is not part of the protocol: a
receiver MUST NOT test its octets, and the 31-octet arithmetic of REQ-M-2 counts three octets
for it whether the platform sends `02 01 06` or `02 01 02`.

**REQ-M-2 (advertising structure).** The broadcast payload is carried as AD type `0xFF`
(Manufacturer Specific Data) with company identifier `0xFFFF`:

| Octet | Content |
|---|---|
| 0 | Length = 27 (`0x1B`): the length of the three fields that follow |
| 1 | AD type = `0xFF` |
| 2, 3 | company identifier `0xFFFF` (little-endian: `FF FF`) |
| 4–27 | the 24-octet broadcast payload of DEF-M-1 |

The AD structure occupies 28 octets; with the 3-octet Flags AD the advertising data is 31
octets, the legacy advertising limit (Bluetooth 5.4 Technical Overview, p.17 Table 2: legacy
advertising, "Max. host advertising data size 31 bytes"; the AD structure format is BT Core
v5.4, Vol 3, Part C, §11). The advertisement MUST be connectable (the battery opens its exchange
to the advertiser). No scan response data is used.

## 5.7 The binding's exchange, states and events

### 5.7.1 When an exchange starts and ends

**REQ-G-17 (when an exchange starts and ends).** This binding's answer to REQ-B-8. An exchange
**starts** when the connection is established: the binding reports `ExchangeOpened(peer)` with
`peer` = the connection, at once; the `BROADCASTING` row of REQ-S-1 stops advertising and
starts the setup timer. It **ends** when the connection is closed: the client disconnects (a
`DISCONNECTED` event), the wired device closes it on a timer (REQ-S-1, REQ-S-3), or the second
connection is refused (REQ-G-6). The binding then reports `ExchangeClosed(peer)`; the wired
device restarts advertising after `broadcastRestartAfterExchangeMs`. The exchange's record
(REQ-S-2) is keyed by the connection.

### 5.7.2 The battery's binding-level states

**REQ-G-18 (the battery's binding-level states: `CONNECTING` and `DISCOVERING`).** These two
states are the BLE binding's (DEF-S-2's note) and are not states of the core: between `CANDIDATE`
and `READ_NONCE` the battery device runs them, and it enters `READ_NONCE` only when the binding
reports `ExchangeOpened(peer)` with the connection. The state names are normative for a BLE
implementation and an implementation's enumeration MUST contain them.

| State | Event | Action | Next |
|---|---|---|---|
| `CANDIDATE` (core) | immediately | release any previous GATT client (disconnect, close); send `ATT_CONNECT_REQ` to the candidate's address | `CONNECTING` |
| `CONNECTING` | connected, MTU exchange done, MTU ≥ 67 | — | `DISCOVERING` |
| `CONNECTING` | MTU < 67 | outcome `PROTOCOL` (no read, no write); close | `END_EXCHANGE` (core) |
| `CONNECTING` | the caller's connect timeout expired (`connectTimeoutMs`, §5.8) | outcome `TIMEOUT` (retry, REQ-S-6) | `END_EXCHANGE` |
| `CONNECTING` | connection failed (`DeliveryFailed`) | outcome `DISCONNECTED` (retry, REQ-S-6) | `END_EXCHANGE` |
| `DISCOVERING` | service by UUID and three characteristics found, CCC written `0x0001` | `ExchangeOpened(peer)` → the core enters `READ_NONCE` and sends the read | `READ_NONCE` (core) |
| `DISCOVERING` | service or characteristic not found | outcome `PROTOCOL` | `END_EXCHANGE` |
| `DISCOVERING` | the caller's discover timeout expired (`discoverTimeoutMs`, §5.8) | outcome `TIMEOUT` (retry) | `END_EXCHANGE` |

The two timers are the binding's own (REQ-S-9's last sentence): they start when their state is
entered, restart on every ATT response received in it, and are cancelled when the state is
left.

### 5.7.3 What the BLE binding reports to the core

**REQ-G-20 (what the BLE binding reports to the core).** The events of REQ-BC-2, in the terms of
this binding: `ExchangeOpened(peer)` at the connection (REQ-G-17) and at the end of `DISCOVERING`
for the battery (REQ-G-18); `ExchangeClosed(peer)` at the disconnect, and for the battery after
it closes the client; `MessageReceived(peer, kind, bytes)` for a write of the data characteristic
(`DATA`: one piece, REQ-G-22) and for a read of the battery reported as a `Requested(kind)`;
`Requested(kind)` for a read of the nonce / fetch characteristic (`NONCE_MESSAGE` or
`FETCHED_DATA`) — the binding is *pulled* (REQ-BC-10); `MessageDelivered(kind)` for an
`ATT_WRITE_RSP` of a data piece (`DATA`) or for a notification sent (`ACK`, `ACK8`, `REFUSAL`);
`DeliveryFailed(kind, issued)` for an `ATT_ERROR_RSP`, for a lost connection, and for a write the
platform refused at once (`issued` = false, REQ-S-6); `BroadcastReceived(payload, peer, rssi)`
for a scan report; `BroadcastFailed` for a failed advertising start; `RadioUnavailable` for the
adapter's radio error. A message the state does not expect is answered as REQ-G-12 says or
dropped, as the rows of that table show.

**REQ-G-22 (pieces on BLE).** The battery device sends the data message in pieces by writes of
the data characteristic: one `ATT_WRITE_REQ` per piece, from octet 0 in order, each of at most
`maxPiece(MTU)` octets, each answered by `ATT_WRITE_RSP` before the next is sent (one ATT
operation at a time); the last piece carries the remainder (REQ-M-46). The wired device appends
each write value to the message in progress (REQ-B-10, REQ-S-2) and says nothing of the message
until it is complete, or until a piece overruns its length (REQ-M-48). A read of the nonce /
fetch characteristic after the wired device's ACK returns the next piece of the fetched-data
message (REQ-G-23): the battery device reads again, one read per piece, each `ATT_READ_RSP`
carrying at most `maxPiece(MTU)` octets, until it has `30 + n` octets (REQ-M-55); the length is
in the first piece that carries offset 12 (REQ-M-58).

**REQ-G-23 (what one read returns).** A read of the nonce / fetch characteristic returns
(REQ-G-12):
1. in `EXCHANGE_OPEN`, before a nonce message was issued in this exchange: the whole 21-octet
   nonce message — it always fits, `maxPiece(MTU)` ≥ 64 (REQ-M-29);
2. in `ACK_SENT` or `FETCHING` after an ACK with a message number other than `0`: the next piece
   of the fetched-data message, in order from octet 0, at most `maxPiece(MTU)` octets; a "not
   ready" (30 octets, REQ-M-54) is therefore read in one read;
3. nothing else: any other read is refused (REQ-G-12).

## 5.8 Parameters of the BLE application

**REQ-G-21 (parameters).** The BLE binding adds these parameters to REQ-A-21; the parameters of
the core apply unchanged (REQ-A-21):

| Role | Parameter | Unit | Meaning |
|---|---|---|---|
| battery device | `connectTimeoutMs` | ms | the battery's wait for the connection in `CONNECTING` (REQ-G-18) |
| battery device | `discoverTimeoutMs` | ms | the battery's wait for the discovery in `DISCOVERING` (REQ-G-18) |
| battery device | `preferredMtu` | octets | the Client Rx MTU the battery device asks for in the MTU exchange (REQ-G-8, REQ-K-6) |

Prototype values (informative, `doc/implementing.md` §6): `connectTimeoutMs` 10000 ms,
`discoverTimeoutMs` 10000 ms, `preferredMtu` 247 octets — with which the largest piece is 244
octets (REQ-M-29).

## 5.9 Implementing the BLE binding (informative)

Platform notes for the BLE binding; the normative text is this chapter and `doc/implementing.md`.

- **Advertising (Nordic).** Legacy advertising with 31 octets (the 24-octet payload in one
  manufacturer AD structure, REQ-M-2), connectable; `ntl_ad_encode()` writes `02 01 06` for the
  Flags AD (REQ-G-16). The advertisement is rebuilt at each second boundary of the wired device's
  time (DEF-4), and the controller's advertising interval is the advertising period
  (`broadcastPeriodMs`). A failed advertising start is retried after 1000, 2000, 4000 ms and then
  every 8000 ms, without limit, until it succeeds or the device is stopped; the "advertising"
  flag is set only on success.
- **Scanning.** `bt_le_scan_param` with the window and period the application supplies
  (REQ-A-21); the controller's duplicate filter is not reliable on the SoftDevice Controller, so
  de-duplicate in the application. The scan mode inside the window is the platform's; the
  protocol sets no duty cycle and no scan mode (REQ-K-3).
- **GATT server.** Answer every request, including the error cases of REQ-G-12; return success
  from the write callback for every data piece and send the notification after the write
  response of the last piece (REQ-M-22, REQ-M-36). The first characteristic is read-only.
- **GATT client.** One operation at a time, waiting for its callback; the API 33+ callback
  overloads carry the value. Android has no "closed" callback: the adapter feeds `Closed` right
  after it closes the client. The adapter holds a notification that its platform reports before
  the write result and feeds it after the write result: the two callbacks of one exchange arrive
  in either order, and REQ-M-37 then holds. A data write the platform refuses at once — its
  write call returns failure and no ATT write request is sent — is reported to the core as a
  transport failure (`DISCONNECTED`, `issued` = false), not as an `ATT_ERROR_RSP`; the core may
  retry only that case and the states before the data message (REQ-S-6).
- **MTU.** The GATT buffers must allow the Client Rx MTU the application supplies (REQ-A-21) and
  a read response of `maxPiece(MTU)` octets plus its 1-octet opcode; the negotiated MTU is checked
  against 67 (REQ-M-28) and every piece against `maxPiece(MTU)`.
- **Link parameters (implementation note).** The Nordic
  firmware uses connection interval 1000 ms, peripheral latency 0 and supervision timeout 4000 ms. The Link Layer requires that `connSupervisionTimeout` "shall be a
  multiple of 10 ms in the range 100 ms to 32.0 s and it shall be larger than
  (1 + connPeripheralLatency) × connSubrateFactor × connInterval × 2" (Core v5.4 Vol 6 Part B
  §4.5.2; `connSubrateFactor` is 1 without connection subrating): with a 1000 ms interval,
  latency 0 and no subrating the timeout must exceed 2000 ms, so the value is 4000 ms (OI-5). The
  Android implementation uses the platform defaults. The central chooses the parameters; the wired
  device accepts them and asks for no slower link (at 1000 ms every piece takes 2 s).
