# 8. Security statements, residual threats, out of scope

This chapter states what NTL claims and what it does not. The statements are those of the
protocol core; §8.5 re-checks every one of them for the 802.15.4 binding, and where a binding
weakens a statement the statement says so. Section 8.6 records the formal model of this protocol.

## 8.1 Trust anchor

**SEC-1 (trust anchor).** The trust anchor is the **pre-provisioned registry** (§4) together
with the **platform's public key** (REQ-R-14): one organisation issues the registry out of band
and installs it on each device together with the device's own private key and the platform's
public key. Every authenticity claim of the protocol reduces to it: the public keys of the
registry entries (for the directional keys, §2.2–§2.3), the broadcast keys of the wired entries
(§3.1) and, for a registry change, the platform's signature (REQ-C-13, §4.6). The protocol has
no other authority: no certificate, no online lookup, no tofu, no pairing.

**SEC-2 (what a compromised registry exposes).** A registry that leaks exposes: the device IDs,
the public keys, the wired devices' service UUIDs and the wired devices' **broadcast keys**. It
does **not** expose private keys: the private key is kept out of the registry (the Android
prototype in the Android Keystore, the Nordic firmware in PSA ITS). The consequence of a leak is
bounded by that: an attacker with the registry can forge an authenticated broadcast and an
authenticated nonce message of a wired device whose broadcast key it has (both codes are made
with `K_bc`, REQ-M-1, REQ-M-41), and so make batteries open an exchange to it; but it cannot
complete an exchange as that wired device: the data message's tag, the ACK's tag, the fetched
data's tag and the last ACK's tag all need `K_BW` or `K_WB`, derived from `Z` of the pair, i.e.
from the private key of one of the two devices, and the registry holds neither. The battery
rejects an ACK that does not verify (`BAD_TAG`), a data message with a bad tag, and a nonce
message whose code does not verify (`BAD_NONCE`). **A battery device holds the broadcast key of
every wired device of its registry** (§8): whoever extracts them from a battery device can
fake broadcasts and nonce messages of those wired devices, but not a valid ACK of them.

## 8.2 What the protocol provides

**SEC-3 (confidentiality and integrity of the payload).** The payload is encrypted with
AES-128-GCM under `K_BW`; a passive listener cannot read it or change it undetected. The AAD
(§2.5) binds the message type, the sender ID, the sender's registry version, the wired device's
ID, the challenge `W` and the length to the tag (REQ-M-19). The keys come from the static ECDH
secret through HKDF-SHA-256 (§2.2); there is **no forward secrecy**: the compromise of a device's
private key — of either device of a pair, since `Z` is the same from either private key
(REQ-C-2) — recovers `Z` for every pair it has, and so every past and future `K_BW` and `K_WB` of
that device's pairs (REQ-C-3). Key rotation is not part of the protocol. Neither binding adds
link-layer encryption: BLE does not require it (REQ-G-15) and the 802.15.4 binding sets the MAC
security bit of every frame to zero (`ieee802154.md` §9.2). A passive listener of the radio
therefore sees: the device IDs, the time, the position, the code of the broadcast, the protocol
version, the wired device's ID, the challenge `W` and the code of the nonce message, the nonce
`B` of a data message (in the clear, DEF-M-4), the lengths, the ciphertext, the message number of
an ACK, and the nonce `N` of a fetched-data message.

**SEC-4 (authenticity to the wired device).** A data message is accepted only if it verifies
under the key derived from the sender's registry public key and the wired device's private key
and if a challenge `W` is outstanding in the exchange (REQ-N-6, REQ-M-21): only a holder of a
registry battery's private key can send an accepted data message, and only as an answer to the
wired device's own challenge of that exchange (REQ-N-14, REQ-M-19). The protocol provides no
non-repudiation: the wired device can also compute `K_BW` and could forge a message "from" the
battery to itself; a symmetric key proves possession, not authorship to a third party.

**SEC-5 (authentication of the wired device's messages).** The battery authenticates the content
of the wired device's messages: the nonce message, the ACK, the fetched data and the last ACK.
The nonce message's 8-octet code (REQ-M-41) is an AES-CMAC under the wired device's broadcast
key `K_bc`, the same key as the broadcast's code; a valid code proves that the message was
produced by a holder of `K_bc` — the wired device, or any device with a registry, since every
battery device holds the broadcast keys of its registry (SEC-2). It does not prove that the
device which delivered the message is the wired device: a relay can carry a genuine message from
the wired device to the battery (SEC-8, OOS-5), because what is authenticated is the content and
not the channel. The ACK proves that it was produced by a holder of `K_WB` (REQ-M-34) and that it
answers this exchange: its AAD carries the `W` of the exchange's nonce message, the hash of the
payload and the message number (REQ-M-33). The fetched data and the last ACK prove the same under
their keys, and their AAD carries the `B` of the exchange (REQ-M-53, REQ-M-59). The code is a
symmetric key, not a signature: the battery itself can compute the same code, and no third party
can verify one (SEC-15). Against an attacker that holds this battery's own private key neither
proof exists — that key derives `K_WB` and `K_BW` of every pair of this battery (SEC-12). Before
the nonce message, the battery talks to a device that may be an impostor.

**SEC-6 (replay protection of the exchange messages).** A recorded data message cannot be replayed:
the wired device accepts a data message only while a challenge `W` is outstanding in the exchange
and unused (REQ-N-6, REQ-M-21 step 3), and the `W` is in the associated data (REQ-M-19); in another
exchange the wired device holds another `W` (REQ-N-14), so the tag of the recorded message fails,
and a second data message in the same exchange is refused with the refusal byte `3`. A recorded ACK
cannot be replayed to a later exchange: the ACK is sealed under `K_WB` with the `B` of the data
message it acknowledges and its AAD carries the `W` of the exchange, the hash of the payload and the
message number (REQ-M-32, REQ-M-33); the battery device draws a new `B` for every data message
(REQ-N-15). A recorded fetched-data message cannot be replayed: its AAD carries the `B` of the
exchange and the message number (REQ-M-53), and the wired device draws a new `N` for every
fetched-data message (REQ-N-16). A recorded last ACK cannot be replayed: its AAD carries the hash of
the fetched payload and the `B` of the exchange (REQ-M-59). **The nonce message is the exception: an
old recorded nonce message can be replayed** (§8): the battery device then sends one encrypted
message for nothing; the wired device refuses it (the `W` of the recorded message is spent, or
another one is outstanding), sends no ACK and the payload stays with the battery. Cost: one
exchange. A recorded broadcast can be accepted again for the same reason: the protocol keeps no time
to compare it with, so the application may receive an old time and position (REQ-A-22); the data
stay protected.

A battery device never seals two data messages under one `B`, whatever an attacker replays to it:
`B` is the battery device's own value, drawn anew for every message (REQ-N-1, REQ-N-15) and taken
from no message. The data message that answers an accepted recording is therefore sealed under a
new `B` and carries the `W` of the recorded message, which the wired device has already used: the
wired device refuses it, sends no ACK and the payload is not delivered.

The table of what a replay does:

| Replayed | Result |
|---|---|
| broadcast | accepted again; old time and position passed to the application (SEC-7) |
| nonce message | data message under a new `B`, for nothing; the wired device refuses it (`W` spent); no ACK, the payload stays with the battery |
| data message | `W` spent or another one: refused (refusal byte `3` or `1`), nothing delivered |
| ACK | other `B`: `BAD_TAG` |
| fetched data | other `B` or other message number: tag fails, `BAD_TAG` |
| "not ready" | accepted within its own exchange, even after the data were sent (SEC-17) |
| last ACK | other `N` or other hash: refused |
| ACK without a download | other `B` (another exchange) or other number: refused |
| registry change | its version is not the device's version + 1: refused, the device stops (SEC-18) |

A link-layer acknowledgement is not acceptance (REQ-BC-5): a forged or a lost one changes
nothing of the above, and a recorded frame replayed with a new link-layer sequence number is
still a data message with an old `W`.

**Weaker on the 802.15.4 binding — the outstanding challenge can be spent by a stranger.** On BLE
the messages of an exchange arrive only inside the connection that carries it (`gatt.md` §5.2): a
device that is not the connected client cannot make the wired device do anything. On 802.15.4
there is no connection (`ieee802154.md` §9.5), and the link-layer address in the MAC header is
neither authenticated nor checked by any key (no MAC security): any device in range can send a
data piece that carries the peer's address and a battery ID it knows. Such a message fails the tag
and is refused — no payload is accepted, no key is gained — **but the refusal path uses up the
outstanding `W` (REQ-N-6, REQ-M-21)**, so the genuine battery's own data message, sent afterwards
in the same exchange, is answered with the refusal byte `3`. The result is a denial of service of
one exchange, repeatable; it is not a forgery, a replay or a break of confidentiality. See §8.5
(SEC-6 row) and SEC-11 (g).

**SEC-7 (broadcast authenticity, and no freshness).** A broadcast is accepted only if its 8-octet
code verifies under the wired device's per-device broadcast key and the wired device is in the
battery device's registry (REQ-M-7). Without the broadcast key a forgery is accepted with
probability `≤ q·2^-64` after `q` attempts (a truncated AES-CMAC of 64 bits; the union bound over
the attempts). The key is per wired device: the compromise of one limits the forgeries to that
device's identity (SEC-9). **There is no freshness:** the protocol stores no time and keeps no
clock, so a recorded broadcast can be accepted again and its time and position passed to the
application, and the battery device accepts a broadcast from a wired device it has heard before or
not (§8). The application receives the time of every accepted broadcast and decides what to do with
it (REQ-A-22); the data of the exchange stay protected by SEC-3 to SEC-6.

**SEC-15 (the nonce-message code is a symmetric authentication code).** The code of the nonce
message is a MAC under the broadcast key `K_bc`, not a signature. It proves that the message was
produced by a holder of `K_bc`, i.e. the wired device or any device with a registry (SEC-2) — not
that the device which delivered it is the wired device: a relay can deliver a genuine message
(SEC-5). It does not hide the `W`: the message is in clear (SEC-10). It gives no freshness of its
own: a recorded nonce message can be replayed (SEC-6).

**SEC-16 ((key, nonce) unique unless a private key of the pair is revealed).** `(K_BW, B)` is used
for one data message, `(K_WB, B)` for its ACK, `(K_WB, N)` for one fetched-data message and its
"not ready", `(K_BW, N)` for the last ACK; this holds whatever is replayed to either device
(REQ-C-6, REQ-N-11). **The claim is conditional**: a reveal of a private key of the pair lets an
adversary compute both keys and drive either device into a repeat of a (key, nonce) pair (the
formal model falsifies the unconditional forms and gives the traces: two ACKs under one
`(K_WB, B)`, an ACK on a fetched-data nonce, the battery's own last ACK under the `(K_BW, B)` of
one of its data messages). The repeat gives the adversary nothing it does not already hold. It is
not unconditional and MUST NOT be quoted as such.

**SEC-17 ("not ready" can be replayed within its own exchange).** The check of a "not ready"
covers the wired device ID, the battery ID, `B`, the message number and length 0 under `K_WB`
with its own `N` (REQ-M-54, REQ-M-53): a "not ready" from another exchange, for another message
number or a faked one is refused, and a "not ready" never passes as data nor data as a "not
ready". But nothing in it changes between two "not ready"s of the same exchange, and the battery
device keeps no state for them: a recorded "not ready" can be replayed in its own exchange, even
after the wired device has sent the data (the formal model, `exec_nr_after_data_sent`). What the battery
may believe from an accepted "not ready" is therefore only this: "the wired device of this
exchange said 'not ready' at some point in this exchange, for this message number". It sees the
same as if the data message had been dropped (blocking, SEC-11), and the payload is not marked
delivered. The wired device answers no further read after the last piece of the data
(REQ-M-57), so the replay costs the battery the exchange and nothing more.

## 8.3 Residual threats

**SEC-8 (delay or relay).** A genuine broadcast can be delayed or relayed: the protocol has no
freshness rule and no distance bound (OOS-5), so a relay of a broadcast from another position or
another time is not detectable. A live relay between two distant devices is not detected: a relay
can carry a whole exchange between a battery device and a wired device that never meet (§8). On 802.15.4 a relay is easier in one respect: the battery answers to the link-layer address
the broadcast frame came from, so a relayed broadcast leads the battery to the relay. The code and
the tags still decide what is accepted.

**SEC-9 (compromised broadcast key).** The code is a MAC under a symmetric key: any holder of
`K_bc` — the wired device, any battery device of its registry (SEC-2), or whoever extracted it
from a device or a registry — can forge that device's broadcasts and nonce messages for as long
as the key is unchanged; the protocol has no broadcast-key rotation. The per-device key bounds the
scope; a fleet key would not. A holder of `K_bc` can broadcast a valid code with a time and
position of its choosing, and send a valid nonce message with a `W` of its choosing; the battery
device spends one exchange on it and the data message it sends is refused by every wired device
(`forged_nonce_no_delivery` of the formal model).

**SEC-10 (tracking observer).** The device ID is in the clear in every broadcast and in the data
message, and the broadcast is deterministic (the same record gives the same 24 octets, the same
code). A passive observer can follow a device's presence and its time and position over time. The
protocol does not randomise addresses or identifiers (OOS-7). **On 802.15.4 the observer sees
more:** every frame carries the sender's 64-bit extended address and a sequence number in the
clear, and the extended address is the one the device is provisioned with — no randomisation,
and no way for the battery to know the wired device except through the address in the broadcast's
MAC header (`ieee802154.md` §9.2, §9.5).

**SEC-11 (energy exhaustion and denial of service).** (a) Any broadcaster can send a frame with
broadcast data: each costs a battery device one CMAC verification before it is rejected
(REQ-M-7). (b) A device that holds a broadcast key (SEC-2, SEC-9) — or that holds no key at all:
a broadcast is public, and a device that re-broadcasts a genuine one from its own address is
accepted (SEC-8) — can make a battery open an exchange; the exchange costs the battery the read,
the wait for the nonce message and the data message, and then fails. On BLE the same path
additionally costs the connection and the discovery. (c) Any peer can ask a wired device for an
exchange and hold it: an exchange whose battery device does not read is closed after
`setupTimeoutMs` (30 s by default) and one that has made an operation is closed after
`idleTimeoutMs` (10 s by default) (REQ-S-3); one exchange at a time means a second peer is not
served while one is open (REQ-B-7) — an attacker with a radio can therefore starve a sink
(availability). On 802.15.4 the wired device opens its record on the first frame from a new
address and cannot tell a genuine battery's address from a forged one, so an attacker holds the
record by sending frames from the peer's address for as long as it transmits. (d) A 1-octet
refusal byte is unauthenticated (REQ-M-40): any device in range can end a battery's exchange with
one byte. (e) Such a device can answer the battery's read with a nonce message that fails the
code: the battery ends the exchange with `BAD_NONCE` and reports the outcome; the cost is one
exchange of the battery per submission and the exchange stops before the data message. (f) Any
device can ask the genuine wired device for a genuine nonce message (the read is not
authenticated) and deliver it to a battery device: the battery accepts the message, spends one
exchange and sends a data message under a new `B` with the `W` of that message; the wired device
refuses it (SEC-6), so there is no lock-out. The wired device's work for such requests is bounded
by REQ-N-13 (one nonce message per exchange) and by the rate at which it broadcasts and restarts,
which its application sets (REQ-A-21). (g) On 802.15.4 a forged link-layer address adds two
paths, both denial of service: a device that sends a data piece with the exchange's address uses
up the outstanding `W` (SEC-6), and a device that sends requests with the exchange's address
keeps the record open (c). (h) A repeated or forged answer does not end the battery's exchange in
`SENDING` or `WAIT_ACK`: a message the state does not expect is dropped and counted and restarts
no timer (REQ-S-12, REQ-S-9). All are denial of service only: no payload, no key and no forgery is
gained. Stopping a battery device from learning that a payload is "not ready" is the replay of
SEC-17: a blocking attack.

**SEC-12 (compromise of a battery device's private key).** An attacker with the private key of a
battery `b` can send data messages as `b` to any wired device of the registry (accepted: the wired
device authenticates the battery by that key), subject to the nonce rule. It gains far more than
that. `Z` is the same from either private key of a pair (REQ-C-2): `b`'s private key with the
registry public key of a wired device `d` gives `Z` of the pair, and with it `K_BW` and `K_WB` of
that pair (REQ-C-3). The attacker therefore reads every payload `b` sends to `d`, every ACK `d`
sends to `b`, and the fetched data, past and future (SEC-3); it can produce a valid ACK and valid
fetched data for the pair, so `b`'s authentication of the wired device (SEC-5) does not hold
against it. What remains true: the keys of a pair of another battery are not affected; no wired
device's private key is revealed; and the attacker still cannot send an accepted data message as
another battery. The formal model agrees: the secrecy, agreement and injectivity claims hold
unless a private key of the pair is revealed, and the unconditional forms are falsified.

**SEC-13 (lost or erased state).** There is no stored value that guards the encryption: the wired
device keeps no counter and stores nothing for an exchange, and the battery device stores nothing
for an exchange either: the only persistent values are the registry, the platform's public key and,
on a wired device, the signed changes it holds (REQ-R-19). A device whose storage was erased starts
normally: it draws fresh random values (`B`, `N`, `W`) and keeps none of them. The chance that a new
draw equals a value of an earlier message is the birthday bound of REQ-C-5. A battery device that
has lost its registry is a battery device without a registry: it cannot verify a broadcast and waits
for provisioning.

**SEC-14 (the demo keys).** The two key pairs of the vectors (device IDs 101 and 202), the demo
keys `Z`, `K_BW`, `K_WB`, `K_bc` and the demo platform key are in public: anybody can compute
them. They are test credentials, used by the vectors of `conformance.md`; they MUST NOT be
provisioned in a deployment (REQ-R-11).

**SEC-18 (registry updates: what a hacked wired device can and cannot do).** The registry changes
only by a signed change of the platform (REQ-R-16, REQ-C-13), checked against the platform's
public key installed at the set-up (REQ-R-14), and a device applies only the change that follows
its own version, one after the other (REQ-R-17). A wired device can therefore pass changes on,
hold them back, or send them late, but it cannot make, change, reorder or repeat one: a change
with a wrong signature, a wrong version or a wrong order is a failed change and the device stops
(REQ-R-17). A change holds one or more entries (§4.6, DEF-R-5) and a device checks all of them
before it changes anything: one entry that is not valid, out of order or not possible fails the
whole change, and nothing of it is applied (REQ-R-17). **A hacked wired device can hold back
registry updates**: the battery stays on its old
version until it meets another wired device or uses its own cellular link (§8). The
platform's signing key is the most important secret of the network: whoever holds it can change
every registry (§8). A change that adds a wired device carries that device's broadcast key
and is readable by every device that relays it; that is no more than every battery device's
registry already holds (SEC-2). A loss of power in the middle of applying a change leaves the old
or the new registry, never a mixture (REQ-R-18).

## 8.4 Out of scope

**OOS-1 (relay to the cloud).** The protocol ends at the wired device. There is no message to a
back end, no MQTT, CoAP or REST client. "Relay" means the wired device's use of a received
payload, which is outside this spec.

**OOS-2 (sensors, and the meaning of the payload).** There is no sensor in the protocol, and the
protocol does not interpret the payload (REQ-M-24). What the application puts in the payload, and
what it does with a received one, is the application's specification.

**OOS-3 (how the platform reaches the wired devices).** A signed change is delivered to a wired
device out of band, and how — the platform's channel to the wired devices, the offer of a payload
and its mark as delivered — is outside NTL (§2). The registry update itself is in NTL: signed
changes, carried as the fetched payload of message number `65 535` (§4.6).

**OOS-4 (key distribution).** Provisioning of the private keys, the registry and the platform's
public key is by the one authority, out of band (SEC-1, REQ-R-11).

**OOS-5 (distance bounding, position verification).** The protocol does not measure distance and
does not verify a position claim (SEC-8).

**OOS-6 (clock and position accuracy).** The time and the position are values the wired device's
application supplies (REQ-A-20); the protocol sets no bound on their accuracy or on the age of a
position, no clock discipline and no age field. The time belongs to the application: the protocol
asks nothing of it. Whether a time is recent is the battery device's application's judgement
(REQ-A-22): the protocol has no clock check.

**OOS-7 (link-layer security, address privacy).** No pairing, no bonding, no link encryption is
required (REQ-G-15; on 802.15.4 no MAC security at all, `ieee802154.md` §9.2), and the protocol
does not change or randomise the link-layer address or identifier of any radio.

**OOS-8 (application-level delivery semantics).** The protocol delivers a message at most once
per accepted data message (§7.4) and tells the battery when delivery is unknown (REQ-A-8). It adds
no message identifier of its own to the push; the message number of the fetch is the platform's
(REQ-A-23), and the application's rule not to fetch the number it received last is the
application's (§7.2, REQ-A-25). The ACK without a download (REQ-M-65) says that the battery device
received *a* payload of that number. If a wired device whose private key is stolen gave it a false
payload of that number, the true one is not fetched and is reported as delivered by the others.

**OOS-9 (energy accounting and the listening policy parameters).** The listening policy of the
battery device is the application's (REQ-A-21); an energy model is not part of this protocol.

**OOS-10 (physical and radio attacks).** Jamming, tampering with a device, side-channel
analysis of the implementation, and the extraction of a key from an unlocked device are not
addressed by the protocol.

## 8.5 The 802.15.4 binding: every statement re-checked

This section checks each statement of §8.2 and §8.3 against the text of `ieee802154.md`.

| Statement | Holds on 802.15.4? | Argument and rule |
|---|---|---|
| SEC-1 trust anchor | yes | unchanged; the registry is the same file (REQ-R-1…REQ-R-10), the platform key is provisioned (REQ-R-14); the binding adds no authority, no address field and no key |
| SEC-2 compromised registry | yes | unchanged; the registry has no 802.15.4 address, channel or PAN identifier; a leak cannot forge an ACK, a data message, fetched data or a last ACK (`K_BW`, `K_WB`); a broadcast or nonce-message forgery costs one exchange (SEC-11 (b)) |
| SEC-3 confidentiality, integrity | yes | AES-128-GCM under `K_BW`, the 21-octet AAD of REQ-M-19; no MAC security (`ieee802154.md` §9.2), as BLE has no link encryption (REQ-G-15). A listener sees the same fields, and `B` at offset 6 of a data piece |
| SEC-4 authenticity to the wired device | yes | the tag under `K_BW` with the outstanding `W` in the AAD (REQ-M-19, REQ-M-21); the MAC address is not in the AAD and is not relied on. A forged address does not help a forger — the tag fails, and the refusal uses up the `W` (SEC-6) |
| SEC-5 authentication of the wired device's messages | yes | the code under `K_bc` covers version, wired ID and `W` (REQ-M-41); the channel is not authenticated (SEC-8); a relay delivers genuine messages the same way; the ACK carries the `W` of the exchange (REQ-M-33, REQ-M-34) |
| SEC-6 replay protection | yes for replay; weaker for availability | a recorded data message or ACK fails as on BLE: a challenge `W` is outstanding and used once (REQ-N-6), the ACK must carry this exchange's `W`, the hash and the message number and be sealed under the battery device's `B` (REQ-M-34), each `W` is drawn once (REQ-N-14) and each `B` and `N` is used once (REQ-N-15, REQ-N-16). A recorded nonce message is accepted (SEC-6) and fails at the wired device. A MAC acknowledgement is not the NTL ACK (REQ-BC-5). **Weaker:** any device in range can use up the outstanding `W` with a forged data piece from the peer's address and make the genuine data message refused (SEC-11 (g)) — a denial of service, not a replay |
| SEC-7 broadcast authenticity, no freshness | yes | the 24-octet payload, the code under `K_bc` and the acceptance rule are unchanged (REQ-M-1, REQ-M-7); a broadcast frame has no MAC acknowledgement and no retry, as a BLE advertisement has none |
| SEC-8 delay or relay | yes; a relay is easier | the protocol has no freshness bound and no distance bound. On 802.15.4 the battery answers to the address the broadcast carried, so a relay is on the path by construction and can carry the exchange; nothing in the code or the tags detects it |
| SEC-9 compromised broadcast key | yes | a `K_bc` holder forges broadcasts and nonce messages, not tags or ACKs; the cost to the battery is one exchange |
| SEC-10 tracking observer | yes, and the observer sees more | the NTL ID, time, position, `W`, `B`, `N` and codes are in the clear as on BLE; 802.15.4 adds the 64-bit extended address and a sequence number in every frame, neither randomised (OOS-7) |
| SEC-11 energy exhaustion, DoS | yes in the bounds; the attacker's cost is lower | (a) one CMAC per broadcast frame; (b) a forged broadcast costs one read and one wait; (c) the record is held by frames from the peer's address and the idle timer restarts on each; (d) the refusal byte is unauthenticated; (e) a failing nonce message costs one exchange; (f) the rate bound is REQ-N-13 and the broadcast restart delay; (g) a forged address uses up the `W` and holds the record; (h) a message the state does not expect is dropped, counted and restarts no timer (REQ-S-12) |
| SEC-12 compromised battery key | yes | the same keys, the same pair; `K_BW` and `K_WB`; the compromise of the private key of a battery also lets it choose the `B` of its data messages and the `N` of a fetched payload (SEC-12) |
| SEC-13 lost or erased state | yes | the wired device stores nothing for an exchange and the battery device stores nothing either; a start after an erased store draws new random values (REQ-C-12); the binding adds no stored state |
| SEC-14 demo keys | yes | test credentials, unchanged |
| SEC-15 symmetric code | yes | the code is a CMAC under `K_bc` of the 14-octet input (version, wired ID, `W`); the carriage changes nothing it proves |
| SEC-16 (key, nonce) unique unless a reveal | yes | the two bindings send the same octets of each message; a piece adds a frame-type octet of the binding's own (`ieee802154.md` §9.1), which is not part of the message |
| SEC-17 "not ready" replay | yes | the binding sends the same 30-octet "not ready", in one frame; a replay in the exchange is accepted as on BLE |
| SEC-18 registry updates | yes | the signed change is the same octets in the fetched payload of message number `65 535`; the binding adds nothing |

## 8.6 The formal model of this protocol

The formal model proves the claims of this specification in Tamarin 1.12.0 (folder `proof/`:
`ntl.spthy`, `registry.spthy`, and the smaller models and variants beside them). Of 81 lemmas, 65
are verified and 14 are falsified as expected: they are claims without the condition they need, or
variants of the protocol with one protection taken out. Two gave no answer in 15 minutes
(`fetch_accept_once_unconditional` and `imp_battery_ack8_after_revealW`), and no claim rests on
them. The claims the specification may rely on:

- push secrecy, and agreement and injectivity of the data message and of the ACK, unless a
  private key of the pair is revealed; one data message accepted per `W` with no reveal clause;
- fetch secrecy, and agreement and injectivity of the fetched data and of the last ACK, unless a
  private key of the pair is revealed; one fetched payload accepted per exchange, and each `N`
  at most once;
- `nr_agreement`: a "not ready" accepted by the battery was sent by that wired device in this
  exchange for this message number; a "not ready" never passes as data, nor data as a "not
  ready";
- the ACK without a download (`have_agreement`, `have_once`, `have_means_delivered`): it was sent by
  that battery device in this exchange for this number, it is accepted once, and the battery device
  has the offered payload if the platform gives no number twice and no private key of the pair, or of
  the wired device that delivered the payload, is revealed;
- `use_unique`: (key, nonce) is used for one message, over all six message types and both keys,
  with any replay — **unless a private key of the pair is revealed** (SEC-16);
- broadcast authentication and nonce-message authentication under the broadcast key, which is
  **revealed in the proof**: every push and fetch claim holds with every broadcast key known and
  `W` chosen by the adversary; a nonce message forged that way never leads to a delivery
  (`forged_nonce_no_delivery`);
- for the registry: every change a battery applies was signed by the platform for exactly that
  step (from `n` to `n + 1`) and the adversary is every wired device; steps are applied in
  strictly increasing order, never twice and never skipped; two different changes for one step
  are never applied unless the platform's signing key is revealed; a wired device can hold an
  update back (`exec_holdback`).

The expected-false lemmas are the unconditional forms (false after a key reveal); two lemmas are
not finished: the unconditional form of `fetch_accept_once` and the KCI witness of the last ACK,
and no claim above rests on either. The observations of the model on the text are SEC-16, SEC-17
and the rule that the wired device answers no further read after the fetched data (REQ-M-57).
