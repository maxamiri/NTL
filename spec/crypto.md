# 2. Crypto suite, key schedule, nonce and envelope

The suite is fixed: P-256, ECDH, HKDF-SHA-256, AES-128-GCM, AES-128-CMAC, ECDSA on P-256. There
is no negotiation of algorithms and no algorithm identifier on the air: any change is a major
version of this spec. Nothing in this chapter depends on the radio: a binding carries these
values unchanged (`gatt.md` §5, `ieee802154.md` §9).

## 2.1 The suite

**DEF-C-1 (suite).** The cryptographic suite of NTL is:

| Function | Algorithm | Parameters |
|---|---|---|
| key agreement | ECDH on the NIST P-256 curve (secp256r1, `1.2.840.10045.3.1.7`) | one static key pair per device |
| key derivation | HKDF with HMAC-SHA-256 (RFC 5869) | salt `0x00`×32, `L = 16` per key, one expand block, two info strings |
| authenticated encryption | AES-128-GCM (NIST SP 800-38D) | 128-bit key, 96-bit nonce, 128-bit tag |
| hash | SHA-256 (FIPS 180-4) | over the payload octets (the ACK) and over the fetched payload (the last ACK) |
| message authentication | AES-128-CMAC (NIST SP 800-38B), first 8 octets of the tag | the broadcast and the nonce message (§3.1, §3.3) |
| signature | ECDSA on P-256 with SHA-256 (FIPS 186-4), 64 octets `r || s` | the platform's signature on a registry change (§4.6) |

No primitive of this suite may be replaced by another. The 96-bit nonce of every AES-128-GCM
invocation is a value drawn at random (§2.4): the RBG-based construction of SP 800-38D §8.2.2
(§2.3, REQ-C-5); it is not a deterministic IV of §8.2.1. The hash is not used inside the data
message: the GCM tag is the only integrity mechanism of the data message, the ACK, the fetched
data and the last ACK.

## 2.2 Key agreement and the curve check

**REQ-C-1 (curve).** The key pairs MUST be on P-256. A public key taken from the registry MUST
be validated before it is used: the curve MUST be secp256r1 with named parameters; the point
MUST be on the curve and MUST NOT be the point at infinity; in the registry the key is the
33-octet compressed point (`0x02`/`0x03` prefix, §4.2), which the implementation decompresses and
validates. A key that fails validation MUST be refused (the exchange cannot proceed: outcome
`PROTOCOL`, no message).

**REQ-C-2 (shared secret).** With the battery device's private key `d_B` and the wired device's
public key `Q_W`, the shared secret is `Z = x([d_B]Q_W)`, encoded as 32 octets big-endian (the
x-coordinate, not the point; the JCA `"ECDH"` convention and RFC 5903 §8.1's `g^irx`). The same
value is obtained from the wired device's private key and the battery device's public key. If
`Z` is all-zero the agreement MUST be refused. There is no key exchange over the air: each
device computes `Z` from its own private key and the other device's public key in its registry
(DEF-10).

**REQ-C-3 (key schedule).** The keys are derived from `Z` exactly as follows (RFC 5869 §2.2,
§2.3 with the default salt and `L = 16`):

```
PRK  = HMAC-SHA-256(key = 0x00^32, msg = Z)                       HKDF-Extract
K_BW = first 16 octets of HMAC-SHA-256(key = PRK, msg = "NTL-v1 B-to-W" || 0x01)
K_WB = first 16 octets of HMAC-SHA-256(key = PRK, msg = "NTL-v1 W-to-B" || 0x01)
```

The two info strings are ASCII, 13 octets each, with no terminator (`4E 54 4C 2D 76 31 20 42 2D 74
6F 2D 57` and `4E 54 4C 2D 76 31 20 57 2D 74 6F 2D 42`). `L = 16 ≤ HashLen = 32`, so `T(1)` is the
only block for each key. `K_BW` is the key of everything the battery device sends (the data message
and the last ACK); `K_WB` is the key of everything the wired device sends (the ACK and the fetched
data); a sender MUST use only the key of its direction's message. The two strings are distinct, so
the two keys are distinct. The labels are opaque and MUST be reproduced byte for byte.

**REQ-C-4 (key lifetime).** The key pairs are static and long-lived; there is no rotation and no
ephemeral agreement; the key confirmation is the ACK and the last ACK. The two keys are derived
from the same `Z` each time they are needed (they need not be stored). Forward secrecy is absent:
the compromise of a static private key recovers `Z` and every key of that pair (REQ-C-3, §8.3,
SEC-9). Two keys and not one, because the data message and its ACK use the same nonce `B`
(§2.4, REQ-N-10): the message is sealed under `K_BW`, its ACK under `K_WB`.

## 2.3 The challenge `W`, the nonces, the random generator and the invocation limit

**DEF-N-2 (challenge `W`).** The *challenge* `W` is an 8-octet (64-bit) value that the wired
device draws from its cryptographic random generator for one nonce message (REQ-N-14). It is
held in RAM only, is used once, and is valid only in the exchange of its message: the wired
device accepts one data message per `W` (REQ-N-6) and the `W` of the exchange is in the
associated data of that message (REQ-M-19). 8 octets is the length of one active value;
RFC 9175 §5 states that "A single active Echo option value with 64 (pseudo)random bits gives the
same theoretical security level as a 64-bit MAC". `W` is not a key: it is in the clear in the
nonce message and in the AAD of the data message; what it proves to the wired device is that the
data message answers the challenge of this exchange.

**REQ-C-5 (invocation limit).** The nonce of every message is a 96-bit value drawn at random
(REQ-N-15, REQ-N-16), an IV of the **RBG-based construction** of NIST SP 800-38D §8.2.2: its random
field is the whole IV and no free field is present (§8.2.2 recommends the free field to be empty).
The standard's limit for that construction is a bound on the number of invocations with one key
(§8.3, 2^32); **the protocol keeps no count and stops at no threshold**: the invocations of one
device are the messages of its life (one exchange at a time, REQ-B-7), and the risk it runs is the
birthday bound of a 96-bit value, about `m^2 / 2^97` after `m` messages under one key.

**REQ-C-6 (nonce uniqueness).** A `(key, nonce)` pair is used for one message and for none other:
`(K_BW, B)` for the data message, `(K_WB, B)` for its ACK, `(K_WB, N)` for the fetched data and its
"not ready", `(K_BW, N)` for the last ACK, `(K_BW, H)` for the ACK without a download (DEF-M-10).
This holds whatever is replayed to either device, **unless a private key of the pair is revealed**:
with a key of the pair an adversary computes both keys and can make a device seal a message twice
under one nonce of that key (SEC-9, SEC-16). A battery device MUST generate a new `B` for every data
message and a wired device a new `N` for every fetched-data message; that rule (REQ-N-15, REQ-N-16)
is what the uniqueness rests on. A receiver has no counter to compare. Reuse is a protocol failure
with the consequence SP 800-38D Appendix A names (the GHASH subkey can be recovered from two tags
under one key and nonce, and a forgery constructed).

**REQ-C-12 (the random generator).** The random values of 1.0.0 are the challenge `W` (8 octets,
REQ-N-14), the battery device's nonces `B` (12 octets, REQ-N-15) and `H` (12 octets, REQ-N-17)
and the wired device's nonce `N` (12 octets, REQ-N-16). Each MUST come from the cryptographic random generator of the platform
(`ntl_random` in C, `RandomSource` in Kotlin; §7.1). A generator that does not fill the buffer
it was given, or an all-zero `W`, `B`, `H` or `N`, is a failure: no fixed value and no partly filled
value may be used in its place, and no message is built with it. The generator is the only
source of randomness of the protocol core; a test MAY inject values through the platform
interface of this requirement and through no function of the API (REQ-A-18). The sequence
number of the 802.15.4 binding (REQ-I-16) is the binding's and is not a value of this chapter.

## 2.4 Nonces and the replay rules

**DEF-N-1 (nonce).** There are three nonces, each 12 octets:

```
nonce = B            the battery device's, of a data message (REQ-N-15)
nonce = N            the wired device's, of a fetched-data message (REQ-N-16)
nonce = H            the battery device's, of the ACK without a download (REQ-N-17)
```

It is not the deterministic construction of SP 800-38D §8.2.1: there is no fixed field. It is
the RBG-based construction of §8.2.2 named in §2.3 (REQ-C-5), with a random field of 96 bits and
no free field. The same 12 octets are the nonce of a data message under `K_BW` and of its ACK
under `K_WB` (REQ-N-10); the same 12 octets are the nonce of a fetched-data message under `K_WB`
and of its last ACK under `K_BW` (REQ-N-11). In each case the two messages are sealed under
different keys, so this is not a nonce reuse (REQ-C-6). "Nonce" always means this 12-octet
value; the word "IV" is not used in this spec. A code of the broadcast or of the nonce message
is a CMAC, not an AEAD invocation, and uses no nonce.

**REQ-N-1 (who chooses).** The battery device chooses `B` (REQ-N-15) and the wired device chooses
`W` (REQ-N-14) and `N` (REQ-N-16); each and no other device. Nothing on the air is a nonce: the
nonce message carries `W`, the data message carries its own `B`, the fetched data carries its own
`N`. A device MUST NOT seal a message under a nonce taken from a message it received, from a
counter or from storage (REQ-N-8).

**REQ-N-5 (battery accepts an ACK).** The battery device keeps no ACK window and persists nothing
for an ACK. An ACK is accepted only if it verifies under `K_WB` with the `B` of the data message of
this exchange (REQ-N-10), with the `W` of the exchange, the hash of the payload submitted and the
message number in its AAD (REQ-M-33, REQ-M-34); otherwise the outcome is `BAD_TAG` and no state
changes. The monotonicity of ACKs per wired device is that of the challenge `W`: a wired device
issues one `W` per exchange and uses it once (REQ-N-6, REQ-N-13), and the ACK must be sealed with
the `B` the battery device chose for its data message; an ACK of an earlier exchange carries another
`W` and is sealed under another `B`, and is refused.

**REQ-N-6 (wired accepts a data message).** The wired device accepts a data message only if a
challenge `W` is outstanding in this exchange and has not been used, **and** the tag verifies
with that `W` in the associated data (REQ-M-19, REQ-M-21). A data message — accepted or refused
— uses up the outstanding `W`: a second data message in the same exchange MUST be refused, with
the refusal byte `3` (no open random value, §3.8), and a data message with no `W` outstanding
MUST be refused with the refusal byte `3`. One message per issued `W` **per key**: the data
message under `K_BW` and, if the message is accepted, the one ACK under `K_WB` (REQ-N-10,
REQ-N-11).

**REQ-N-7 (when the nonce message is issued).** The first read of an exchange (message 2: a read on
BLE, the request `0x01` on 802.15.4) issues the nonce message: the wired device draws `W` and sends
the 21-octet message of DEF-M-2. A read after the nonce message of the exchange has been issued MUST
NOT issue a second one: it is refused with `NOT_NOW` (REQ-BC-7), the outstanding `W` is unchanged
and no state changes (REQ-N-13). A read in an exchange whose nonce message was issued and whose `W`
was used up (the data message arrived) is the read for the fetched data (REQ-M-55): it is answered
with the fetched data or the "not ready" (§3.6).

**REQ-N-8 (no other source).** A battery device MUST NOT seal a data message under a nonce other
than the `B` of REQ-N-15 — a fresh random draw for every message; a value of a message, a
counted-up value, a time-based value and a value chosen by the application are forbidden — and a
wired device MUST NOT seal a fetched-data message under a nonce other than the `N` of REQ-N-16.
A wired device MUST NOT send a value for the battery device to
use as its nonce (REQ-N-1).

**REQ-N-10 (the ACK nonce is the data nonce).** The `B` of a data message is transmitted in the
message itself (octets 6–17, DEF-M-4) because the ACK must be sealed with it: the ACK of a data
message MUST be sealed under `K_WB` with the 12 octets `B` of that data message and with no
other. The wired device keeps no nonce and no counter of its own for the ACK and does not draw
one. The battery device verifies the ACK with the `B` it used for its data message (REQ-M-34).

**REQ-N-11 (why one nonce value serves the data and its ACK — normative rationale).** REQ-C-6
requires a `(key, nonce)` pair to be used for exactly one message, and the pair is a pair of a
*key* and a nonce, not of a nonce alone. REQ-N-10 is safe for a battery device `b` because:

(a) `K_WB ≠ K_BW`: the two keys are the first 16 octets of HKDF-SHA-256 expand blocks with
different info strings, `"NTL-v1 B-to-W"` and `"NTL-v1 W-to-B"` (REQ-C-3); the two are both 16
octets. A data nonce and an ACK nonce of the same 12 octets are therefore invocations under two
distinct keys (REQ-C-6);

(b) the battery device draws a fresh `B` for every data message, whatever became of the previous
one (REQ-N-15); a value therefore never returns except by chance, with the birthday bound of
REQ-C-5; and the same proof holds for `N` under `K_WB`/`K_BW` (REQ-N-16);

(c) the wired device sends exactly one ACK per accepted data message and does not retransmit it
(REQ-M-35); the ACK depends on nothing but the validation of REQ-M-21, the `B` of the message,
the `W`, the hash of the payload and the message number;

(d) the battery accepts one ACK per exchange, only in `WAIT_ACK`, and only for the data message
it sent in that exchange (REQ-N-5, REQ-M-34, REQ-M-37).

So each `(K_WB, B)` pair is used for one ACK, and each `(K_BW, B)` pair for one data ciphertext.
**Retransmission:** the wired device MUST NOT retransmit an ACK (REQ-M-35); the message is not
acknowledged at the link layer (REQ-BC-5), and a loss is seen by the battery as an ACK timeout
(REQ-S-9, REQ-S-4). Were an identical retransmission to occur, it would put the same plaintext
under the same `(K_WB, B)` and reproduce the identical 18 octets; it reveals nothing that the
first message does not. A link-layer repetition of the data message on 802.15.4 (REQ-I-15)
repeats the same frame, with the same `B` and the same octets, and is not a second message.

The same argument covers the fetch: one fetched-data message per exchange (REQ-B-11), one `N` per
fetched-data message, "not ready" included (REQ-N-16), and one last ACK per accepted fetched-data
message (REQ-M-61).

**REQ-N-17 (the nonce of the ACK without a download).** The battery device MUST draw a new random
`H` of 12 octets for every message of DEF-M-10 and send it in the message. It MUST NOT use the
`B` of its data message: `(K_BW, B)` has sealed that data message already, and a second message
under it breaks REQ-C-6. There is no `N` to use, because nothing was fetched.

**REQ-N-12 (no requester in the wired device's record).** The nonce message carries no battery ID
(it is issued to whoever reads, REQ-N-7), the battery ID of the exchange is taken from the data
message (REQ-M-21 step 2), and the wired device's exchange record holds no requester (REQ-S-2).

**REQ-N-13 (one nonce message per exchange).** A wired device MUST issue at most
`MAX_NONCE_ISSUES_PER_EXCHANGE` (1) nonce message in one exchange (REQ-K-1, REQ-K-9). After the
nonce message of an exchange has been issued, a read that would ask for another MUST be refused with
`NOT_NOW` (REQ-BC-7), MUST issue no nonce message and MUST leave the outstanding `W` and the state
unchanged. One `W` per exchange is also what makes the challenge a value the wired device uses once
(REQ-N-6). A conforming battery device reads for the nonce message once per exchange. The exchange
is the unit on both bindings (`ieee802154.md` §9.5).

**REQ-N-14 (the challenge `W` of a nonce message).** For every nonce message the wired device
MUST draw `W`, 8 octets, from the cryptographic random generator (REQ-C-12); it MUST NOT reuse a
`W` and MUST NOT send a message without a `W` it has drawn. A generator failure, an all-zero
value and a partly filled buffer are failures (REQ-C-12): no nonce message is sent, the read is
refused `NOT_NOW` (REQ-BC-7), no `W` becomes outstanding and the state does not change
(`state.md` §6.1). A `W` is held in RAM only: nothing of it is stored, and it is valid only in
the exchange of its message. It is used once (REQ-N-6).

**REQ-N-15 (the nonce `B` of the battery device).** **Before every data message** the battery device
MUST draw `B`, 12 octets, from the cryptographic random generator (REQ-C-12): a new draw for every
message, never counted up, never kept for the next message and never reused. The value never returns
except by chance, and a retry of a submission (REQ-S-6) seals a new data message and therefore draws
a new `B`. A link-layer repetition of the same data message (REQ-I-15) uses the same octets and does
not draw a new `B`. A generator failure or an all-zero value at the draw is a failure (REQ-C-12): no
data message is sent, the outcome is `PROTOCOL`, and no `B` is held. Nothing of `B` is stored: a
restart draws a new value (SEC-13).

**REQ-N-16 (the nonce `N` of the wired device).** **Before every fetched-data message** — a "not
ready" included, because a "not ready" is a fetched-data message of length 0 (REQ-M-54) — the
wired device MUST draw `N`, 12 octets, from the cryptographic random generator (REQ-C-12): a new
draw for every message. A generator failure or an all-zero value at the draw is a failure
(REQ-C-12): no fetched-data message is sent, the read is refused `NOT_NOW` (REQ-BC-7), the state
does not change (`state.md` §6.1). Nothing of `N` is stored.

**Relation to RFC 8613 §5.2, RFC 9175 §2.2 and NIST SP 800-38D §8.2.2 (informative).** RFC 8613
§5.2 forms the AEAD nonce of an OSCORE message from a Partial IV, the Sender ID of the endpoint
that generated it and a Common IV, and, "if the Partial IV is not present in a response, the
nonce from the request is used"; NTL seals a data message under the `B` of the battery device
alone and its ACK under the same 12 octets (REQ-N-10, REQ-N-15). RFC 9175 §2.2 defines the CoAP
Echo option: its value "is a challenge from the server to the client included in a CoAP response
and echoed back to the server in one or more CoAP requests"; NTL's `W` is a challenge of the
wired device that the battery device returns not as a field of its own but inside the associated
data of its data message (REQ-M-19), 8 octets long (DEF-N-2). RFC 9175 §5 states that a single
active value with 64 (pseudo)random bits gives the theoretical security level of a 64-bit MAC;
NTL's `W` is a random value with no counter and no stored state (REQ-N-14). NIST SP 800-38D
§8.2.2 allows, as the random field of an IV, either an output string of an RBG or the result of
applying the incrementing function to the random field of the preceding IV for the given key,
and recommends the free field to be empty; the 96-bit IV of §2.4 is that construction: a direct
random string (REQ-N-15, REQ-N-16), with the limit of §8.3 (REQ-C-5).

## 2.5 Authenticated envelope and associated data

**REQ-C-7 (envelope).** A message of type `t` from sender `s` is sealed with AES-128-GCM under
the key of its sender, the 12-octet nonce of its message and the associated data of this specification:

```
data (4)         key K_BW   nonce B   AAD = 0x01 || u32le(batteryId) || registry version(2)
                                                || u32be(wiredId) || W || length(2)          21 octets
ACK (5)          key K_WB   nonce B   AAD = 0x02 || u32le(wiredId) || W || SHA-256(data)
                                                || message number(2)                        47 octets
fetched data (7) key K_WB   nonce N   AAD = 0x03 || u32le(wiredId) || u32le(batteryId) || B
                                                || message number(2) || length(2)           25 octets
ACK (8)          key K_BW   nonce N   AAD = 0x05 || u32le(batteryId) || B
                                                || SHA-256(fetched data)                   49 octets
ACK (9)          key K_BW   nonce H   AAD = 0x06 || u32le(batteryId) || B
                                                || message number(2)                       19 octets
```

"data" in the ACK's AAD is the pushed payload; "fetched data" in the last ACK's AAD is the
fetched payload (REQ-M-33, REQ-M-60); ACK (9) is the ACK without a download (DEF-M-10). The ACKs have an empty plaintext: the tag alone is
their ciphertext, 16 octets. Every 2-octet field of an AAD is little-endian (REQ-B-1);
`wiredId` is big-endian in the data AAD (`u32be`) and little-endian in the AADs of the fetched
data and of the two ACKs (`u32le`), exactly as the table says. The type octets are `0x01`,
`0x02`, `0x03`, `0x05` and `0x06`; `0x04` is the first octet of the code input of the nonce message
(REQ-M-41), which is a CMAC and not an AEAD invocation.

**REQ-C-8 (which key, which type).** The receiver MUST look the sender up in the registry, derive
`K_BW` (the battery's key) and `K_WB` (the wired device's key) from the pair's `Z`
(REQ-C-2, REQ-C-3), and verify the tag under the key of the type it expects: a data message, a
last ACK and an ACK without a download under `K_BW`; an ACK and a fetched-data message under `K_WB`. An unknown sender gives
no key: the message is refused before any cryptographic step (REQ-M-21 step 2). The type octet
and the device IDs are authenticated through the AAD; the AAD also binds the message to its
exchange: the `W` in the data and the ACK, the `B` in the fetched data, the last ACK and the ACK without a download. A message
of one type cannot pass as a message of another (REQ-M-40).

**REQ-C-9 (verification).** The receiver MUST verify the tag before acting on any octet of the
message: before accepting the data (REQ-M-21), before swapping in the payload of a fetched-data
message (REQ-M-55), before accepting an ACK (REQ-M-34), a last ACK (REQ-M-60) or an ACK without a download (REQ-M-66). A tag failure
MUST produce the outcome `BAD_TAG`, no plaintext output and no state change other than the
invalidation the rules require (a data message uses up the outstanding `W`, REQ-N-6). An
implementation MUST NOT compare tags in a way that leaks timing beyond the AEAD API it uses, and
MUST NOT use a truncated tag.

**REQ-C-10 (the hash of the ACK).** The ACK's AAD contains `SHA-256(payload)` (REQ-M-33): the
hash covers the payload octets exactly as submitted, in order, with no header, no padding and no
length prefix. The empty payload hashes to `e3b0c442…b855`. The last ACK's AAD contains
`SHA-256(fetched data)` over the fetched payload (REQ-M-60), by the same rule.

## 2.6 The registry change signature

**REQ-C-13 (the platform's signature).** The platform signs a registry change (DEF-R-5, §4.6)
with ECDSA on P-256 and SHA-256 (FIPS 186-4). The signature is transmitted as 64 octets:
`r || s`, each 32 octets, big-endian and left-padded with zeros (`r`, `s` the integers of the
signature). The signed input is

```
sigInput = "NTL-v1 registry" || u16le(fromVersion) || u16le(toVersion) || u16le(count k)
           || entry(1) || ... || entry(k)
```

where the label is 15 octets of ASCII (`4E 54 4C 2D 76 31 20 72 65 67 69 73 74 72 79`), with no
terminator, and `change` is the change of DEF-R-5: the count `k` of offset 4 followed by the `k`
entries of offset 6 (each `u8(operation) || body`, 55 or 71 octets, 5 for a remove) — the whole
change, not its entries alone. A change of one entry gives a signed input of 76 octets when it
adds a battery device, 92 when it adds a wired device and 26 for a remove (15 + 2 + 2 + 2 + 55,
15 + 2 + 2 + 2 + 71, 15 + 2 + 2 + 2 + 5); a change of `k` entries is `15 + 2 + 2 + 2 + S` octets
(`S` the sum of the entry lengths, DEF-R-5). The
battery device and the wired device
MUST verify a signature before they change a registry entry (§4.6, REQ-R-16), with the platform's
public key installed at the set-up (REQ-R-14). A signature that does not verify is a failed
change: the device applies nothing of it and stops (REQ-R-17). The label, the two versions and
the count are
part of the signed input so that the signature of one step cannot be used for another; the variant
`reg_no_step` of the formal model (the signature without the step) was falsified with a machine-found trace.

## 2.7 Test values

The vectors of this chapter are the keys and the messages of `conformance.md` §2.1: the shared
secret `Z`, `PRK` and the two keys `K_BW` and `K_WB` of the demo pair 101 / 202, and the messages
V1 to V7 (the broadcast, the nonce message, the data message, the ACK, the fetched data, the
last ACK, and the signed changes with the registries of V6 and V7). They are the output of
`spec/scripts/ntl_vectors.py`, which builds every field from
the octets of this chapter and is independent of any NTL code. No vector of this chapter depends
on the binding: they are the same octets on both. The values are test credentials and MUST NOT
be provisioned in a deployment (SEC-14).
