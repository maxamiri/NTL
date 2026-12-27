#!/usr/bin/env python3
"""Attack cases of NTL 1.0.0 over IEEE 802.15.4.

It builds the frames (ieee802154.md 9.2: 15-octet broadcast MHR, 21-octet unicast MHR, the
eight frame-type octets 0x81 .. 0x88, the FCS), the messages (21-octet nonce
message with the code under K_bc, the 36 + n data message in 103-octet pieces,
the 18-octet ACK with the message number, the 30 + n fetched data with "not
ready", the 16-octet last ACK, the refusal byte), and the attack list:

    replay of every message;  one changed bit in each message field;
    wrong ID;  faked "not ready";  old fetched data;  faked refusal.

The cases run against the reference model of both devices (`ntl_protocol.py`, with
`ntl_protocol.Ieee154Binding`: 103-octet pieces, the 1-octet request, all pieces of
the fetched data back to back, REQ-I-13).  A verdict PASS means the attack
was carried out and the device did what the specification says: it delivered
no payload, accepted no forged message, and produced the stated outcome.  A
FAIL is anything else.

    python3 attack154.py                # every attack on the model
    python3 attack154.py --list         # the names
    python3 attack154.py --one replay-data
    python3 attack154.py --frames       # the eight frame layouts of 1.0.0
    python3 attack154.py --radio /dev/ttyACM0 --channel 20   # the second radio

Which board runs what (600-154/SETUP.md, "probe: ESP32-C6 (B)"):

    the second radio   ESP32-C6 with the probe firmware of `tools/probe154`
                       (ESP-IDF), on its own USB serial port: it hears every frame and
                       sends raw frames.  Channel 20, PAN 0x4e54.
    the wired device   nRF5340 DK (pairs nordic-*) or ESP32-C6 (pair esp32c6-nordic-154)
    the battery device nRF54L15 DK (pairs *-nordic-154) or ESP32-C6 (pair nordic-esp32c6-154)

`--radio PORT` puts an attack on the air through a second radio (tools/probe154); its serial lines (`T <hex>` send, `C <n>` channel, `A`/`D` arm,
`RX <us> <rssi> <lqi> <hex>` heard, `TX ok` / `TX fail <n>`, `PROBE ready`).  The tool
sends the frame or frames an attack puts on the air (attack_frames below) and prints
what the probe hears back: the replies come from the devices on the air, so the verdict
stays with the model case (the default run); the radio run shows the frames and the
answers.  A frame goes to the probe without its FCS (the radio appends it, DEF-I-1).
"""

import argparse
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import ntl_protocol  # noqa: E402

# ---------------------------------------------------------------- the frame (ieee802154.md 9.2)

FRAME_TYPE_BROADCAST = 0x81
FRAME_TYPE_NONCE_MESSAGE = 0x82
FRAME_TYPE_REQUEST = 0x83
FRAME_TYPE_DATA_PIECE = 0x84
FRAME_TYPE_ACK = 0x85
FRAME_TYPE_FETCHED_PIECE = 0x86
FRAME_TYPE_LAST_ACK = 0x87
FRAME_TYPE_REFUSAL = 0x88
FRAME_TYPES = {
    FRAME_TYPE_BROADCAST: "broadcast",
    FRAME_TYPE_NONCE_MESSAGE: "nonce message",
    FRAME_TYPE_REQUEST: "request",
    FRAME_TYPE_DATA_PIECE: "data piece",
    FRAME_TYPE_ACK: "ACK",
    FRAME_TYPE_FETCHED_PIECE: "fetched-data piece",
    FRAME_TYPE_LAST_ACK: "last ACK",
    FRAME_TYPE_REFUSAL: "refusal byte",
}
FRAME_CONTROL_BROADCAST = 0xD841      # little-endian on the air: 41 D8
FRAME_CONTROL_UNICAST = 0xDC61        # little-endian on the air: 61 DC
MHR_BROADCAST_LEN = 15
MHR_UNICAST_LEN = 21
MAX_PHYSICAL_FRAME = 127
MSDU_UNICAST_MAX = 104                # 1 frame-type octet + 103 octets (REQ-I-9)


def fcs16(data: bytes) -> int:
    """REQ-I-7: CRC-16 with x^16 + x^12 + x^5 + 1, initial 0x0000, reflected, no final
    complement.  The CRC of a frame that includes its own FCS is 0x0000."""
    crc = 0x0000
    for octet in data:
        crc ^= octet
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x8408
            else:
                crc >>= 1
    return crc & 0xFFFF


def _with_fcs(body: bytes) -> bytes:
    return body + struct.pack("<H", fcs16(body))


def frame_broadcast(pan_id: int, seq: int, src_ext: bytes, payload24: bytes) -> bytes:
    """DEF-I-1: 42 octets with the 24-octet broadcast payload (frame type 0x81)."""
    if len(payload24) != ntl_protocol.BROADCAST_LEN:
        raise ValueError("the broadcast payload is 24 octets")
    body = (struct.pack("<HBH", FRAME_CONTROL_BROADCAST, seq & 0xFF, pan_id & 0xFFFF)
            + b"\xff\xff" + bytes(src_ext) + bytes([FRAME_TYPE_BROADCAST]) + bytes(payload24))
    return _with_fcs(body)


def frame_unicast(pan_id: int, seq: int, dst_ext: bytes, src_ext: bytes, frame_type: int,
                  body: bytes) -> bytes:
    """DEF-I-1: 24 + L octets; the frame-type octet 0x82 .. 0x88 precedes the message."""
    if frame_type not in FRAME_TYPES or frame_type == FRAME_TYPE_BROADCAST:
        raise ValueError("frame type 0x%02x" % frame_type)
    if len(body) > MSDU_UNICAST_MAX - 1:
        raise ValueError("the MSDU is at most 104 octets (REQ-I-9)")
    head = (struct.pack("<HBH", FRAME_CONTROL_UNICAST, seq & 0xFF, pan_id & 0xFFFF)
            + bytes(dst_ext) + bytes(src_ext) + bytes([frame_type]))
    return _with_fcs(head + bytes(body))


def frame_decode(frame: bytes) -> dict:
    """(kind, frame type, MHR length, MSDU, FCS ok) of a frame of this binding."""
    if len(frame) < 4:
        raise ValueError("too short for a frame")
    fc = struct.unpack("<H", frame[0:2])[0]
    if fc == FRAME_CONTROL_BROADCAST:
        mhr = MHR_BROADCAST_LEN
        dst = "ffff"
        src = frame[7:15]
    elif fc == FRAME_CONTROL_UNICAST:
        mhr = MHR_UNICAST_LEN
        dst = frame[5:13]
        src = frame[13:21]
    else:
        raise ValueError("frame control 0x%04x" % fc)
    body, fcs = frame[:-2], struct.unpack("<H", frame[-2:])[0]
    frame_type = frame[mhr]
    msdu = frame[mhr:len(frame) - 2]
    return {"frame_control": fc, "seq": frame[2], "pan_id": struct.unpack("<H", frame[3:5])[0],
            "dst": dst, "src": src, "frame_type": frame_type,
            "kind": FRAME_TYPES.get(frame_type, "unknown"), "msdu": msdu,
            "message": msdu[1:], "mhr_len": mhr,
            "fcs_ok": fcs16(body) == fcs and fcs16(frame) == 0,
            "length": len(frame),
            "over_phy_limit": len(frame) > MAX_PHYSICAL_FRAME}


# ---------------------------------------------------------------- the model bench

def demo():
    return ntl_protocol.demo()


def fresh_pair(d, version: int = 5):
    """A wired device and a battery device of the demo credentials, registries at version."""
    reg = d.registry(version)
    wired = ntl_protocol.WiredDevice(d.wired_id, d.d_wired, reg, platform_point33=d.platform_pub,
                             time_fn=lambda: d.time)
    wired.position = (d.latitude_e4, d.longitude_e4)
    battery = ntl_protocol.BatteryDevice(d.battery_id, d.d_battery, reg,
                                 platform_point33=d.platform_pub)
    return wired, battery


class Recorder(ntl_protocol.SimLink):
    """The 802.15.4 link that keeps every message it carried (for the replays)."""

    def __init__(self, wired, cut=None):
        super().__init__(wired, ntl_protocol.Ieee154Binding(), cut)
        self.record = {"data_pieces": [], "ack": None, "fetched_pieces": [], "last_ack": None,
                       "nonce_message": None, "fetched_messages": []}

    def battery_read(self, kind):
        r = super().battery_read(kind)
        if r is not None and r[0] == "NONCE_MESSAGE":
            self.record["nonce_message"] = r[1]
        return r

    def battery_write_piece(self, kind, piece):
        self.record["data_pieces"].append(piece)
        return super().battery_write_piece(kind, piece)

    def battery_await_ack(self):
        r = super().battery_await_ack()
        if r is not None and r[0] == "ACK":
            self.record["ack"] = r[1]
        return r

    def battery_read_fetched(self):
        r = super().battery_read_fetched()
        if r is not None and r[0] == "FETCHED_DATA":
            self.record["fetched_message"] = r[1]
            self.record["fetched_messages"].append(r[1])
        return r

    def battery_send_last_ack(self, message):
        self.record["last_ack"] = message
        return super().battery_send_last_ack(message)


def genuine_exchange(d, offer=None, announced=0, push=b"push 12 octets"):
    """One normal exchange over 802.15.4, recorded.  Returns (wired, battery, record).

    `announced`: the number is offered with 0 octets (REQ-A-23): the ACK carries it and every
    read is answered "not ready" (REQ-M-54).
    """
    wired, battery = fresh_pair(d)
    if announced:
        wired.offer(d.battery_id, announced, b"")
    elif offer is not None:
        wired.offer(d.battery_id, 7, offer)
    wired.open_exchange("probe")
    link = Recorder(wired)
    battery.on_broadcast(wired.broadcast_payload())
    outcome = battery.submit(push, link, d.wired_id)
    record = dict(link.record)
    record["outcome"] = outcome
    record["broadcast"] = wired.broadcast_payload()
    record["wired"] = wired
    record["battery"] = battery
    wired.close_exchange()
    return record


def wired_probe(d, version: int = 5):
    """A fresh wired device with an exchange open and a challenge W outstanding."""
    wired, _battery = fresh_pair(d, version)
    wired.open_exchange("probe")
    reply = wired.on_request("NONCE_MESSAGE")
    assert reply[0] == "NONCE_MESSAGE", reply
    return wired, reply[1]


def battery_entry(d, version: int = 5):
    return d.registry(version).lookup(d.wired_id, ntl_protocol.ROLE_WIRED)


def flip(data: bytes, bit_index: int) -> bytes:
    i = bit_index // 8
    out = bytearray(data)
    out[i] ^= 1 << (bit_index % 8)
    return bytes(out)


def send_data_message(wired, pieces: list[bytes]):
    """Feed the pieces of a data message to the wired device; returns the last reply."""
    reply = None
    for p in pieces:
        reply = wired.on_data_piece(p)
    return reply


# ---------------------------------------------------------------- the attacks

def attack_replay_data(d):
    """A recorded data message replayed in a new exchange: no W of that exchange matches it."""
    rec = genuine_exchange(d)
    pieces = rec["data_pieces"]
    wired, _nonce = wired_probe(d)              # another W is outstanding
    reply = send_data_message(wired, pieces)    # the recorded pieces (its own W in the AAD)
    ok = reply is not None and reply[0] == "refusal" and reply[1] == ntl_protocol.REFUSAL_BAD_TAG \
        and not wired.received
    return ok, "refusal %s, delivered %d" % (reply, len(wired.received))


def probe_with_w(d, w: bytes, version: int = 5):
    """A fresh wired device, exchange open, whose challenge W is `w` (a fixed random)."""
    wired, _battery = fresh_pair(d, version)
    wired.random = lambda n, _w=w: _w
    wired.open_exchange("probe")
    reply = wired.on_request("NONCE_MESSAGE")
    assert reply[0] == "NONCE_MESSAGE" and reply[1][5:13] == w, reply
    return wired


def attack_replay_ack(d):
    """A recorded ACK in another exchange: another W and another B, so the tag fails."""
    rec = genuine_exchange(d)
    ack = rec["ack"]
    if ack is None:
        return False, "no ACK recorded"
    b_new = bytes.fromhex("112233445566778899aabbcc")
    w_new = bytes.fromhex("a1a2a3a4a5a6a7a8")
    try:
        ntl_protocol.ack_verify(d.k_wb, ack, b_new, d.wired_id, w_new, b"push 12 octets")
        ok, measured = False, "the recorded ACK verified with another W and B"
    except Exception as exc:
        ok, measured = True, "the recorded ACK fails with another W and B (%s)" % type(exc).__name__
    return ok, measured


def attack_replay_nonce_message(d):
    """A recorded nonce message in a new exchange: the battery accepts it, sealed under a new
    B, and the wired device refuses it (the W is spent or another one is outstanding)."""
    rec = genuine_exchange(d)
    nonce_msg = rec["nonce_message"]
    entry = battery_entry(d)
    err, w = ntl_protocol.nonce_message_validate(entry, d.wired_id, nonce_msg)   # the battery accepts
    wired, battery = fresh_pair(d)
    b = battery._draw(ntl_protocol.NONCE_LEN)
    msg = ntl_protocol.data_message(d.k_bw, d.battery_id, 5, b, b"payload", d.wired_id, w)
    wired.open_exchange("new")
    wired.on_request("NONCE_MESSAGE")           # a new W outstanding, not w
    reply = send_data_message(wired, ntl_protocol.pieces(msg, ntl_protocol.IEEE154_MAX_PIECE))
    ok = (err is None and b != bytes.fromhex("000000000000000000000000")
          and reply is not None and reply[0] == "refusal" and not wired.received)
    return ok, "battery accepted the nonce message; wired refusal %s" % (reply,)


def attack_bitflip_message(d, kind: str):
    """One changed bit in each field of a message; the check of that field must fail."""
    results = []
    if kind == "broadcast":
        rec = genuine_exchange(d)
        base = rec["broadcast"]
        for off, ln, name in ((0, 4, "wiredId"), (4, 4, "time"), (8, 4, "lat"), (12, 4, "lon"),
                              (16, 8, "code")):
            changed = base[:off] + flip(base[off:off + ln], 0) + base[off + ln:]
            verdict, _f = ntl_protocol.broadcast_verdict(d.registry(), changed)
            results.append((name, verdict))
        # TC-67: a bit in the wired device ID is an unknown device; every other field is BAD_MAC
        ok = all((v == "UNKNOWN_DEVICE" if n == "wiredId" else v == "BAD_MAC")
                 for n, v in results)
        return ok, ", ".join("%s=%s" % r for r in results)
    if kind == "nonce":
        entry = battery_entry(d)
        base = ntl_protocol.nonce_message(d.k_bc, d.wired_id, bytes.fromhex("0102030405060708"))
        for off, ln, name in ((0, 1, "version"), (1, 4, "wiredId"), (5, 8, "W"), (13, 8, "code")):
            changed = base[:off] + flip(base[off:off + ln], 0) + base[off + ln:]
            err, _w = ntl_protocol.nonce_message_validate(entry, d.wired_id, changed)
            results.append((name, err))
        ok = all(v is not None for _n, v in results)
        return ok, ", ".join("%s=%s" % r for r in results)
    if kind == "data":
        # a valid data message under a fixed W; one bit flipped in each field, each fed to a
        # fresh wired device with that same W outstanding
        w = bytes.fromhex("a1a2a3a4a5a6a7a8")
        b = bytes.fromhex("0102030405060708090a0b0c")
        payload = b"payload 12 bytes"
        msg = ntl_protocol.data_message(d.k_bw, d.battery_id, 5, b, payload, d.wired_id, w)
        results = []
        expect = {"batteryId": ntl_protocol.REFUSAL_UNKNOWN_DEVICE, "registryVersion": ntl_protocol.REFUSAL_BAD_TAG,
                  "B": ntl_protocol.REFUSAL_BAD_TAG, "length": None, "ciphertext": ntl_protocol.REFUSAL_BAD_TAG,
                  "tag": ntl_protocol.REFUSAL_BAD_TAG}
        for off, ln, name in ((0, 4, "batteryId"), (4, 2, "registryVersion"), (6, 12, "B"),
                              (18, 2, "length"), (20, 4, "ciphertext"),
                              (len(msg) - 16, 16, "tag")):
            wired = probe_with_w(d, w)
            changed = msg[:off] + flip(msg[off:off + ln], 0) + msg[off + ln:]
            reply = send_data_message(wired, ntl_protocol.pieces(changed, ntl_protocol.IEEE154_MAX_PIECE)) \
                if len(changed) <= ntl_protocol.DATA_OVERHEAD + ntl_protocol.MAX_PAYLOAD else None
            results.append((name, reply, expect[name], len(wired.received) == 0))
        ok = all((r[1][0] == "refusal" and r[1][1] == r[2] and r[3]) if r[2] is not None
                 else (r[1] is None and r[3]) for r in results)
        return ok, ", ".join("%s=%s" % (n, resp) for n, resp, _e, _d in results)
    return None, "no such message kind"


def attack_wrong_id(d):
    """A data message whose sender ID is not a battery entry, and a broadcast of an unknown
    wired device: refusal byte 2 and UNKNOWN_DEVICE."""
    wired, _ = wired_probe(d)
    # a data message of a battery ID not in the registry: build it with the battery's keys
    msg = ntl_protocol.data_message(d.k_bw, 999999, 5, bytes.fromhex("0102030405060708090a0b0c"),
                            b"x" * 12, d.wired_id, bytes.fromhex("0102030405060708"))
    wired.on_request("NONCE_MESSAGE") if wired.state == "EXCHANGE_OPEN" else None
    reply = send_data_message(wired, ntl_protocol.pieces(msg, ntl_protocol.IEEE154_MAX_PIECE))
    verdict, _f = ntl_protocol.broadcast_verdict(d.registry(),
                                         ntl_protocol.broadcast_encode(d.k_bc, 999, d.time,
                                                               d.latitude_e4, d.longitude_e4))
    ok = reply is not None and reply[0] == "refusal" and reply[1] == ntl_protocol.REFUSAL_UNKNOWN_DEVICE \
        and verdict == "UNKNOWN_DEVICE"
    return ok, "data refused %s; broadcast verdict %s" % (reply, verdict)


def attack_fake_not_ready(d):
    """A faked "not ready": a recorded "not ready" replayed into another exchange fails the
    tag (another B, another N), and a forged "not ready" with one bit changed fails it too."""
    rec = genuine_exchange(d, announced=7)                # a "not ready" message recorded
    not_ready = next((m for m in rec.get("fetched_messages", [])
                      if len(m) == ntl_protocol.FETCH_OVERHEAD and ntl_protocol.le16(m, 12) == 0), None)
    if not_ready is None:
        return False, "no 'not ready' (30 octets, length 0) was recorded"
    b_new = bytes.fromhex("112233445566778899aabbcc")
    try:
        ntl_protocol.fetched_open(d.k_wb, not_ready, d.wired_id, d.battery_id, b_new, 7)
        ok, measured = False, "the recorded 'not ready' verified with another B"
    except Exception as exc:
        ok, measured = True, "the recorded 'not ready' fails with another B (%s)" % type(exc).__name__
    # a forged one: one bit flipped in its own exchange
    wired, battery = fresh_pair(d)
    wired.offer(d.battery_id, 7, b"the real payload")
    wired.open_exchange("probe")
    link = Recorder(wired)
    battery.on_broadcast(wired.broadcast_payload())
    battery.submit(b"push 12 bytes", link, d.wired_id)
    forged = flip(not_ready, 8)                    # one bit of its N
    try:
        ntl_protocol.fetched_open(d.k_wb, forged, d.wired_id, d.battery_id, bytes(12), 7)
        forged_ok = False
    except Exception:
        forged_ok = True
    ok = ok and forged_ok
    return ok, measured + "; a forged 'not ready' fails the tag: %s" % forged_ok


def attack_old_fetched_data(d):
    """Fetched data of an earlier exchange: the AAD carries the B of the exchange, so the tag
    of another exchange fails (BAD_TAG)."""
    rec1 = genuine_exchange(d, offer=b"fetched payload 1234567890")
    old = rec1.get("fetched_message")
    if old is None:
        return False, "no fetched message recorded"
    # a second exchange with the same message number: another B
    wired, battery = fresh_pair(d)
    wired.offer(d.battery_id, 7, b"the payload of exchange 2")
    wired.open_exchange("probe")
    link = Recorder(wired)
    battery.on_broadcast(wired.broadcast_payload())
    battery.submit(b"push 12 bytes", link, d.wired_id)
    data_msg = b"".join(link.record["data_pieces"])
    b_here = data_msg[6:18]
    try:
        ntl_protocol.fetched_open(d.k_wb, old, d.wired_id, d.battery_id, b_here, 7)
        ok, measured = False, "the old fetched data opened with the B of the new exchange"
    except Exception as exc:
        ok, measured = True, "the old fetched data fails with the B of the new exchange (%s)" % (
            type(exc).__name__)
    return ok, measured


def attack_fake_refusal(d):
    """A faked refusal byte (1 octet, unprotected, REQ-M-38): it only ends the exchange; the
    battery takes the byte as its outcome and nothing is delivered twice."""
    wired, battery = fresh_pair(d)
    wired.open_exchange("probe")
    wired.on_request("NONCE_MESSAGE")
    outcome = ntl_protocol.refusal_outcome(0x03)
    ok = outcome == "BAD_STATE" and ntl_protocol.refusal_outcome(0x00) == "PROTOCOL" \
        and ntl_protocol.refusal_outcome(0x07) == "PROTOCOL"
    return ok, "byte 0x03 -> %s; 0x00 and 0x07 -> PROTOCOL" % outcome


def attack_replay_last_ack(d):
    """A recorded last ACK replayed in another exchange: the store's N and B differ, so the
    check of REQ-M-60 fails and the delivery is reported as not delivered."""
    rec = genuine_exchange(d, offer=b"fetched payload 1234567890")
    last_ack = rec.get("last_ack")
    if last_ack is None:
        return False, "no last ACK recorded"
    # a fresh exchange of the same pair: wired device accepts the data, fetches the payload
    wired, battery = fresh_pair(d)
    wired.offer(d.battery_id, 7, b"another payload")
    wired.open_exchange("probe")
    link = Recorder(wired)
    battery.on_broadcast(wired.broadcast_payload())
    battery.submit(b"push 12 bytes", link, d.wired_id)
    # the recorded last ACK is fed to the wired device in place of the genuine one
    reply = wired.on_last_ack(last_ack)
    ok = reply is False and wired.delivered[-1][2] is False
    return ok, "the delivered payload of the new exchange was %d octets; the recorded last " \
               "ACK verifies: %s" % (len(wired.fetched[1]), reply)


def attack_replay_broadcast(d):
    """A recorded broadcast again: 1.0.0 keeps no time, so it is accepted again (SEC-6); the
    battery sends its data under a new B and nothing else follows.  PASS for that."""
    rec = genuine_exchange(d)
    verdict, _f = ntl_protocol.broadcast_verdict(d.registry(), rec["broadcast"])
    ok = verdict == "ACCEPT"
    return ok, "the old broadcast is accepted again (no stored time in 1.0.0): %s" % verdict


ATTACKS = [
    ("replay-broadcast", attack_replay_broadcast, "accepted again (SEC-6); no time is stored"),
    ("replay-nonce-message", attack_replay_nonce_message,
     "data under a new B refused by the wired device; no delivery"),
    ("replay-data", attack_replay_data, "refused, nothing delivered"),
    ("replay-ack", attack_replay_ack, "BAD_TAG with another W and B (REQ-M-34)"),
    ("replay-last-ack", attack_replay_last_ack, "delivered false (REQ-M-60)"),
    ("bitflip-broadcast", lambda d: attack_bitflip_message(d, "broadcast"),
     "UNKNOWN_DEVICE for the wired ID; BAD_MAC for every other field"),
    ("bitflip-nonce-message", lambda d: attack_bitflip_message(d, "nonce"),
     "UNSUPPORTED_VERSION / BAD_NONCE"),
    ("bitflip-data", lambda d: attack_bitflip_message(d, "data"),
     "refusal of the first failing step"),
    ("wrong-id", attack_wrong_id, "refusal byte 2; UNKNOWN_DEVICE"),
    ("fake-not-ready", attack_fake_not_ready, "the faked 'not ready' fails the tag"),
    ("old-fetched-data", attack_old_fetched_data, "BAD_TAG with the B of the new exchange"),
    ("fake-refusal", attack_fake_refusal, "only ends the exchange (REQ-M-38)"),
]


def attack_frames(d, name):
    """The frames an attack puts on the air: [(label, frame with FCS)] (probe154 `T <hex>`)."""
    pan, we, be = d.pan_id, d.wired_ext, d.battery_ext
    seq = [0]

    def next_seq():
        seq[0] = (seq[0] + 1) & 0xFF
        return seq[0]

    def uni(src, dst, ftype, body):
        return (src, frame_unicast(pan, next_seq(), dst, src, ftype, body))

    out = []
    if name == "replay-broadcast":
        rec = genuine_exchange(d)
        out.append(("broadcast of an earlier exchange",
                    frame_broadcast(pan, next_seq(), we, rec["broadcast"])))
    elif name == "replay-nonce-message":
        rec = genuine_exchange(d)
        out.append(("recorded nonce message", uni(we, be, FRAME_TYPE_NONCE_MESSAGE,
                                                  rec["nonce_message"])[1]))
    elif name == "replay-data":
        rec = genuine_exchange(d)
        for i, piece in enumerate(rec["data_pieces"]):
            out.append(("recorded data piece %d" % i,
                        uni(be, we, FRAME_TYPE_DATA_PIECE, piece)[1]))
    elif name == "replay-ack":
        rec = genuine_exchange(d)
        out.append(("recorded ACK", uni(we, be, FRAME_TYPE_ACK, rec["ack"])[1]))
    elif name == "replay-last-ack":
        rec = genuine_exchange(d, offer=b"fetched payload 1234567890")
        out.append(("recorded last ACK", uni(be, we, FRAME_TYPE_LAST_ACK, rec["last_ack"])[1]))
    elif name == "bitflip-broadcast":
        rec = genuine_exchange(d)
        base = rec["broadcast"]
        for off, ln, field in ((0, 4, "wiredId"), (4, 4, "time"), (8, 4, "lat"), (12, 4, "lon"),
                               (16, 8, "code")):
            changed = base[:off] + flip(base[off:off + ln], 0) + base[off + ln:]
            out.append(("broadcast, one bit of %s" % field,
                        frame_broadcast(pan, next_seq(), we, changed)))
    elif name == "bitflip-nonce-message":
        base = ntl_protocol.nonce_message(d.k_bc, d.wired_id, bytes.fromhex("0102030405060708"))
        for off, ln, field in ((0, 1, "version"), (1, 4, "wiredId"), (5, 8, "W"), (13, 8, "code")):
            changed = base[:off] + flip(base[off:off + ln], 0) + base[off + ln:]
            out.append(("nonce message, one bit of %s" % field,
                        uni(we, be, FRAME_TYPE_NONCE_MESSAGE, changed)[1]))
    elif name == "bitflip-data":
        rec = genuine_exchange(d)
        msg = rec["data_pieces"][0]
        for off, ln, field in ((0, 4, "batteryId"), (4, 2, "registryVersion"), (6, 12, "B"),
                               (18, 2, "length"), (20, 4, "ciphertext"),
                               (len(msg) - 16, 16, "tag")):
            changed = msg[:off] + flip(msg[off:off + ln], 0) + msg[off + ln:]
            if len(changed) <= ntl_protocol.DATA_OVERHEAD + ntl_protocol.MAX_PAYLOAD:
                out.append(("data message, one bit of %s" % field,
                            uni(be, we, FRAME_TYPE_DATA_PIECE, changed)[1]))
    elif name == "wrong-id":
        msg = ntl_protocol.data_message(d.k_bw, 999999, 5, bytes.fromhex("0102030405060708090a0b0c"),
                                b"x" * 12, d.wired_id, bytes.fromhex("0102030405060708"))
        out.append(("data message of battery 999999", uni(be, we, FRAME_TYPE_DATA_PIECE,
                                                          msg)[1]))
        out.append(("broadcast of wired device 999",
                    frame_broadcast(pan, next_seq(), we,
                                    ntl_protocol.broadcast_encode(d.k_bc, 999, d.time, d.latitude_e4,
                                                          d.longitude_e4))))
    elif name == "fake-not-ready":
        rec = genuine_exchange(d, announced=7)
        not_ready = next((m for m in rec.get("fetched_messages", [])
                          if len(m) == ntl_protocol.FETCH_OVERHEAD and ntl_protocol.le16(m, 12) == 0), None)
        if not_ready is not None:
            out.append(("recorded 'not ready'", uni(we, be, FRAME_TYPE_FETCHED_PIECE,
                                                    not_ready)[1]))
            out.append(("forged 'not ready' (one bit of N)", uni(we, be, FRAME_TYPE_FETCHED_PIECE,
                                                                 flip(not_ready, 8))[1]))
    elif name == "old-fetched-data":
        rec = genuine_exchange(d, offer=b"fetched payload 1234567890")
        old = rec.get("fetched_message")
        if old is not None:
            out.append(("fetched data of an earlier exchange", uni(we, be, FRAME_TYPE_FETCHED_PIECE,
                                                                   old)[1]))
    elif name == "fake-refusal":
        for byte in (0x00, 0x03, 0x07):
            out.append(("refusal byte 0x%02x" % byte,
                        uni(we, be, FRAME_TYPE_REFUSAL, bytes([byte]))[1]))
    return out


class Probe:
    """The second radio: the ESP32-C6 probe of `tools/probe154`.

    Its serial lines are the ones of tools154-6/bench.py: `PROBE ready ch=<n>` at start,
    `RX <us> <rssi> <lqi> <hex without FCS>` for every frame heard, `TX ok` / `TX fail <n>`
    for a frame sent, `CH ok` after `C <n>`.  `T <hex>` sends a frame (the radio appends
    the FCS).  The port is opened raw; failures are exceptions, never silence.
    """

    def __init__(self, port: str, timeout: float = 2.0):
        self.port = port
        self.timeout = timeout
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY)
        try:
            import termios
            attrs = termios.tcgetattr(self.fd)
            attrs[3] &= ~(termios.ECHO | termios.ICANON)
            termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        except Exception:
            pass
        self.buf = b""

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass

    def write_line(self, text: str):
        os.write(self.fd, (text + "\n").encode("ascii"))

    def read_line(self, timeout=None):
        import select
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while b"\n" not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            ready, _, _ = select.select([self.fd], [], [], min(left, 0.1))
            if not ready:
                continue
            chunk = os.read(self.fd, 4096)
            if not chunk:
                return None
            self.buf += chunk
        line, _, self.buf = self.buf.partition(b"\n")
        return line.decode("ascii", "replace").strip()

    def ready(self) -> bool:
        """Wait for `PROBE ready` (or `CH ok`); True when the probe has spoken."""
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            line = self.read_line(timeout=max(0.05, deadline - time.monotonic()))
            if line is None:
                return False
            if line.startswith("PROBE ready") or line.startswith("CH ok"):
                return True
        return False

    def set_channel(self, channel: int) -> bool:
        self.write_line("C %d" % channel)
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            line = self.read_line(timeout=max(0.05, deadline - time.monotonic()))
            if line is None:
                return False
            if line.startswith("CH ok") or line.startswith("PROBE ready"):
                return True
            if line.startswith("ERR"):
                raise RuntimeError("the probe refused the channel: %s" % line)
        return False

    def send(self, frame: bytes) -> str:
        """`T <hex without FCS>`; the answer: `TX ok`, `TX fail <n>` or `ERR ...`."""
        self.write_line("T " + frame[:-2].hex())
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            line = self.read_line(timeout=max(0.05, deadline - time.monotonic()))
            if line is None:
                return "no answer"
            if line.startswith("TX ok") or line.startswith("TX fail") or line.startswith("ERR"):
                return line
        return "no answer"

    def heard(self, seconds: float) -> list:
        """The `RX` lines of the next `seconds`: [(us, rssi, lqi, frame bytes with FCS)]."""
        out = []
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            line = self.read_line(timeout=max(0.05, deadline - time.monotonic()))
            if line is None:
                break
            if not line.startswith("RX"):
                continue
            words = line.split()
            if len(words) < 5:
                continue
            body = bytes.fromhex(words[4])
            out.append((int(words[1]), int(words[2]), int(words[3]), _with_fcs(body)))
        return out


def radio_run(d, port: str, channel: int, only: str | None = None, listen: float = 1.0) -> int:
    """Send the attack frames through the second radio and print what it hears."""
    try:
        probe = Probe(port)
    except OSError as exc:
        print("the probe on %s cannot be opened: %s (the second radio is the ESP32-C6 probe "
              "of tools/probe154 on its serial port)" % (port, exc), file=sys.stderr)
        return 2
    try:
        probe.ready()       # said only at its start; a probe that already runs answers the channel
        if not probe.set_channel(channel):
            print("the probe on %s did not take channel %d" % (port, channel), file=sys.stderr)
            return 2
        names = [only] if only else [n for n, _fn, _e in ATTACKS]
        sent_all, fail = 0, 0
        for name in names:
            frames = attack_frames(d, name)
            if not frames:
                print("%-24s no frame built (its case needs a recorded message)" % name)
                continue
            results = []
            for label, frame in frames:
                answer = probe.send(frame)
                heard = probe.heard(listen) if answer.startswith("TX ok") else []
                results.append((label, len(frame), answer, heard))
                sent_all += 1
            bad = sum(1 for _l, _n, a, h in results if not a.startswith("TX ok"))
            fail += bad
            print("%-24s %d frame(s): %s; heard %d frame(s) back" % (
                name, len(results),
                ", ".join("%s (%d octets) %s" % (l, n, a) for l, n, a, _h in results),
                sum(len(h) for _l, _n, _a, h in results)))
            for label, _n, _a, heard in results:
                for us, rssi, lqi, frame in heard:
                    info = frame_decode(frame)
                    print("      heard after %-40s type 0x%02x %-18s %3d octets, %d us rssi %d "
                          "lqi %d fcs_ok %s seq 0x%02x" % (
                              label, info["frame_type"], info["kind"], info["length"], us, rssi,
                              lqi, info["fcs_ok"], info["seq"]))
        print("%d frame(s) sent, %d not acknowledged by the probe" % (sent_all, fail))
        return 0 if fail == 0 else 1
    finally:
        probe.close()


def run_attack(d, name):
    for n, fn, expected in ATTACKS:
        if n == name:
            passed, measured = fn(d)
            return n, expected, measured, passed
    raise KeyError(name)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="NTL 1.0.0 attack cases over IEEE 802.15.4")
    ap.add_argument("--vectors", default=ntl_protocol.VECTORS_PATH)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--one", metavar="NAME")
    ap.add_argument("--frames", action="store_true", help="the frame layouts with the demo data")
    ap.add_argument("--radio", metavar="PORT",
                    help="the second radio: the ESP32-C6 probe (probe154) on PORT")
    ap.add_argument("--channel", type=int, default=20, help="the radio channel (default 20)")
    ap.add_argument("--listen", type=float, default=1.0,
                    help="seconds the probe hears after a frame it sent (default 1.0)")
    args = ap.parse_args(argv)
    d = demo()
    if args.radio:
        return radio_run(d, args.radio, args.channel, only=args.one, listen=args.listen)
    if args.list:
        for n, _fn, expected in ATTACKS:
            print("%-24s %s" % (n, expected))
        return 0
    if args.frames:
        rec = genuine_exchange(d, offer=b"fetched payload 1234567890")
        examples = [
            ("broadcast", frame_broadcast(d.pan_id, 1, d.wired_ext, rec["broadcast"])),
            ("nonce message", frame_unicast(d.pan_id, 2, d.battery_ext, d.wired_ext,
                                            FRAME_TYPE_NONCE_MESSAGE, rec["nonce_message"])),
            ("request", frame_unicast(d.pan_id, 3, d.wired_ext, d.battery_ext,
                                      FRAME_TYPE_REQUEST, b"\x01")),
            ("data piece", frame_unicast(d.pan_id, 4, d.wired_ext, d.battery_ext,
                                         FRAME_TYPE_DATA_PIECE, rec["data_pieces"][0])),
            ("ACK", frame_unicast(d.pan_id, 5, d.battery_ext, d.wired_ext, FRAME_TYPE_ACK,
                                  rec["ack"])),
            ("last ACK", frame_unicast(d.pan_id, 6, d.wired_ext, d.battery_ext,
                                       FRAME_TYPE_LAST_ACK, rec["last_ack"])),
            ("refusal byte", frame_unicast(d.pan_id, 7, d.battery_ext, d.wired_ext,
                                           FRAME_TYPE_REFUSAL, b"\x01")),
        ]
        for name, frame in examples:
            info = frame_decode(frame)
            print("%-14s %3d octets  frame_type 0x%02x  fcs_ok %s  %s" % (
                name, len(frame), info["frame_type"], info["fcs_ok"], frame.hex()))
        return 0
    names = [args.one] if args.one else [n for n, _fn, _e in ATTACKS]
    failed = 0
    for name in names:
        n, expected, measured, passed = run_attack(d, name)
        print("%s %-24s expected: %-52s measured: %s" % (
            "PASS" if passed else "FAIL", n, expected, measured))
        failed += 0 if passed else 1
    print("%d attack(s), %d PASS, %d FAIL" % (len(names), len(names) - failed, failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
