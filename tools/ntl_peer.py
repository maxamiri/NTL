#!/usr/bin/env python3
"""NTL 1.0.0 reference peer, battery device (item 1).

The battery device of spec 1.0.0 in Python, written from
`spec/` alone and not from the C code.  It plays the battery
role of an exchange: the broadcast verdict (REQ-M-7) -> read (message 2) ->
nonce message checked (REQ-M-13) -> data message in pieces (36 + n, DEF-M-4,
REQ-M-19) -> ACK checked (REQ-M-34) -> fetched data in pieces, "not ready"
until notReadyMax (REQ-M-56) -> registry update by message number 65535
(REQ-R-17) -> last ACK (REQ-M-59).

The protocol core is `ntl_protocol.py` (ntl_protocol.BatteryDevice: the state machine of
state.md 6.2).  `--selftest` rebuilds every field of the vectors V1 .. V7 from
the octets of the specification and passes them (item 1):

    python3 ntl_peer.py --selftest
    python3 ntl_peer.py --sim --push 12 --offer 7:20        # one exchange, in process
    python3 ntl_peer.py --sim --push 0 --offer 65535:0      # ask for a registry update
    python3 ntl_peer.py --sim --push 65535                  # the largest payload
    python3 ntl_peer.py --sim --push 12 --offer 7:20 --not-ready 2

Identity: the demo credentials of conformance.md 2.1 (battery 202, wired 101);
with --registry/--own-id/--key/--wired the bench identity of
make_bench_registry.py (registry.bin, keys/<id>.key, devices.json).

The radio: the test round drives the real devices over the serial bench
commands and adb (ntl_test_round.py).  There is no BLE client in this file: the bench commands take
its place (--ble says so).
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import ntl_protocol  # noqa: E402


class Identity:
    """The battery device's own identity and the wired device it addresses."""

    def __init__(self, vectors=ntl_protocol.VECTORS_PATH, registry_path=None, own_id=None,
                 key_path=None, wired_id=None):
        self.demo = ntl_protocol.demo(vectors)
        if registry_path is None:
            self.registry = self.demo.registry()
            self.own_id = self.demo.battery_id
            self.wired_id = self.demo.wired_id
            self.priv = self.demo.d_battery
        else:
            with open(registry_path, "rb") as fh:
                self.registry = ntl_protocol.Registry.parse(fh.read())
            self.own_id = int(own_id) if own_id is not None else self.demo.battery_id
            self.wired_id = int(wired_id) if wired_id is not None else self.demo.wired_id
            with open(key_path, "r", encoding="ascii") as fh:
                self.priv = ntl_protocol.private_from_scalar(bytes.fromhex(fh.read().strip()))
        self.platform_pub = self.demo.platform_pub
        own = self.registry.lookup(self.own_id, ntl_protocol.ROLE_BATTERY)
        if own is None:
            raise ValueError("device %d is not a battery entry of the registry (REQ-R-7)"
                             % self.own_id)
        if ntl_protocol.public_compressed(self.priv) != own.public_key:
            raise ValueError("the private scalar does not match the registry public key")
        if self.registry.lookup(self.wired_id, ntl_protocol.ROLE_WIRED) is None:
            raise ValueError("device %d is not a wired entry of the registry" % self.wired_id)


class Peer:
    """The battery reference peer: a BatteryDevice and the reference wired device it talks to."""

    def __init__(self, identity: Identity, params: dict | None = None):
        self.id = identity
        self.battery = ntl_protocol.BatteryDevice(identity.own_id, identity.priv, identity.registry,
                                          platform_point33=identity.platform_pub, **(params or {}))
        self.wired = ntl_protocol.WiredDevice(identity.wired_id, identity.demo.d_wired, identity.registry,
                                      platform_point33=identity.platform_pub)
        self.wired.position = (identity.demo.latitude_e4, identity.demo.longitude_e4)

    def broadcast(self) -> bytes:
        """The 24-octet broadcast of the wired device (DEF-M-1)."""
        return self.wired.broadcast_payload()

    def offer(self, message_number: int, payload: bytes, not_ready: int = 0):
        """`not_ready`: the bench command `notready` way: the offer is withdrawn as soon as
        the data message of that battery device is accepted (REQ-A-23, REQ-M-54), so the
        ACK carries the number and every read is answered "not ready"."""
        self.wired.offer(self.battery.own_id, message_number, payload)
        if not_ready:
            self.wired.set_withdraw_after_accept(self.battery.own_id)

    def exchange(self, payload: bytes, binding=None, cut=None) -> dict:
        """One exchange: the battery submits `payload`; returns the outcome and the numbers."""
        binding = binding or ntl_protocol.BleBinding(247)
        verdict, _fields = self.battery.on_broadcast(self.broadcast())
        if verdict != "ACCEPT":
            return {"outcome": "UNKNOWN_DEVICE", "verdict": verdict}
        link = ntl_protocol.SimLink(self.wired, binding, cut)
        outcome = self.battery.submit(payload, link, self.id.wired_id)
        self.wired.close_exchange()
        ex = dict(self.battery.last_exchange)
        return {"outcome": outcome, "verdict": verdict,
                "pieces_push": ex.get("pieces_push", 0),
                "pieces_fetch": ex.get("pieces_fetch", 0),
                "message_number": ex.get("message_number"),
                "not_ready": ex.get("not_ready", 0),
                "fetched": self.battery.fetched[-1] if self.battery.fetched else None,
                "received": self.wired.received[-1] if self.wired.received else None,
                "delivered": self.wired.delivered[-1] if self.wired.delivered else None}


def selftest(vectors=ntl_protocol.VECTORS_PATH) -> int:
    ok, lines = ntl_protocol.selftest_vectors(vectors)
    print("\n".join(lines))
    print("NTL 1.0.0 vectors V1 .. V7: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="NTL 1.0.0 reference peer: the battery device")
    ap.add_argument("--selftest", action="store_true", help="the vectors V1 .. V7")
    ap.add_argument("--vectors", default=ntl_protocol.VECTORS_PATH)
    ap.add_argument("--registry", help="a bench registry.bin (default: the demo registry)")
    ap.add_argument("--own-id", type=int)
    ap.add_argument("--key", help="the own private scalar file (64 hex)")
    ap.add_argument("--wired", type=int, help="the wired device the peer addresses")
    ap.add_argument("--sim", action="store_true", help="one exchange in process, no radio")
    ap.add_argument("--push", type=int, default=12, help="octets of the push payload")
    ap.add_argument("--offer", default="0",
                    help="offered payload as NUMBER:LENGTH (65535:LENGTH: a registry update)")
    ap.add_argument("--not-ready", type=int, default=0, help="answers 'not ready' first")
    ap.add_argument("--binding", choices=("ble", "154"), default="ble")
    ap.add_argument("--mtu", type=int, default=247)
    ap.add_argument("--ble", action="store_true", help="say why the BLE client is not here")
    args = ap.parse_args(argv)
    if args.ble:
        print("ntl_peer.py --ble: the BLE client of the host peer is not part of this round; "
              "the test round drives the devices over the serial bench commands "
              "(ntl_test_round.py).", file=sys.stderr)
        return 3
    if args.selftest:
        return selftest(args.vectors)
    if not args.sim:
        ap.print_help()
        return 2
    identity = Identity(args.vectors, args.registry, args.own_id, args.key, args.wired)
    peer = Peer(identity)
    number_text, _, length_text = args.offer.partition(":")
    number = int(number_text)
    length = int(length_text) if length_text else 0
    if number == ntl_protocol.REGISTRY_UPDATE_MESSAGE_NUMBER:
        import make_registry_changes as mrc
        data = mrc.build_lists(identity.demo, peer.battery.registry.version)["good"]
        status = peer.wired.give_registry_changes(data)
        print("[--] wired device given the registry changes: %s" % status)
    elif number:
        peer.offer(number, bytes((i * 7) % 251 for i in range(length)), not_ready=args.not_ready)
    binding = ntl_protocol.BleBinding(args.mtu) if args.binding == "ble" else ntl_protocol.Ieee154Binding()
    payload = bytes((i * 7) % 251 for i in range(args.push))
    res = peer.exchange(payload, binding)
    fetched = res["fetched"]
    print("battery %d -> wired %d over %s: outcome %s, push %d octets in %d pieces, "
          "message number %s, fetch %s, delivered %s" % (
              identity.own_id, identity.wired_id, binding.name, res["outcome"], args.push,
              res["pieces_push"], res["message_number"],
              "none" if fetched is None else "%s %d octets" % (fetched[0],
                                                               len(fetched[2] or b"")),
              res["delivered"]))
    if number == ntl_protocol.REGISTRY_UPDATE_MESSAGE_NUMBER:
        print("[--] battery registry version now %d" % peer.battery.registry.version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
