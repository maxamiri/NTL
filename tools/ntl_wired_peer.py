#!/usr/bin/env python3
"""NTL 1.0.0 reference peer, wired device (item 1).

The wired device of spec 1.0.0 in Python, written from `spec/`
alone and not from the C code.  It plays the wired role of an exchange:

    the 24-octet broadcast (DEF-M-1, REQ-M-6, with the position and the clock)
    -> the nonce message 21 octets with a new W (DEF-M-2, REQ-M-41, REQ-N-14)
    -> the data message in pieces, checked once after the last piece
    (REQ-M-21: length, known battery, outstanding W, tag) -> the ACK 18 octets
    (DEF-M-5, REQ-M-63: the registry update 65535 first, then the offered
    payload) -> the fetched data 30 + n in pieces, "not ready" of length 0
    (REQ-M-54) -> the last ACK 16 octets (REQ-M-60, REQ-A-27) -> the exchange
    ends; the wired device broadcasts again after the delay of its application.

The protocol core is `ntl_protocol.py` (ntl_protocol.WiredDevice: the state machine of
state.md 6.1).  `--selftest` rebuilds every field of the vectors V1 .. V7 and
passes them (item 1).

    python3 ntl_wired_peer.py --selftest
    python3 ntl_wired_peer.py --sim --push 12 --offer 7:20
    python3 ntl_wired_peer.py --sim --push 0 --offer 65535:2     # two signed changes
    python3 ntl_wired_peer.py --sim --push 12 --offer 7:20 --not-ready 2
    python3 ntl_wired_peer.py --sim --push 12 --offer 7:20 --withdraw
    python3 ntl_wired_peer.py --sim --changes wrong-signature     # refused, REQ-R-19

Identity: the demo credentials of conformance.md 2.1 (wired 101); with
--registry/--own-id/--key the bench identity of make_bench_registry.py.
The platform's public key (REQ-R-14) is the one of the vectors; a bench
registry holds none, so --platform-key names a file of 33 octets in hex.

The radio: the test round drives the real devices over the serial bench
commands (ntl_test_round.py).  There is no BLE server in this file
(--ble says so).
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import ntl_protocol  # noqa: E402

PROTOTYPE_ADV_PERIOD_MS = 1000                 # doc/implementing.md 6, a value of this tool
PROTOTYPE_ADV_RESTART_AFTER_DISCONNECT_MS = 2000


class Identity:
    """The wired device's own identity and the battery device it serves."""

    def __init__(self, vectors=ntl_protocol.VECTORS_PATH, registry_path=None, own_id=None,
                 key_path=None, battery_id=None, platform_key=None):
        self.demo = ntl_protocol.demo(vectors)
        self.platform_pub = self.demo.platform_pub
        if registry_path is None:
            self.registry = self.demo.registry()
            self.own_id = self.demo.wired_id
            self.battery_id = self.demo.battery_id
            self.priv = self.demo.d_wired
        else:
            with open(registry_path, "rb") as fh:
                self.registry = ntl_protocol.Registry.parse(fh.read())
            self.own_id = int(own_id) if own_id is not None else self.demo.wired_id
            self.battery_id = int(battery_id) if battery_id is not None else self.demo.battery_id
            with open(key_path, "r", encoding="ascii") as fh:
                self.priv = ntl_protocol.private_from_scalar(bytes.fromhex(fh.read().strip()))
            if platform_key:
                with open(platform_key, "r", encoding="ascii") as fh:
                    self.platform_pub = bytes.fromhex(fh.read().strip())
        own = self.registry.lookup(self.own_id, ntl_protocol.ROLE_WIRED)
        if own is None:
            raise ValueError("device %d is not a wired entry of the registry (REQ-R-7)"
                             % self.own_id)
        if ntl_protocol.public_compressed(self.priv) != own.public_key:
            raise ValueError("the private scalar does not match the registry public key")
        self.k_bc = own.broadcast_key
        if self.registry.lookup(self.battery_id, ntl_protocol.ROLE_BATTERY) is None:
            raise ValueError("device %d is not a battery entry of the registry"
                             % self.battery_id)


class Peer:
    """The wired reference peer: a WiredDevice and the reference battery it serves."""

    def __init__(self, identity: Identity, params: dict | None = None):
        self.id = identity
        self.wired = ntl_protocol.WiredDevice(identity.own_id, identity.priv, identity.registry,
                                      platform_point33=identity.platform_pub, **(params or {}))
        self.wired.position = (identity.demo.latitude_e4, identity.demo.longitude_e4)
        self.wired.time_fn = lambda: identity.demo.time
        self.battery = ntl_protocol.BatteryDevice(identity.battery_id, identity.demo.d_battery,
                                          identity.registry,
                                          platform_point33=identity.platform_pub)

    def broadcast(self) -> bytes:
        return self.wired.broadcast_payload()

    def serve(self, push: bytes, binding=None, cut=None) -> dict:
        """One exchange with the reference battery: the battery pushes `push`."""
        binding = binding or ntl_protocol.BleBinding(247)
        verdict, _fields = self.battery.on_broadcast(self.broadcast())
        link = ntl_protocol.SimLink(self.wired, binding, cut)
        outcome = self.battery.submit(push, link, self.id.own_id)
        self.wired.close_exchange()
        return {"outcome": outcome, "verdict": verdict,
                "received": self.wired.received[-1] if self.wired.received else None,
                "delivered": self.wired.delivered[-1] if self.wired.delivered else None,
                "fetched": self.battery.fetched[-1] if self.battery.fetched else None,
                "message_number": self.battery.last_exchange.get("message_number"),
                "battery_registry_version": self.battery.registry.version}


def selftest(vectors=ntl_protocol.VECTORS_PATH) -> int:
    ok, lines = ntl_protocol.selftest_vectors(vectors)
    print("\n".join(lines))
    print("NTL 1.0.0 vectors V1 .. V7: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="NTL 1.0.0 reference peer: the wired device")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--vectors", default=ntl_protocol.VECTORS_PATH)
    ap.add_argument("--registry", help="a bench registry.bin (default: the demo registry)")
    ap.add_argument("--own-id", type=int)
    ap.add_argument("--key", help="the own private scalar file (64 hex)")
    ap.add_argument("--battery-id", type=int)
    ap.add_argument("--platform-key", help="the platform public key, 33 octets hex")
    ap.add_argument("--sim", action="store_true", help="one exchange in process, no radio")
    ap.add_argument("--push", type=int, default=12, help="octets the battery pushes")
    ap.add_argument("--offer", default="0", help="paid offer NUMBER:LENGTH for the battery, "
                                                 "or 65535:CHANGES (a signed change list)")
    ap.add_argument("--not-ready", type=int, default=0, help="answers 'not ready' first")
    ap.add_argument("--withdraw", action="store_true", help="withdraw the offer before the exchange")
    ap.add_argument("--changes", metavar="NAME",
                    help="give the wired device the signed change list NAME of "
                         "make_registry_changes.py (good, wrong-signature, ...) and say its outcome")
    ap.add_argument("--binding", choices=("ble", "154"), default="ble")
    ap.add_argument("--mtu", type=int, default=247)
    ap.add_argument("--ble", action="store_true", help="say why the GATT server is not here")
    args = ap.parse_args(argv)
    if args.ble:
        print("ntl_wired_peer.py --ble: there is no BLE server in this "
              "program; ntl_test_round.py drives the devices over the serial bench commands.", file=sys.stderr)
        return 3
    if args.selftest:
        return selftest(args.vectors)
    if not args.sim:
        ap.print_help()
        return 2
    identity = Identity(args.vectors, args.registry, args.own_id, args.key, args.battery_id,
                        args.platform_key)
    peer = Peer(identity)
    binding = ntl_protocol.BleBinding(args.mtu) if args.binding == "ble" else ntl_protocol.Ieee154Binding()
    if args.changes:
        import make_registry_changes as mrc
        lists = mrc.build_lists(identity.demo, peer.wired.registry.version)
        if args.changes not in lists:
            print("no change list %r; names: %s" % (args.changes, ", ".join(lists)),
                  file=sys.stderr)
            return 1
        status = peer.wired.give_registry_changes(lists[args.changes])
        print("wired device given %s: %s; registry version %d, %d kept change(s)" % (
            args.changes, status, peer.wired.registry.version, len(peer.wired.kept_changes)))
        return 0
    number_text, _, length_text = args.offer.partition(":")
    number = int(number_text)
    length = int(length_text) if length_text else 0
    if number == ntl_protocol.REGISTRY_UPDATE_MESSAGE_NUMBER:
        import make_registry_changes as mrc
        data = mrc.build_lists(identity.demo, 5)["good"]
        if length == 1:
            data = ntl_protocol.parse_change_list(data)[0].raw      # only the first change
        print("[--] give the registry changes: %s" % peer.wired.give_registry_changes(data))
    elif number:
        peer.wired.offer(identity.battery_id, number,
                         bytes((i * 7) % 251 for i in range(length)))
        if args.not_ready:
            peer.wired.set_withdraw_after_accept(identity.battery_id)
        if args.withdraw:
            peer.wired.withdraw_offer(identity.battery_id)
    res = peer.serve(bytes((i * 7) % 251 for i in range(args.push)), binding)
    received = res["received"]
    fetched = res["fetched"]
    print("wired %d <- battery %d over %s: outcome %s, push %s, message number %s, "
          "fetch %s, delivered %s" % (
              identity.own_id, identity.battery_id, binding.name, res["outcome"],
              "none" if received is None else "%d octets" % len(received[1]),
              res["message_number"],
              "none" if fetched is None else "%s %d octets" % (fetched[0],
                                                               len(fetched[2] or b"")),
              res["delivered"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
