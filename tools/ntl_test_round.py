#!/usr/bin/env python3
"""The test round of NTL 1.0.0: one command per pair of devices (items 3, 4, 6).

One round = the cases, run on one pair of devices:

  push  0, 12, exactly one piece, one octet more, 1000 and 65535 octets;
  fetch 1, 1000 and 65535 octets;
  "not ready", then the data; "not ready" until the limit; payload withdrawn;
  a repeated message number (the ACK without a download, REQ-M-65); the last ACK
  of a fetch lost, then the next exchange delivers by it (simulation only);
  after the ACK without a download the wired device is free at once (802.15.4);
  registry update of two changes; a change that
  holds several devices (adds a battery device, adds a wired device, removes
  one) and one such change with an impossible entry (nothing applied); then the
  wrong ones; both waiting (the update first); the exchange cut in the middle of a
  payload in both directions, then a normal one.

Each case gives one line: passed or failed, the SHA-256 expected and the SHA-256
measured, the pieces, the duration.  The same lines go to `<out>/<pair>.jsonl`
and to `<out>/summary.txt`.

Pairs (wired with battery; `serial` = the bench commands on
the console, `adb` = the app over adb, see doc/bench-commands.md):
    nordic-nordic-ble        Nordic wired with Nordic battery, BLE
    nordic-nordic-154        Nordic wired with Nordic battery, 802.15.4
    esp32c6-nordic-154       ESP32-C6 wired with Nordic battery, 802.15.4
    nordic-esp32c6-154       Nordic wired with ESP32-C6 battery, 802.15.4
    motorola-nordic-ble      Motorola phone wired (adb) with Nordic battery (serial), BLE
    nordic-motorola-ble      Nordic wired (serial) with Motorola phone battery (adb), BLE

The two interfaces are the documents, not guesses:

  * serial (§4, §5): `push <n>`, `start`, `registry`, `tries` on the
    battery role; `offer`, `notready`, `withdraw`, `changes begin` / hex lines /
    `changes end`, `position` on the wired role; one `NTL BENCH result ...` line each,
    the words and the extras of the document.  Every line the runner reads is parsed by
    ntl_bench.parse_line() and checked against those words; a line that departs from the
    document is a FAILED case (`problems`), never silently accepted.
  * adb ("Running the apps over `adb`"): the extras `ntl.deviceId`,
    `ntl.registry`, `ntl.privateKey`, `ntl.platformKey`, `ntl.payloadBytes`, `ntl.send`
    (battery app), `ntl.offerNumber`, `ntl.offerSize`, `ntl.changes` (wired app) on
    `adb -s <serial> shell am start -n <activity> -f 0x10008000 ...`, and the log lines of the
    tag `NTL`.  the component is the app's activity (`.MainActivity`); the flags make a
    new instance in a cleared task, so that the extras reach the service of an app that is
    already running; the identity extras go once, at the start of the round, and only the
    command extras after that; and each command waits for its own answer line in the log, up to
    `ntl_bench.answer_timeout(n)` seconds for a payload of `n` octets:

        battery  start     NTL-RESULT role=battery id=.. peer=.. outcome=.. bytes=.. ms=..
                 registry  spec=1.0.0 role=battery device=.. registryVersion=N   (no exchange)
        wired    offer     offer: battery=.. number=.. bytes=..
                 notready  offer: battery=.. number=.. bytes=0 (announced, not ready)
                 withdraw  offer withdrawn: battery=.. not ready
                 changes   registry changes: outcome=.. held=..
                 refused   offer refused: battery=.. outcome=.. [reason=..]

      An answer line that does not come is a FAILED case with the reason (exit code 1); an old
      line of the same kind is never taken for it (the phone's log keeps every line).

Backends:

  --backend sim      the dry run: the simulated serial ports (a pty pair per board side,
                     ntl_bench.SimFirmware at the other end) and the simulated adb (the
                     two apps of ntl_bench.AdbApp on the same simulated radio).  No board,
                     no adapter, no network.
  --backend serial   the boards over their serial ports (`--ports wired=DEV,battery=DEV`).
  --backend adb      the phone pairs: the phone over adb (`--adb-serial wired=XXX` or
                     `battery=XXX`, `--adb PATH`) and the board over its serial port.

No address, serial number or port of a device is fixed in the code: they come from the
command line.  Without them the backend says so and stops (exit 2).

  python3 ntl_test_round.py --backend sim                    # all six pairs
  python3 ntl_test_round.py --backend sim --pair nordic-nordic-154
  python3 ntl_test_round.py --backend sim --wrong wired-ignores-not-ready
  python3 ntl_test_round.py --backend sim --out /tmp/round   # files per pair

With --wrong NAME one device is deliberately wrong (item 6: "a deliberately wrong
device is found").  The round must then report at least one FAILED case; exit code 0
means the wrong device was found (and, with no --wrong, that every case passed).

Cases that the bench commands cannot do: the two "cut" cases (a cut is a hand on the
bench: power or distance; the simulated radio takes it from --cut) are reported as
`SKIP` on hardware, and a case that needs a value no line reports (e.g. the pieces on
the phone's battery app) says so in its note and checks only what is reported.
`lost-last-ack` is the same kind of case (the last ACK is dropped by the simulated
radio, `{"drop_last_ack": True}`): SKIP on hardware.  `held-frees-wired` (REQ-M-66:
the ACK without a download frees the wired device at once) is a case of the 802.15.4
pairs only; on boards it reads when the wired board broadcasts again.
a phone pair skips only the cases no bench line can show (the cut cases, `lost-last-ack`
and, on BLE, `held-frees-wired`); the wired app withdraws an offer with a
negative `ntl.offerSize`, a push to a wired phone counts only when its `payload received`
line has the right length and checksum, and a fetch counts only when the battery side names
the number, the length and the checksum (`Round._fetched`).
"""

import argparse
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import ntl_protocol  # noqa: E402
import ntl_bench as nb  # noqa: E402
import make_registry_changes as mrc  # noqa: E402

PAIRS = {
    # name: wired device, wired transport, battery device, battery transport, binding, mtu
    "nordic-nordic-ble": ("nordic", "serial", "nordic", "serial", "ble", 247),
    "nordic-nordic-154": ("nordic", "serial", "nordic", "serial", "154", 0),
    "esp32c6-nordic-154": ("esp32c6", "serial", "nordic", "serial", "154", 0),
    "nordic-esp32c6-154": ("nordic", "serial", "esp32c6", "serial", "154", 0),
    "motorola-nordic-ble": ("motorola", "adb", "nordic", "serial", "ble", 247),
    "nordic-motorola-ble": ("nordic", "serial", "motorola", "adb", "ble", 247),
}
BOARD_PAIRS = [n for n, v in PAIRS.items() if v[1] == "serial" and v[3] == "serial"]
PHONE_PAIRS = [n for n, n2 in PAIRS.items() if "adb" in (PAIRS[n][1], PAIRS[n][3])]


class BenchError(RuntimeError):
    """The bench did not answer as doc/bench-commands.md says."""


class NotSupported(RuntimeError):
    """This side's interface has no such command (reported as SKIP)."""


class Skip(Exception):
    """A case that cannot be run on this backend (reported, not a failure)."""


# ---------------------------------------------------------------- the sides

class Report:
    """What one command reported, from either interface (a Result or app lines)."""

    def __init__(self, **kw):
        self.outcome = kw.get("outcome")
        self.size = kw.get("size")
        self.pieces = kw.get("pieces")
        self.msgnum = kw.get("msgnum")
        self.sha256 = kw.get("sha256")
        self.ms = kw.get("ms")
        self.regver = kw.get("regver")
        self.notready = kw.get("notready")
        self.tries = kw.get("tries")
        self.held = kw.get("held")
        self.extras = kw.get("extras", {})
        self.problems = list(kw.get("problems", []))
        self.raw = kw.get("raw", "")

    def __repr__(self):
        return "Report(outcome=%s size=%s msgnum=%s regver=%s)" % (
            self.outcome, self.size, self.msgnum, self.regver)


# the battery firmware's line for the fetched payload (REQ-A-26; the checksum: bench images)
FETCH_LINE = re.compile(r"NTL BATTERY: fetch outcome (\w+) \(0x[0-9a-f]+\) msgnum=(\d+) "
                        r"len=(\d+) sha256=([0-9a-f]{64}|-)")
# how long the battery board's console is read for its HELD line after the result line
HELD_LINE_WAIT_S = 1.0
# the wired board's own line of a broadcast frame: it is free for the next exchange
BROADCAST_LINE = re.compile(r"NTL WIRED: tx type=0x81 .*result=sent")
# the wired board's line for the end of an exchange: 802.15.4 / BLE
EXCHANGE_OVER_LINE = re.compile(r"NTL WIRED: (exchange closed|disconnected)")
# the wired firmware's delivery report (REQ-A-27): the app prints the same as
# `payload delivered: battery=.. number=.. delivered=..`
WIRED_DELIVERY_LINE = re.compile(r"NTL WIRED: delivery battery_id=(\d+) msgnum=(\d+) "
                                 r"delivered=([01])")


def wired_lines(lines) -> list:
    """The wired side's console lines the round reads: its delivery report, as the app has it."""
    out = []
    for text in lines:
        m = WIRED_DELIVERY_LINE.search(text)
        if m:
            out.append(("delivered", {"battery": int(m.group(1)), "number": int(m.group(2)),
                                      "delivered": m.group(3) == "1"}))
        else:
            out.append(("other", {"text": text}))
    return out


def from_result(res) -> Report:
    if isinstance(res, tuple):                 # an error line
        raise BenchError("the bench printed an error line: %s" % res[2])
    ex = res.extras
    return Report(outcome=res.outcome, size=res.size, pieces=res.pieces, msgnum=res.msgnum,
                  sha256=res.sha256, ms=res.ms, regver=res.regver,
                  notready=int(ex["notready"]) if "notready" in ex else None,
                  tries=int(ex["tries"]) if "tries" in ex else None,
                  extras=ex, problems=res.problems, raw=res.raw)


class FirmwareBattery:
    """The battery role over the serial bench commands."""

    source = "firmware"

    def __init__(self, console, battery_id):
        self.console = console
        self.battery_id = battery_id

    def push(self, n: int) -> Report:
        return from_result(self.console.command("push %d" % n))

    def start(self) -> Report:
        """One submission; `fetch` is what the board says it received (its last fetch line)."""
        self.console.other.clear()
        rep = from_result(self.console.command("start"))
        rep.fetch = None
        rep.held = None
        lines = list(self.console.other)
        if rep.outcome == "OK" and rep.msgnum not in (None, 0, nb.ntl_protocol.REGISTRY_UPDATE_MESSAGE_NUMBER):
            # a board prints the HELD line when the frame is on the air: after its result line
            end = time.monotonic() + HELD_LINE_WAIT_S
            while time.monotonic() < end and not any(
                    nb.HELD_LINE.search(x) or FETCH_LINE.search(x) for x in lines):
                lines += self.console.poll(wait=0.1)
        for line in lines:
            m = FETCH_LINE.search(line)
            if m:
                rep.fetch = {"outcome": m.group(1), "number": m.group(2), "bytes": m.group(3),
                             "sha256": m.group(4)}
            m = nb.HELD_LINE.search(line)
            if m:
                # REQ-M-65: the ACK without a download was sent, 28 octets
                rep.held = {"how": m.group(1), "octets": int(m.group(2))}
        return rep

    def registry(self) -> Report:
        return from_result(self.console.command("registry"))

    def tries(self) -> Report:
        return from_result(self.console.command("tries"))

    def poll(self):
        """The ordinary console lines since the last poll (never a bench answer, §7)."""
        lines = list(self.console.other)
        self.console.other.clear()
        return lines

    def close(self):
        self.console.close()


class FirmwareWired:
    """The wired role over the serial bench commands."""

    source = "firmware"

    def __init__(self, console, battery_id):
        self.console = console
        self.battery_id = battery_id

    def offer(self, mn: int, n: int) -> Report:
        return from_result(self.console.command("offer %d %d %d" % (self.battery_id, mn, n)))

    def notready(self, mn: int, n: int) -> Report:
        return from_result(self.console.command("notready %d %d %d" % (self.battery_id, mn, n)))

    def withdraw(self) -> Report:
        return from_result(self.console.command("withdraw %d" % self.battery_id))

    def changes(self, hexstr: str) -> Report:
        self.console.write_line("changes begin")
        for i in range(0, len(hexstr), 96):         # at most 96 octets of command text (§2)
            self.console.write_line(hexstr[i:i + 96])
        return from_result(self.console.command("changes end"))

    def position(self, lat: int, lon: int) -> Report:
        return from_result(self.console.command("position %d %d" % (lat, lon)))

    def poll(self):
        """The wired board's ordinary console lines, read as the app's lines are (doc/bench-commands.md
        §7): its delivery report (REQ-A-27) becomes a `delivered` entry.  The board prints it
        while the battery's command runs, so it is read from the port without a command."""
        self.console.poll(wait=nb.ANSWER_POLL_S)
        lines = list(self.console.other)
        self.console.other.clear()
        return wired_lines(lines)

    def close(self):
        self.console.close()


class AdbSide:
    """One app on a phone over adb: its identity extras, its log, its answer line.



      * the identity extras (`ntl.deviceId`, `ntl.registry`, `ntl.privateKey`, `ntl.platformKey`)
        go **once**, in [open], at the start of the round.  The same identity at every start puts
        the app back to the registry version 5 (`preferStored = !bench.explicit` of
        `AndroidProvisioning.ensure`), so a registry update would not survive the next command;
      * the phone's log keeps every old line and `logcat -d` prints all of it: [drain] is called
        before each command and only what comes after it is read as its answer;
      * each command waits for its own answer line, up to `ntl_bench.answer_timeout(n)` for a
        command of `n` octets; a line that does not come is a [BenchError] with a clear message
        and never a pass.
    """

    source = "app"
    role = None

    def __init__(self, adb, serial: str, extras: dict, demo):
        self.adb = adb
        self.serial = serial
        self.extras = {key: str(value) for key, value in extras.items()}
        self.demo = demo
        self.opened = False
        self.drain()                            # drop what came before this run

    def drain(self):
        """Reads and drops every line the app has logged so far."""
        return self.adb.logcat(self.serial)

    def poll(self) -> list:
        """The parsed lines the app has logged since the last read."""
        return nb.parse_app_lines(self.adb.logcat(self.serial))

    def open(self):
        """the identity extras once, at the start of the round; waits for the start line."""
        if self.opened:
            return
        self.drain()
        self.adb.am_start(self.serial, self.role, dict(self.extras))
        self._answer(lambda kind, value: kind == "spec",
                     "the line `spec=1.0.0 role=%s device=.. registryVersion=N`" % self.role,
                     nb.answer_timeout(0))
        self.opened = True

    def _command(self, extras: dict, matches, what: str, n_octets: int = 0):
        """`am start` with the command extras (no identity), then the lines up to the answer."""
        if not self.opened:
            self.open()
        self.drain()
        self.adb.am_start(self.serial, self.role, extras)
        return self._answer(matches, what, nb.answer_timeout(n_octets))

    def _answer(self, matches, what: str, limit: float):
        """(entries, kind, value) of the first line that matches, read after the command.

        The lines are read again every `ntl_bench.ANSWER_POLL_S` seconds until `limit`; when the
        line does not come the command fails with what it waited for and how long.
        """
        deadline = time.monotonic() + limit
        entries = []
        while True:
            entries.extend(self.poll())
            for kind, value in entries:
                if matches(kind, value):
                    return entries, kind, value
            left = deadline - time.monotonic()
            if left <= 0:
                kinds = sorted({kind for kind, _value in entries})
                raise BenchError(
                    "the %s app logged no answer within %.1f s: expected %s "
                    "(%d line(s) came: %s)" % (
                        self.role, limit, what, len(entries), ", ".join(kinds) or "none"))
            time.sleep(min(nb.ANSWER_POLL_S, left))


class AppBattery(AdbSide):
    """The battery app over adb: `ntl.payloadBytes` of the bench pattern, `ntl.send` 1.

    the identity extras go once, in `open` (see [AdbSide]); each command waits for its own
    answer line:

      start      `NTL-RESULT role=battery id=.. peer=.. outcome=<name> bytes=<n> ms=<t>`
      registry   `spec=1.0.0 role=battery device=<id> registryVersion=<v>` — a start with none of
                 the command extras: the registry version, no exchange
    """

    source = "app"
    role = "battery"
    owed = 0                    # starts whose result line did not come within its limit

    def __init__(self, adb, serial: str, extras: dict, demo):
        super().__init__(adb, serial, extras, demo)
        self.pending = 0

    def poll(self) -> list:
        """The new lines, without the result lines of starts that already failed.

        A result line that comes after its limit must not be taken for the answer to a later
        start: as many result lines are left out as starts are still without one.
        """
        entries = []
        for kind, value in super().poll():
            if kind == "result" and self.owed > 0:
                self.owed -= 1
                continue
            entries.append((kind, value))
        return entries

    def drain(self):
        """Drops the lines logged so far; a late result line among them is counted as come."""
        return self.poll()

    def push(self, n: int):
        self.pending = n

    def start(self) -> Report:
        self.open()
        try:
            entries, _kind, result = self._command(
                {"ntl.payloadBytes": str(self.pending), "ntl.send": "1"},
                lambda kind, value: kind == "result" and value.get("role") == "battery",
                "the line `NTL-RESULT role=battery id=.. peer=.. outcome=.. bytes=.. ms=..`",
                self.pending)
        except BenchError:
            self.owed += 1
            raise
        # The app reports the push at the ACK; the fetched payload and the last ACK follow
        # (seen on the phone): the answer is complete at the end of the exchange.
        entries = self._until_ended(entries, result)
        outcome = None
        fetch = None
        held = None
        for kind, value in entries:
            if kind == "outcome":
                outcome = value
            elif kind == "fetch":
                fetch = value
            elif kind == "held":
                held = value
        if outcome is None:
            # the machine-readable line of NtlLog.result: role=battery id=.. peer=.. outcome=..
            outcome = {"outcome": result["outcome"], "bytes": result["bytes"], "ms": result["ms"]}
        rep = Report(outcome=outcome["outcome"], size=self.pending, pieces=None,
                     msgnum=None, sha256=None, ms=outcome["ms"], regver=None,
                     raw="outcome %s bytes=%d ms=%d" % (outcome["outcome"], outcome["bytes"],
                                                        outcome["ms"]))
        rep.bytes = outcome["bytes"]
        rep.fetch = fetch
        rep.held = held
        rep.reading = any(kind == "reading" for kind, _value in entries)
        if fetch is not None:
            rep.msgnum = int(fetch["number"])
            if fetch.get("sha256", "-") != "-":
                rep.sha256 = fetch["sha256"]
        return rep

    def _until_ended(self, entries: list, result) -> list:
        """The lines up to the end of the exchange, which comes after the line `result`."""
        limit = nb.answer_timeout(65535)   # a fetch may bring the largest payload
        deadline = time.monotonic() + limit
        while True:
            after = False
            for kind, value in entries:
                if value is result:
                    after = True
                elif after and kind == "ended":
                    return entries
            left = deadline - time.monotonic()
            if left <= 0:
                raise BenchError("the battery app did not end the exchange within %.1f s: expected "
                                 "the line `state ..->COOLDOWN peer=..` after its result" % limit)
            time.sleep(min(nb.ANSWER_POLL_S, left))
            entries = entries + self.poll()

    def registry(self) -> Report:
        """The registry version of the app, read without an exchange.

        A start with none of the command extras logs the start line again: the registry the app
        holds now, which is the one a signed change of an exchange replaced (REQ-R-18).
        """
        self.open()
        _entries, _kind, spec = self._command(
            {}, lambda kind, value: kind == "spec",
            "the line `spec=1.0.0 role=battery ... registryVersion=N`", 0)
        return Report(outcome="NONE", regver=spec["registryVersion"])


class AppWired(AdbSide):
    """The wired app over adb: `ntl.offerNumber`, `ntl.offerSize`, `ntl.changes`.

    the identity extras go once, in `open` (see [AdbSide]); each command waits for its own
    answer line:

      offer      `offer: battery=<id> number=<n> bytes=<n>`
      not ready  `offer: battery=<id> number=<n> bytes=0 (announced, not ready)` (size 0)
      withdraw   `offer withdrawn: battery=<id> not ready` (a negative size, WiredService.offerFor)
      changes    `registry changes: outcome=<name> held=<n>`
      refused    `offer refused: battery=<id> outcome=<name> [reason=<word>]`
    """

    source = "app"
    role = "wired"

    def __init__(self, adb, serial: str, extras: dict, demo):
        super().__init__(adb, serial, extras, demo)
        self.last_number = 0

    def offer(self, mn: int, n: int) -> Report:
        self.last_number = mn
        _entries, kind, v = self._command(
            {"ntl.offerNumber": str(mn), "ntl.offerSize": str(n)},
            lambda kind, value: kind in ("offer", "offer_refused"),
            "the line `offer: battery=.. number=.. bytes=..`", n)
        if kind == "offer_refused":
            return Report(outcome=v["outcome"], size=0, msgnum=mn, sha256="-", regver=None,
                          extras={"reason": v["reason"]},
                          raw="offer refused: battery=%d outcome=%s reason=%s" % (
                              v["battery"], v["outcome"], v["reason"]))
        rep = Report(outcome="OK", size=v["bytes"], msgnum=v["number"],
                     sha256=nb.sha256_hex(nb.pattern(v["bytes"])), regver=None,
                     raw="offer: battery=%d number=%d bytes=%d" % (v["battery"], v["number"],
                                                                   v["bytes"]))
        rep.bytes = v["bytes"]
        return rep

    def notready(self, mn: int, n: int) -> Report:
        # `ntl.offerSize` 0 = "not ready" (the number is announced, no payload)
        self.last_number = mn
        _entries, kind, v = self._command(
            {"ntl.offerNumber": str(mn), "ntl.offerSize": "0"},
            lambda kind, value: kind in ("offer", "offer_refused"),
            "the line `offer: ... bytes=0 (announced, not ready)`", 0)
        if kind == "offer_refused":
            return Report(outcome=v["outcome"], size=0, msgnum=mn, sha256="-", regver=None,
                          extras={"reason": v["reason"]},
                          raw="offer refused: battery=%d outcome=%s reason=%s" % (
                              v["battery"], v["outcome"], v["reason"]))
        return Report(outcome="OK", size=0, msgnum=v["number"], sha256="-", regver=None,
                      raw="offer: battery=%d number=%d bytes=%d" % (v["battery"], v["number"],
                                                                    v["bytes"]))

    def withdraw(self) -> Report:
        """a negative `ntl.offerSize` withdraws the offer (WiredService.offerFor)."""
        _entries, kind, v = self._command(
            {"ntl.offerNumber": str(self.last_number), "ntl.offerSize": "-1"},
            lambda kind, value: kind in ("withdrawn", "offer_refused"),
            "the line `offer withdrawn: battery=.. not ready`", 0)
        if kind == "offer_refused":
            return Report(outcome=v["outcome"], size=0, msgnum=self.last_number, sha256="-",
                          regver=None, extras={"reason": v["reason"]},
                          raw="offer refused: battery=%d outcome=%s reason=%s" % (
                              v["battery"], v["outcome"], v["reason"]))
        return Report(outcome="OK", size=0, msgnum=None, sha256="-", regver=None,
                      raw="offer withdrawn: battery=%d not ready" % v["battery"])

    def changes(self, hexstr: str) -> Report:
        _entries, _kind, v = self._command(
            {"ntl.changes": hexstr}, lambda kind, value: kind == "changes",
            "the line `registry changes: outcome=.. held=..`", 0)
        return Report(outcome=v["outcome"], size=len(hexstr) // 2, msgnum=None,
                      sha256=nb.sha256_hex(bytes.fromhex(hexstr)), ms=None, regver=None,
                      extras={"held": v["held"]},
                      raw="registry changes: outcome=%s held=%d" % (v["outcome"], v["held"]))

    def position(self, lat: int, lon: int) -> Report:
        raise NotSupported("the wired app has no position extra")


# ---------------------------------------------------------------- the deliberate wrong device

class WrongDevice:
    """A deliberately wrong device of the dry run (item 6): one rule of the spec is broken."""

    NAMES = ("wired-truncates-payload", "wired-ignores-not-ready", "wired-ack-number-zero",
             "battery-pushes-empty")

    def __init__(self, name: str):
        if name not in self.NAMES:
            raise ValueError("unknown wrong device %r; names: %s" % (name, ", ".join(self.NAMES)))
        self.name = name

    def make_wired(self, demo, registry):
        if self.name == "wired-truncates-payload":
            class Truncates(ntl_protocol.WiredDevice):
                def _complete_data_message(self_inner):
                    self_inner.buffer = self_inner.buffer[:-1]
                    return ntl_protocol.WiredDevice._complete_data_message(self_inner)
            cls = Truncates
        elif self.name == "wired-ignores-not-ready":
            # answers a withdrawn offer with its payload instead of "not ready" (REQ-M-54)
            class IgnoresNotReady(ntl_protocol.WiredDevice):
                def __init__(self_inner, *a, **k):
                    super().__init__(*a, **k)
                    self_inner.stale = {}

                def offer(self_inner, battery_id, message_number, payload):
                    ntl_protocol.WiredDevice.offer(self_inner, battery_id, message_number, payload)
                    self_inner.stale[battery_id] = (message_number, bytes(payload))

                def _fetched_payload(self_inner, battery_id, reg_version, number):
                    offer = self_inner.offers.get(battery_id)
                    if offer is None or offer[0] != number:
                        stale = self_inner.stale.get(battery_id)
                        if stale is not None and stale[0] == number and stale[1]:
                            return stale[1]
                        return b""
                    return offer[1]
            cls = IgnoresNotReady
        elif self.name == "wired-ack-number-zero":
            class AckZero(ntl_protocol.WiredDevice):
                def _ack_number(self_inner, battery_id, reg_version):
                    return 0
            cls = AckZero
        else:
            return None
        w = cls(demo.wired_id, demo.d_wired, registry, platform_point33=demo.platform_pub)
        w.position = (demo.latitude_e4, demo.longitude_e4)
        return w

    def make_battery(self, demo, registry):
        if self.name == "battery-pushes-empty":
            class PushesEmpty(ntl_protocol.BatteryDevice):
                def _exchange(self_inner, payload, link, wired_id):
                    return ntl_protocol.BatteryDevice._exchange(self_inner, b"", link, wired_id)
            return PushesEmpty(demo.battery_id, demo.d_battery, registry,
                               platform_point33=demo.platform_pub)
        return ntl_protocol.BatteryDevice(demo.battery_id, demo.d_battery, registry,
                                  platform_point33=demo.platform_pub)


# ---------------------------------------------------------------- the bench of one pair

class Bench:
    """One pair: the two sides, and the simulated world behind them in the dry run."""

    def __init__(self, name: str, demo, backend: str, wrong: WrongDevice | None = None,
                 ports=None, adb_serials=None, adb_path: str = "adb", cut=None):
        if name not in PAIRS:
            raise ValueError("unknown pair %r" % name)
        self.name = name
        self.demo = demo
        self.backend = backend
        w_dev, w_tr, b_dev, b_tr, binding_kind, mtu = PAIRS[name]
        self.binding_kind = binding_kind
        self.mtu = mtu
        self.binding = (ntl_protocol.BleBinding(mtu) if binding_kind == "ble" else ntl_protocol.Ieee154Binding())
        self.threads = []
        self.sides = {}
        self.world = None
        if backend == "sim":
            self._build_sim(demo, w_dev, w_tr, b_dev, b_tr, wrong, cut)
        else:
            self._build_hw(demo, w_dev, w_tr, b_dev, b_tr, ports or {}, adb_serials or {},
                           adb_path)

    # -- the dry run: a pty per serial side, the simulated adb for a phone side
    def _build_sim(self, demo, w_dev, w_tr, b_dev, b_tr, wrong, cut):
        world = nb.SimWorld(demo, self.binding)
        world.cut = cut
        if wrong is not None:
            if wrong.name.startswith("wired"):
                world.wired = wrong.make_wired(demo, demo.registry())
                world.wired.position = (demo.latitude_e4, demo.longitude_e4)
            else:
                world.battery = wrong.make_battery(demo, demo.registry())
        self.world = world
        self.sides["wired"] = self._sim_serial("wired", world) if w_tr == "serial" \
            else self._sim_adb("wired", world, demo, w_dev)
        self.sides["battery"] = self._sim_serial("battery", world) if b_tr == "serial" \
            else self._sim_adb("battery", world, demo, b_dev)

    def _sim_serial(self, role, world):
        master, slave = nb.open_pty()
        firmware = nb.SimFirmware(role, world)
        thread = nb.FirmwareThread(firmware, slave)
        thread.start()
        self.threads.append(thread)
        console = nb.Console(master, timeout=20.0)
        if role == "battery":
            return FirmwareBattery(console, self.demo.battery_id)
        return FirmwareWired(console, self.demo.battery_id)

    def _sim_adb(self, role, world, demo, device_kind):
        app = nb.AdbApp(world, demo, role, serial="sim-%s" % role)
        extras = nb.AppExtras(role, demo).base()
        if role == "battery":
            side = AppBattery(app, app.serial, {k: str(v) for k, v in extras.items()}, demo)
            side.app = app
            return side
        side = AppWired(app, app.serial, {k: str(v) for k, v in extras.items()}, demo)
        side.app = app
        return side

    # -- the hardware
    def _build_hw(self, demo, w_dev, w_tr, b_dev, b_tr, ports, adb_serials, adb_path):
        for role, transport in (("wired", w_tr), ("battery", b_tr)):
            if transport == "serial":
                port = ports.get(role)
                if not port:
                    raise BenchError(
                        "pair %s: the %s side is a board: give its serial port "
                        "(--ports %s=DEV)" % (self.name, role, role))
                fd = os.open(port, os.O_RDWR | os.O_NOCTTY)
                # BLE: the Nordic link starts at a 1000 ms interval and one exchange plus
                # the cooldown takes about 35 s; 65,535 octets take minutes
                console = nb.Console(fd, timeout=1200.0 if self.name.endswith("-ble") else 30.0)
                self.sides[role] = (FirmwareBattery(console, demo.battery_id) if role == "battery"
                                    else FirmwareWired(console, demo.battery_id))
            else:
                serial = adb_serials.get(role)
                if not serial:
                    raise BenchError(
                        "pair %s: the %s side is a phone: give its adb serial number "
                        "(--adb-serial %s=XXX)" % (self.name, role, role))
                adb = nb.AdbTool(adb_path)
                extras = {k: str(v) for k, v in nb.AppExtras(role, demo).base().items()}
                self.sides[role] = (AppBattery(adb, serial, extras, demo) if role == "battery"
                                    else AppWired(adb, serial, extras, demo))

    # -- access
    @property
    def wired(self):
        return self.sides["wired"]

    @property
    def battery(self):
        return self.sides["battery"]

    @property
    def can_cut(self) -> bool:
        return self.backend == "sim"

    def battery_payload(self, n: int) -> bytes:
        """The octets the battery side pushes for `push n`: the bench pattern,
        which is also what the app sends for `ntl.payloadBytes` (PayloadPattern.of)."""
        return nb.pattern(n)

    def wired_payload(self, n: int) -> bytes:
        """The octets a wired side offers for `offer n`: the same bench pattern."""
        return nb.pattern(n)

    def max_piece(self) -> int:
        return self.binding.max_piece

    def start(self) -> dict:
        """One exchange from the battery side; keeps the wired side's lines of it.

        The wired side's delivery report (REQ-A-27) is read both ways: the app's log lines
        (`payload delivered: battery=.. number=.. delivered=..`) and the board's console
        (`NTL WIRED: delivery battery_id=.. msgnum=.. delivered=..`), as `delivered` entries.
        """
        board = isinstance(self.wired, FirmwareWired) and self.world is None
        if board:
            self.wired.poll()           # what is left of the time before this exchange
        rep = self.battery.start()
        rep.wired = []
        if isinstance(self.wired, AppWired):
            if self.world is not None:
                self.wired.app.note_exchange(self.world.last_submit)
            rep.wired = self._wired_lines()
        elif isinstance(self.wired, FirmwareWired):
            rep.wired = self.wired.poll()
            if board and rep.outcome == "OK":
                self._until_closed(rep.wired)
        return rep

    def _until_closed(self, wired: list, limit: float = 12.0):
        """Reads the wired board's lines until it says that the exchange is over.

        The battery board answers `start` before the last message is on the air, so the wired
        board's delivery report can come later; read too early, it would be taken for a line of
        the next exchange.  12 s: longer than the idle limit of 10 s."""
        end = time.monotonic() + limit
        while time.monotonic() < end:
            if any(k == "other" and EXCHANGE_OVER_LINE.search(v["text"]) for k, v in wired):
                return
            wired += self.wired.poll()

    def _wired_lines(self) -> list:
        """The wired app's lines of the exchange, after the battery's start has answered.

        the app logs them as the exchange runs (`payload received`, then `payload
        delivered`); on a phone they can come a moment after the battery's answer line, so the
        tool keeps reading up to `ntl_bench.ANSWER_SETTLE_S` for the last of them.
        """
        entries = list(self.wired.poll())
        deadline = time.monotonic() + nb.ANSWER_SETTLE_S
        while not any(kind == "delivered" for kind, _value in entries):
            left = deadline - time.monotonic()
            if left <= 0:
                break
            time.sleep(min(nb.ANSWER_POLL_S, left))
            entries += self.wired.poll()
        return entries

    def close(self):
        for thread in self.threads:
            thread.stop()
        for side in self.sides.values():
            try:
                side.close()
            except Exception:
                pass


# ---------------------------------------------------------------- the round

class Round:
    """The cases on one pair."""

    def __init__(self, bench: Bench):
        self.b = bench
        self.demo = bench.demo
        self.results = []
        self.next_mn = 3
        self._registry_version = 5

    # -- helpers
    def new_mn(self) -> int:
        mn = self.next_mn
        self.next_mn = 1 if self.next_mn >= 65534 else self.next_mn + 1
        return mn

    def record(self, case, passed, exp_sha="-", got_sha="-", pieces="-", ms="-", note=""):
        row = {"pair": self.b.name, "case": case, "passed": bool(passed),
               "exp_sha256": exp_sha or "-", "got_sha256": got_sha or "-",
               "pieces": pieces, "ms": ms, "note": note}
        self.results.append(row)
        if self.b.backend != "sim":         # a round on boards takes minutes: show each case
            print("%s %s" % (time.strftime("%H:%M:%S"), format_line(row)), file=sys.stderr,
                  flush=True)
        return row

    def skip(self, case, why):
        row = {"pair": self.b.name, "case": case, "passed": True, "skipped": True,
               "exp_sha256": "-", "got_sha256": "-", "pieces": "-", "ms": "-", "note":
               "SKIP: " + why}
        self.results.append(row)
        return row

    @staticmethod
    def added_ids(base: int) -> tuple:
        """The two device IDs the good list adds: 400 + 2*base (battery) and 401 + 2*base (wired).

        They are not in the registry of a device at `base`: a registry at version `base` holds
        the demo devices (101, 202) and, from earlier cases of this round or of an earlier run
        on the same bench, the pairs added from the earlier versions (400 + 2*v for v < base).
        REQ-R-17 step 3: an add of a device already present stops the list, so the IDs must
        move on with the version (a bench keeps its registry between cases and between runs).
        """
        return 400 + 2 * base, 401 + 2 * base

    def _problems(self, rep) -> list:
        return list(getattr(rep, "problems", []))

    def _fetched(self, rep, mn: int, n: int) -> bool:
        """The battery side received exactly the offered payload: number, length, checksum.
        A side that reports nothing has not shown that it received anything: not passed."""
        f = getattr(rep, "fetch", None)
        return (f is not None and f.get("outcome") == "OK" and int(f["number"]) == mn
                and int(f["bytes"]) == n
                and f.get("sha256") == nb.sha256_hex(self.b.wired_payload(n)))

    @staticmethod
    def _all(*checks) -> bool:
        """All the checks that a side could report; None = the line does not report it."""
        return all(c is not False for c in checks)

    def battery_version(self):
        """The battery device's registry version, read without an exchange.

        the app answers from its start line (`spec=1.0.0 ... registryVersion=N`) on a start
        with none of the command extras; the firmware from its `registry` bench command.
        """
        try:
            return self.b.battery.registry().regver
        except NotSupported:
            return None

    # -- the cases
    def case_push(self, n: int):
        exp = nb.sha256_hex(self.b.battery_payload(n))
        self.b.battery.push(n)
        rep = self.b.start()
        problems = self._problems(rep)
        want_pieces = ntl_protocol.piece_count(ntl_protocol.DATA_OVERHEAD + n, self.b.max_piece())
        got = rep.sha256
        received = [v for k, v in getattr(rep, "wired", []) if k == "received"]
        if got is None and received:
            got = received[-1]["sha256"]
        ok = self._all(rep.outcome == "OK", rep.size == n,
                       None if got is None else got == exp,
                       None if rep.msgnum is None else rep.msgnum == 0,
                       None if rep.pieces is None else rep.pieces == want_pieces,
                       not problems)
        if isinstance(self.b.wired, AppWired):
            # a push to a wired phone counts only when its `payload received` line names
            # the length and the checksum of what was pushed (the battery side of the pair is
            # then the board, which only reports what it sent)
            ok = ok and bool(received) and received[-1]["bytes"] == n \
                and received[-1]["sha256"] == exp
            if not received:
                got = None
                note_received = "no `payload received` line of the wired app"
            else:
                note_received = "received bytes=%d sha256 ok=%s" % (
                    received[-1]["bytes"], received[-1]["sha256"] == exp)
        else:
            note_received = ""
        note = "outcome=%s size=%s msgnum=%s regver=%s" % (rep.outcome, rep.size,
                                                           rep.msgnum if rep.msgnum is not None
                                                           else "not reported", rep.regver)
        if note_received:
            note += " " + note_received
        if rep.pieces is not None:
            note += " pieces=%s (expected %d of %d max)" % (rep.pieces, want_pieces,
                                                            self.b.max_piece())
        else:
            note += " pieces: not reported by this side"
        if problems:
            note += " LINE PROBLEMS: " + "; ".join(problems)
        self.record("push-%d" % n, ok, exp, got or "-",
                    rep.pieces if rep.pieces is not None else "-", rep.ms, note)

    def case_fetch(self, n: int):
        mn = self.new_mn()
        offer = self.b.wired.offer(mn, n)
        exp = nb.sha256_hex(self.b.wired_payload(n))
        self.b.battery.push(12)
        rep = self.b.start()
        problems = self._problems(offer) + self._problems(rep)
        fetch = getattr(rep, "fetch", None)
        got = "-"
        ok = self._all(offer.outcome == "OK", offer.size == n, offer.msgnum == mn,
                       offer.sha256 == exp, rep.outcome == "OK",
                       None if rep.msgnum is None else rep.msgnum == mn, not problems)
        note = "offer number=%d size=%d sha256 ok=%s; outcome=%s msgnum=%s" % (
            mn, n, offer.sha256 == exp, rep.outcome, rep.msgnum)
        ok = ok and self._fetched(rep, mn, n)
        if fetch is not None:
            got = fetch.get("sha256", "-")
            note += " fetch outcome=%s number=%s bytes=%s" % (fetch.get("outcome"),
                                                              fetch.get("number"),
                                                              fetch.get("bytes"))
        else:
            note += " the battery side reports no fetched payload"
        delivered = [v for k, v in rep.wired if k == "delivered"]
        if delivered:
            ok = ok and delivered[-1]["delivered"] is True
            note += " delivered=%s" % delivered[-1]["delivered"]
        if problems:
            note += " LINE PROBLEMS: " + "; ".join(problems)
        self.record("fetch-%d" % n, ok, exp, got, rep.pieces if rep.pieces is not None else "-",
                    rep.ms, note)

    def case_not_ready_then_data(self):
        mn = self.new_mn()
        n = 20
        nr = self.b.wired.notready(mn, n)
        self.b.battery.push(12)
        r1 = self.b.start()
        offer = self.b.wired.offer(mn, n)
        self.b.battery.push(12)
        r2 = self.b.start()
        exp = nb.sha256_hex(self.b.wired_payload(n))
        fetch2 = getattr(r2, "fetch", None)
        limit = None
        if r1.notready is not None:
            mx = int(r1.extras.get("notready_max", 2))
            limit = 1 + mx                             # 1 + notReadyMax (notready_max)
        ok = (nr.outcome == "OK" and nr.msgnum == mn and r1.outcome == "OK"
              and r1.msgnum == mn and offer.outcome == "OK" and r2.outcome == "OK"
              and r2.msgnum == mn and not (self._problems(nr) + self._problems(r1)
                                           + self._problems(offer) + self._problems(r2)))
        got = "-"
        if limit is not None:
            ok = ok and r1.notready == limit
        ok = ok and self._fetched(r2, mn, n)
        if fetch2 is not None:
            got = fetch2.get("sha256", "-")
        note = ("notready %d: number=%d, outcome=%s, notready=%s (expected %s); then offer: number=%s, "
                "outcome=%s, fetch=%s" % (mn, nr.msgnum, r1.outcome, r1.notready, limit, mn,
                                          r2.outcome,
                                          "none" if fetch2 is None else fetch2.get("outcome")))
        self.record("not-ready-then-data", ok, exp, got,
                    r2.pieces if r2.pieces is not None else "-", r2.ms, note)

    def case_not_ready_until_limit(self):
        mn = self.new_mn()
        n = 20
        nr = self.b.wired.notready(mn, n)
        self.b.battery.push(12)
        r = self.b.start()
        fetch = getattr(r, "fetch", None)
        ok = (nr.outcome == "OK" and nr.msgnum == mn and r.outcome == "OK"
              and r.msgnum == mn and not (self._problems(nr) + self._problems(r)))
        limit = None
        if r.notready is not None:
            limit = 1 + int(r.extras.get("notready_max", 2))
            ok = ok and r.notready == limit
        ok = ok and fetch is not None and fetch.get("outcome") == "NOT_READY"
        note = ("number=%d outcome=%s notready=%s (expected %s) fetch=%s; the push outcome stays "
                "OK, the application got %s" % (mn, r.outcome, r.notready, limit,
                                                "none" if fetch is None else fetch.get("outcome"),
                                                "NOT_READY" if fetch is not None and
                                                fetch.get("outcome") == "NOT_READY" else "nothing"))
        self.record("not-ready-until-limit", ok, "-", "-",
                    r.pieces if r.pieces is not None else "-", r.ms, note)

    def case_payload_withdrawn(self):
        mn = self.new_mn()
        self.b.wired.offer(mn, 40)
        w = self.b.wired.withdraw()
        self.b.battery.push(12)
        r = self.b.start()
        fetch = getattr(r, "fetch", None)
        ok = self._all(w.outcome in ("OK", "NONE"), r.outcome == "OK",
                       None if r.msgnum is None else r.msgnum == 0,
                       fetch is None, not (self._problems(w) + self._problems(r)))
        self.record("payload-withdrawn", ok, "-", "-",
                    r.pieces if r.pieces is not None else "-", r.ms,
                    "withdraw outcome=%s; outcome=%s msgnum=%s (0 = nothing waiting), fetch=%s" % (
                        w.outcome, r.outcome, r.msgnum,
                        "none" if fetch is None else fetch.get("outcome")))

    def _delivered(self, rep) -> list:
        """The wired side's delivery reports of one exchange (REQ-A-27), of either side."""
        return [v for k, v in getattr(rep, "wired", []) if k == "delivered"]

    def case_repeated_message_number(self):
        """REQ-A-25, REQ-M-65, REQ-M-66: the wired device offers a number the battery device
        received last.

        Exchange 1: the payload is offered and fetched; the application has it.  Exchange 2:
        the wired device offers the number again; the ACK carries it, the battery device does
        not read, and the ACK without a download (28 octets) tells the wired device that the
        payload is delivered: it reports it once (REQ-A-27) and stops offering it.  Exchange 3:
        the ACK carries 0.  The case does not withdraw the offer itself: the message does
        that; when the number is not reported as delivered the case fails and withdraws it.
        """
        mn = self.new_mn()
        n = 30
        exp = nb.sha256_hex(self.b.wired_payload(n))
        self.b.wired.offer(mn, n)
        self.b.battery.push(12)
        r1 = self.b.start()
        f1 = getattr(r1, "fetch", None)
        self.b.wired.offer(mn, n)
        self.b.battery.push(12)
        r2 = self.b.start()
        f2 = getattr(r2, "fetch", None)
        ok = self._all(r1.outcome == "OK", r2.outcome == "OK", r1.msgnum == mn,
                       None if r2.msgnum is None else r2.msgnum == mn,
                       self._fetched(r1, mn, n),
                       not (self._problems(r1) + self._problems(r2)))
        note = "number=%d twice: outcome %s / %s, msgnum %s / %s" % (
            mn, r1.outcome, r2.outcome, r1.msgnum, r2.msgnum)
        # REQ-A-25: the application is asked before the read and does not want the number it
        # received last: in the second exchange nothing is fetched. The firmware prints a `fetch`
        # line for every fetch, the app its state READ_FETCH before one.
        read_again = f2 is not None or getattr(r2, "reading", False)
        ok = ok and f1 is not None and f1.get("outcome") == "OK" and not read_again
        note += "; the second time: %s" % ("FETCHED AGAIN" if read_again else "not fetched")
        # REQ-M-65: the ACK without a download, 28 octets (the battery's own line)
        held = getattr(r2, "held", None)
        ok = ok and self._all(None if held is None else held.get("octets") == 28)
        note += "; held=%s" % ("not reported by this side" if held is None else
                               "%s (%d octets)" % (held.get("how"), held.get("octets")))
        # REQ-M-66: the wired device reports (battery, number, delivered) once, in this
        # exchange, and the payload is not offered again
        delivered = self._delivered(r2)
        given = (len(delivered) == 1 and delivered[0]["number"] == mn
                 and delivered[0]["delivered"] is True)
        ok = ok and given
        note += "; wired delivered=%s" % ("once" if given else
                                          ("none" if not delivered else "not as expected"))
        if not given:
            # the wired device goes on offering a payload it was not told was delivered
            # (REQ-A-25): the case fails above and cleans up as the platform would
            self.b.wired.withdraw()
        else:
            self.b.battery.push(12)
            r3 = self.b.start()
            ok = ok and self._all(r3.outcome == "OK",
                                  None if r3.msgnum is None else r3.msgnum == 0)
            note += "; next exchange ACK number=%s (expected 0: not offered again)" % (
                r3.msgnum if r3.msgnum is not None else "not reported")
        self.record("repeated-message-number", ok, exp,
                    f1.get("sha256", "-") if f1 else "-",
                    r2.pieces if r2.pieces is not None else "-", r2.ms, note)

    def case_lost_last_ack(self):
        """REQ-M-61, REQ-M-65, REQ-M-66 (TC-111): the last ACK of a fetch is lost.

        Exchange 1: the battery device fetches the number and its last ACK is lost: nothing
        is reported as delivered.  Exchange 2: the wired device offers the number again (its
        platform has no confirmation, REQ-M-61); the ACK carries it again, no read is sent and
        the ACK without a download delivers it: reported once, the payload is not offered
        again.  Exchange 3: the ACK carries 0.  The payload reached the battery device's
        application exactly once (the fetch of exchange 1; no read in exchange 2).

        A cut is a hand on the bench (like the two cut cases): the simulated radio drops the
        last ACK with --cut; a board pair skips the case.
        """
        if not self.b.can_cut:
            return self._cut_case("lost-last-ack", None, None)
        mn = self.new_mn()
        n = 30
        exp = nb.sha256_hex(self.b.wired_payload(n))
        self.b.wired.offer(mn, n)
        self.b.world.cut = {"drop_last_ack": True}
        try:
            self.b.battery.push(12)
            r1 = self.b.start()
        finally:
            self.b.world.cut = None
        self.b.battery.push(12)
        r2 = self.b.start()
        f1 = getattr(r1, "fetch", None)
        f2 = getattr(r2, "fetch", None)
        read_again = f2 is not None or getattr(r2, "reading", False)
        ok = self._all(r1.outcome == "OK", r1.msgnum == mn, r2.outcome == "OK",
                       None if r2.msgnum is None else r2.msgnum == mn,
                       self._fetched(r1, mn, n), f1 is not None and f1.get("outcome") == "OK",
                       not read_again, not (self._problems(r1) + self._problems(r2)))
        # exchange 1: the last ACK was lost, so nothing was reported as delivered
        first = self._delivered(r1)
        ok = ok and not first
        held = getattr(r2, "held", None)
        if held is not None:
            ok = ok and held.get("octets") == 28
        delivered = self._delivered(r2)
        given = (len(delivered) == 1 and delivered[0]["number"] == mn
                 and delivered[0]["delivered"] is True)
        ok = ok and given
        if not given:
            self.b.wired.withdraw()
        else:
            self.b.battery.push(12)
            r3 = self.b.start()
            ok = ok and self._all(r3.outcome == "OK",
                                  None if r3.msgnum is None else r3.msgnum == 0)
        note = ("last ACK lost: outcome %s msgnum %s fetch %s, delivered %d (expected none); "
                "then outcome %s msgnum %s, %s, delivered %d (expected 1 for number %d)%s" % (
                    r1.outcome, r1.msgnum,
                    "none" if f1 is None else f1.get("outcome"), len(first),
                    r2.outcome, r2.msgnum,
                    "READ AGAIN" if read_again else "no read",
                    len(delivered), mn,
                    "" if not given else ", ACK number %s after it (expected 0)" % (
                        r3.msgnum if r3.msgnum is not None else "not reported")))
        if held is not None:
            note += "; held %s (%d octets)" % (held.get("how"), held.get("octets"))
        self.record("lost-last-ack", ok, exp,
                    f1.get("sha256", "-") if f1 else "-", "-",
                    r2.ms or r1.ms, note)

    def _broadcast_again_s(self, rep, limit: float = 12.0):
        """Seconds until the wired board broadcasts again after the exchange `rep`, or None.

        Only a broadcast after the board's own `exchange closed` line counts: the lines of
        `rep` begin with the broadcasts the battery waited through before the exchange."""
        t0 = time.monotonic()
        lines = [v["text"] for k, v in rep.wired if k == "other"]
        closed = False
        while True:
            for x in lines:
                closed = closed or "NTL WIRED: exchange closed" in x
                if closed and BROADCAST_LINE.search(x):
                    return time.monotonic() - t0
            if time.monotonic() - t0 > limit:
                return None
            lines = [v["text"] for k, v in self.b.wired.poll() if k == "other"]

    def case_held_frees_wired(self):
        """REQ-M-66, ieee802154.md 9.6: after the ACK without a download the wired device is
        free at once: it does not wait for its idle limit of 10 s.

        Simulation: the message itself ends the record (`BROADCASTING` at the end of the
        exchange).  Boards: the time from the end of the exchange to the next broadcast on the
        wired board's console, less than 5 s (the restart delay is 2 s).  The next exchange of
        the battery board is no measure: that board pauses 8 s between two exchanges.  Then one
        more exchange, whose ACK carries 0.  BLE pairs skip.
        """
        if self.b.binding_kind != "154":
            return self.skip("held-frees-wired", "BLE: the connection ends the exchange; only "
                                                 "802.15.4 keeps the record open (REQ-M-66)")
        mn = self.new_mn()
        n = 30
        self.b.wired.offer(mn, n)
        self.b.battery.push(12)
        r1 = self.b.start()
        self.b.wired.offer(mn, n)
        self.b.battery.push(12)
        r2 = self.b.start()
        world = self.b.world
        if world is not None:
            state = world.last_submit.get("wired_state_after")
            free = state == "BROADCASTING"
            how = "the record after the message: %s" % state
        else:
            again = self._broadcast_again_s(r2)
            free = again is not None and again < 5.0
            how = "next broadcast after %s (required < 5 s, idle limit 10 s)" % (
                "none in 12 s" if again is None else "%.1f s" % again)
        held = getattr(r2, "held", None)
        self.b.battery.push(12)
        r3 = self.b.start()
        ok = self._all(r1.outcome == "OK", r2.outcome == "OK", r3.outcome == "OK",
                       r1.msgnum == mn, r2.msgnum == mn, r3.msgnum == 0,
                       held is not None and held.get("octets") == 28, free,
                       not (self._problems(r1) + self._problems(r2) + self._problems(r3)))
        self.record("held-frees-wired", ok, "-", "-",
                    r3.pieces if r3.pieces is not None else "-", r2.ms,
                    "%s; next exchange outcome %s, msgnum %s" % (how, r3.outcome, r3.msgnum))

    def case_registry_update_two_changes(self):
        v0 = self.battery_version()
        base = 5 if v0 is None else v0
        if self.b.world is not None:
            self.b.world.reset(5)
            base = 5
        bid, wid = self.added_ids(base)
        good = mrc.build_lists(self.demo, base, bid, wid)["good"]
        rep = self.b.wired.changes(good.hex())
        self.b.battery.push(0)
        r = self.b.start()
        v1 = self.battery_version()
        held = rep.extras.get("held", rep.extras.get("entries"))
        ok = self._all(rep.outcome == "OK", rep.size == len(good),
                       None if rep.regver is None else rep.regver == base + 2,
                       r.outcome == "OK",
                       None if r.msgnum is None else r.msgnum == 65535,
                       not (self._problems(rep) + self._problems(r)))
        if v1 is not None:
            ok = ok and v1 == base + 2
        self.record("registry-two-changes", ok, nb.sha256_hex(good), "-",
                    r.pieces if r.pieces is not None else "-", r.ms,
                    "changes: outcome=%s size=%d regver=%s entries held=%s (expected %d -> %d, "
                    "adds battery %d and wired %d); start: msgnum=%s, battery registry %s -> %s" % (
                        rep.outcome, rep.size, rep.regver, held, base, base + 2, bid, wid,
                        r.msgnum, base, v1))

    def case_registry_several_devices(self):
        """One signed change holds several devices in one version (DEF-R-5, REQ-R-17).

        The change adds a battery device, adds a wired device and removes one, in ascending
        device-ID order: the wired device applies all of it at once and the battery's registry
        version goes up by exactly one.  The device it removes is the battery device the case
        registry-two-changes added just before (400 + 2*(base-2)), so that the remove is
        possible on the registry of version base.
        """
        v0 = self.battery_version()
        base = 5 if v0 is None else v0
        bid, wid = self.added_ids(base)
        gone = 400 + 2 * (base - 2)
        good = mrc.build_lists(self.demo, base, bid, wid, gone)["good-several-devices"]
        rep = self.b.wired.changes(good.hex())
        self.b.battery.push(0)
        r = self.b.start()
        v1 = self.battery_version()
        held = rep.extras.get("held", rep.extras.get("entries"))
        ok = self._all(rep.outcome == "OK", rep.size == len(good),
                       None if rep.regver is None else rep.regver == base + 1,
                       r.outcome == "OK",
                       None if r.msgnum is None else r.msgnum == 65535,
                       None if v1 is None else v1 == base + 1,
                       not (self._problems(rep) + self._problems(r)))
        self.record("registry-several-devices", ok, nb.sha256_hex(good), "-",
                    r.pieces if r.pieces is not None else "-", r.ms,
                    "changes: outcome=%s size=%d regver=%s entries held=%s (expected %d -> %d "
                    "by one change: adds battery %d, adds wired %d, removes %d); start: "
                    "msgnum=%s, battery registry %s -> %s" % (
                        rep.outcome, rep.size, rep.regver, held, base, base + 1, bid, wid, gone,
                        r.msgnum, base, v1))

    def case_registry_several_one_wrong(self):
        """One entry of a change with several entries is impossible: the change is refused,
        nothing of it is applied and the version stays (DEF-R-5, REQ-R-17 all or nothing).

        The entries before and after the impossible one are possible (an add of a battery
        device and an add of a wired device), so a device that applied the entries one by one
        would have changed the registry at the first of them.
        """
        v0 = self.battery_version()
        base = 5 if v0 is None else v0
        bid, wid = self.added_ids(base)
        bad = mrc.build_lists(self.demo, base, bid, wid)["wrong-several-one-impossible"]
        rep = self.b.wired.changes(bad.hex())
        self.b.battery.push(0)
        r = self.b.start()
        v1 = self.battery_version()
        ok = self._all(rep.outcome != "OK", not self._problems(rep),
                       None if rep.regver is None else rep.regver == base,
                       None if v1 is None else v1 == base,
                       None if r.msgnum is None else r.msgnum == 0,
                       not self._problems(r))
        self.record("registry-several-one-wrong", ok, "-", "-",
                    r.pieces if r.pieces is not None else "-", r.ms,
                    "changes: outcome=%s (refused, REQ-R-17), wired registry %s -> %s "
                    "(expected %d -> %d, nothing applied); start msgnum=%s (expected 0), "
                    "battery registry %s -> %s" % (
                        rep.outcome, base, None if rep.regver is None else rep.regver,
                        base, base, r.msgnum, base, v1))

    def case_registry_wrong(self, name: str):
        """A wrong list: the wired device stops at the failing rule (REQ-R-17, REQ-R-19).

        The list may have applied its first change before the failure (wrong-repeated applies
        one, make_registry_changes.EXPECTED); what was applied is kept and served to a battery
        device that is behind (REQ-R-21), so the battery's next exchange carries 65 535 exactly
        when the wired device has a change for it, and its registry follows by that one step.
        """
        v0 = self.battery_version()
        base = 5 if v0 is None else v0
        bid, wid = self.added_ids(base)
        lists = mrc.build_lists(self.demo, base, bid, wid)
        want_applied = mrc.EXPECTED[name][1]
        rep = self.b.wired.changes(lists[name].hex())
        applied = None if rep.regver is None else rep.regver - base
        v1 = self.battery_version()
        self.b.battery.push(0)
        r = self.b.start()
        v2 = self.battery_version()
        ok = self._all(rep.outcome != "OK", not self._problems(rep),
                       None if applied is None else applied == want_applied,
                       None if v1 is None else v1 == base,
                       None if r.msgnum is None else r.msgnum == (65535 if want_applied else 0),
                       None if v2 is None else v2 == base + want_applied)
        self.record("registry-%s" % name, ok, "-", "-",
                    r.pieces if r.pieces is not None else "-", r.ms,
                    "changes: outcome=%s (refused, REQ-R-19), applied %s of 2 (expected %d), "
                    "wired registry %s -> %s; start msgnum=%s (expected %s), battery registry "
                    "%s -> %s" % (rep.outcome, applied, want_applied, base,
                                  None if rep.regver is None else rep.regver, r.msgnum,
                                  "65535" if want_applied else "0", v1, v2))

    def case_both_waiting_update_first(self):
        v0 = self.battery_version()
        base = 5 if v0 is None else v0
        if self.b.world is not None:
            self.b.world.reset(5)
            base = 5
        bid, wid = self.added_ids(base)
        good = mrc.build_lists(self.demo, base, bid, wid)["good"]
        self.b.wired.changes(good.hex())
        app = nb.pattern(50)
        mn = self.new_mn()               # a number of this round: `new_mn` keeps them apart
        self.b.wired.offer(mn, 50)
        self.b.battery.push(0)
        r1 = self.b.start()
        self.b.battery.push(0)
        r2 = self.b.start()
        v1 = self.battery_version()
        fetch = getattr(r2, "fetch", None)
        ok = self._all(None if r1.msgnum is None else r1.msgnum == 65535, r2.msgnum == mn,
                       not (self._problems(r1) + self._problems(r2)))
        if v1 is not None:
            ok = ok and v1 == base + 2
        got = "-"
        ok = ok and self._fetched(r2, mn, 50)
        if fetch is not None:
            got = fetch.get("sha256", "-")
        self.record("both-waiting-update-first", ok, nb.sha256_hex(app), got,
                    r2.pieces if r2.pieces is not None else "-", r2.ms,
                    "exchange 1 ACK number=%s (the update, adds battery %d and wired %d), battery "
                    "registry -> %s; exchange 2 number=%s" % (r1.msgnum, bid, wid, v1,
                                                              r2.msgnum))

    def _cut_case(self, case, cut, then):
        if not self.b.can_cut:
            self.skip(case, "the bench commands have no way to cut an exchange (a cut is a hand "
                            "on the bench); the simulated radio takes it with --cut")
            return
        if self.b.world is None:
            self.skip(case, "no simulated radio")
            return
        self.b.world.cut = cut
        try:
            r = then()
        finally:
            self.b.world.cut = None
        return r

    def case_cut_push_then_normal(self):
        if not self.b.can_cut:
            return self._cut_case("cut-push-then-normal", None, None)
        self.b.world.cut = {"push_pieces": 1}
        self.b.battery.push(1000)
        r = self.b.start()
        cut_outcome = r.outcome
        self.b.world.cut = None
        self.b.battery.push(12)
        r2 = self.b.start()
        exp = nb.sha256_hex(self.b.battery_payload(12))
        ok = self._all(cut_outcome in ("TIMEOUT", "DISCONNECTED"), r.msgnum is None,
                       r2.outcome == "OK", None if r2.sha256 is None else r2.sha256 == exp)
        self.record("cut-push-then-normal", ok, exp, r2.sha256 or "-",
                    r2.pieces if r2.pieces is not None else "-", r2.ms,
                    "cut after 1 piece of the push 1000: outcome=%s msgnum=%s; then a normal "
                    "push 12: outcome=%s" % (cut_outcome, r.msgnum, r2.outcome))

    def case_cut_fetch_then_normal(self):
        if not self.b.can_cut:
            return self._cut_case("cut-fetch-then-normal", None, None)
        mn = self.new_mn()
        self.b.wired.offer(mn, 1000)
        self.b.world.cut = {"fetch_pieces": 1}
        self.b.battery.push(12)
        r = self.b.start()
        cut_outcome = r.outcome
        self.b.world.cut = None
        mn2 = self.new_mn()
        self.b.wired.offer(mn2, 30)
        self.b.battery.push(12)
        r2 = self.b.start()
        exp = nb.sha256_hex(self.b.wired_payload(30))
        fetch = getattr(r2, "fetch", None)
        ok = (cut_outcome in ("TIMEOUT", "DISCONNECTED") and r2.outcome == "OK"
              and r2.msgnum == mn2)
        ok = ok and self._fetched(r2, mn2, 30)
        self.record("cut-fetch-then-normal", ok, exp,
                    fetch.get("sha256", "-") if fetch else "-",
                    r2.pieces if r2.pieces is not None else "-", r2.ms,
                    "cut after 1 fetched piece of the fetch 1000: outcome=%s; then a normal "
                    "fetch 30: outcome=%s msgnum=%s" % (cut_outcome, r2.outcome, r2.msgnum))

    # -- the whole round
    def _case(self, case: str, fn, *args):
        """One case; a BenchError (no answer line within the limit, a refused command) is a
        FAILED case with its message, never a crash of the round and never a pass."""
        try:
            return fn(*args)
        except (BenchError, nb.ConsoleError) as exc:
            return self.record(case, False, note="FAILED: %s" % exc)

    def run(self) -> list:
        for side in (self.b.battery, self.b.wired):
            if isinstance(side, AdbSide):
                side.open()              # the identity extras once, at the start
        pw = self.b.max_piece()
        self._case("push-0", self.case_push, 0)
        self._case("push-12", self.case_push, 12)
        self._case("push-%d" % (pw - 36), self.case_push, pw - 36)   # the data message is one piece
        self._case("push-%d" % (pw - 35), self.case_push, pw - 35)   # one octet more: two pieces
        self._case("push-1000", self.case_push, 1000)
        self._case("push-65535", self.case_push, 65535)
        self._case("fetch-1", self.case_fetch, 1)
        self._case("fetch-1000", self.case_fetch, 1000)
        self._case("fetch-65535", self.case_fetch, 65535)
        self._case("not-ready-then-data", self.case_not_ready_then_data)
        self._case("not-ready-until-limit", self.case_not_ready_until_limit)
        try:
            self._case("payload-withdrawn", self.case_payload_withdrawn)
        except NotSupported as exc:
            self.skip("payload-withdrawn", str(exc))
        self._case("repeated-message-number", self.case_repeated_message_number)
        self._case("lost-last-ack", self.case_lost_last_ack)
        self._case("held-frees-wired", self.case_held_frees_wired)
        self._case("registry-two-changes", self.case_registry_update_two_changes)
        self._case("registry-several-devices", self.case_registry_several_devices)
        self._case("registry-several-one-wrong", self.case_registry_several_one_wrong)
        for name in ("wrong-signature", "wrong-skipped", "wrong-order", "wrong-repeated"):
            self._case("registry-%s" % name, self.case_registry_wrong, name)
        self._case("both-waiting-update-first", self.case_both_waiting_update_first)
        self._case("cut-push-then-normal", self.case_cut_push_then_normal)
        self._case("cut-fetch-then-normal", self.case_cut_fetch_then_normal)
        return self.results


# ---------------------------------------------------------------- output

def format_line(r: dict) -> str:
    return ("%s pair=%s case=%s ebp=%s exp_sha256=%s got_sha256=%s pieces=%s ms=%s note=%s" % (
        "SKIP" if r.get("skipped") else ("PASS" if r["passed"] else "FAIL"),
        r["pair"], r["case"], "skipped" if r.get("skipped") else
        ("ok" if r["passed"] else "bad"), r["exp_sha256"], r["got_sha256"], r["pieces"],
        r["ms"], r["note"]))


def parse_pairs(text: str) -> dict:
    out = {}
    for part in (text or "").split(","):
        part = part.strip()
        if not part:
            continue
        key, _, value = part.partition("=")
        out[key.strip()] = value.strip()
    return out


def pairs_for_backend(backend: str) -> list:
    if backend == "sim":
        return list(PAIRS)
    if backend == "serial":
        return list(BOARD_PAIRS)
    return list(PHONE_PAIRS)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--backend", choices=("sim", "serial", "adb"), default="sim")
    ap.add_argument("--pair", action="append", choices=sorted(PAIRS),
                    help="one pair (default: every pair of the backend)")
    ap.add_argument("--vectors", default=ntl_protocol.VECTORS_PATH)
    ap.add_argument("--out", metavar="DIR", help="write <pair>.jsonl and summary.txt there")
    ap.add_argument("--wrong", choices=WrongDevice.NAMES,
                    help="make one device deliberately wrong (sim only; item 6)")
    ap.add_argument("--ports", default="", metavar="ROLE=DEV,ROLE=DEV",
                    help="the serial ports of the board sides: wired=DEV,battery=DEV")
    ap.add_argument("--adb-serial", default="", metavar="ROLE=XXX,ROLE=XXX",
                    help="the adb serial numbers of the phone sides: wired=XXX,battery=XXX")
    ap.add_argument("--adb", default="adb", metavar="PATH", help="the adb executable")
    ap.add_argument("--cut", choices=("push", "fetch"),
                    help="sim only: cut the exchange of the two cut cases (push or fetch side)")
    ap.add_argument("--quiet", action="store_true", help="only the summary")
    args = ap.parse_args(argv)
    pairs = args.pair or pairs_for_backend(args.backend)
    demo = ntl_protocol.demo(args.vectors)
    wrong = WrongDevice(args.wrong) if args.wrong else None
    if wrong is not None and args.backend != "sim":
        print("--wrong is for the simulated devices: use --backend sim", file=sys.stderr)
        return 2
    rows, summary = [], []
    failed_pairs = 0
    for name in pairs:
        try:
            bench = Bench(name, demo, args.backend, wrong=wrong,
                          ports=parse_pairs(args.ports),
                          adb_serials=parse_pairs(args.adb_serial), adb_path=args.adb)
        except (BenchError, FileNotFoundError, OSError) as exc:
            print("BENCH UNAVAILABLE: %s" % exc, file=sys.stderr)
            return 2
        try:
            try:
                case_rows = Round(bench).run()
            except (BenchError, nb.ConsoleError) as exc:
                # a bench error (the app did not answer its last command) is reported
                # with its message; the cases that ran are not a pass
                print("BENCH ERROR: %s" % exc, file=sys.stderr)
                return 1
        finally:
            bench.close()
        rows.extend(case_rows)
        passed = sum(1 for r in case_rows if r["passed"])
        skipped = sum(1 for r in case_rows if r.get("skipped"))
        summary.append("%s: %d/%d cases passed%s" % (
            name, passed - skipped, len(case_rows) - skipped,
            (", %d skipped" % skipped) if skipped else ""))
        for r in case_rows:
            if not args.quiet:
                print(format_line(r))
        if args.out:
            os.makedirs(args.out, exist_ok=True)
            with open(os.path.join(args.out, name + ".jsonl"), "w") as fh:
                for r in case_rows:
                    fh.write(json.dumps(r) + "\n")
    passed = sum(1 for r in rows if r["passed"] and not r.get("skipped"))
    failed = [r for r in rows if not r["passed"]]
    skipped = [r for r in rows if r.get("skipped")]
    lines = ["", "=" * 78,
             "NTL round: %d cases on %d pair(s), %d passed, %d failed, %d skipped" % (
                 len(rows) - len(skipped), len(pairs), passed, len(failed), len(skipped)),
             "backend: %s (%s)" % (args.backend, {
                 "sim": "the simulated serial port (a pty) and the simulated adb; no board",
                 "serial": "the boards over their serial ports.md",
                 "adb": "the phone over adb, with the board over its serial port",
             }[args.backend])]
    if wrong:
        lines.append("deliberately wrong device: %s -> %s" % (
            wrong.name, "FOUND (%d failed cases)" % len(failed) if failed
            else "NOT FOUND (every case passed: the round is too weak)"))
    for line in summary:
        lines.append(line)
    for r in failed:
        lines.append("  " + format_line(r))
    print("\n".join(lines))
    if args.out:
        with open(os.path.join(args.out, "summary.txt"), "a") as fh:
            fh.write("\n".join(lines) + "\n")
    if wrong:
        return 0 if failed else 1
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
