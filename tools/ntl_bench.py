#!/usr/bin/env python3
"""The bench of NTL 1.0.0 behind the two interface documents.

Two documents are the interfaces of the devices of a pair:

  * `doc/bench-commands.md` — the serial bench commands and
    their result lines of the firmware images (Nordic: Zephyr console, ESP32-C6:
    IDF console).  One command per line, one result line back:
        NTL BENCH result cmd=<cmd> outcome=<name> size=<n> pieces=<k> msgnum=<m>
            sha256=<hex> regver=<v> ms=<d> stack=<bytes> [extras]
    and the three error lines `NTL BENCH error cmd=<word> reason=<why>`.
  * `doc/bench-commands.md`, the section on the apps —
    the intent extras of the two Android apps and the lines they log (tag `NTL`).

What this module holds:

  Result, parse_line(), validate()   the result line with the words and
                                     the extras of §4 and §5 (a line that departs from the
                                     document is reported, not accepted);
  pattern(n)                          the payload pattern: 0xA5 ^ (i & 0xFF);
  SimWorld                            the two reference roles of ntl_protocol.py in one process, with
                                     the simulated radio of either binding;
  SimFirmware                         the bench commands of §4 and §5 on a SimWorld (the
                                     simulated firmware: a pty carries its lines);
  Console, open_pty(), FirmwareThread  the serial port (a real one or a pty pair) and the
                                     line I/O;
  AdbSim                              the simulated `adb`: the extras and the log
                                     lines of the two apps on a SimWorld;
  AdbTool                             `adb` as a subprocess (the real phones);
  adb_start_args(), parse_app_lines() the command line of `am start` and the reading of the
                                     app lines.

Nothing here is a protocol rule: these are the tools' side of the two documents.
"""

import hashlib
import os
import re
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import ntl_protocol  # noqa: E402

BENCH_REPORT = "doc/bench-commands.md"
ADB_REPORT = "doc/bench-commands.md"

PREFIX_RESULT = "NTL BENCH result"
PREFIX_ERROR = "NTL BENCH error"
FIXED_WORDS = ("cmd", "outcome", "size", "pieces", "msgnum", "sha256", "regver", "ms", "stack")
COMMANDS = ("push", "start", "registry", "tries", "offer", "notready", "withdraw", "changes",
            "position")
NONE_WORDS = ("NONE",)
OUTCOME_WORDS = ("OK", "ERR", "NONE", "BAD_TAG", "UNKNOWN_DEVICE", "BAD_STATE", "BAD_NONCE",
                 "UNSUPPORTED_VERSION", "NOT_READY", "TIMEOUT", "DISCONNECTED", "CANCELLED",
                 "RADIO", "PROTOCOL")
#: doc/bench-commands.md §4 and §5: the extras each command carries, after `stack=`
EXTRAS = {
    "start": ("tries", "notready", "notready_max", "notready_wait_ms", "sent"),
    "push": ("notready_max", "notready_wait_ms"),
    "tries": ("tries", "notready", "notready_max", "notready_wait_ms"),
    "offer": ("battery",),
    "notready": ("battery",),
    "withdraw": ("battery", "rc"),
    "changes": ("rc", "entries"),
    "position": ("lat", "lon", "rc"),
    "registry": (),
}
MAX_CHANGES = 1024                       # the changes buffer
LAT_RANGE = (-900000, 900000)            # DEF-5
LON_RANGE = (-1800000, 1800000)
MAX_PUSH = 65535

#: the apps over `adb`: the activity of each app.  `am start` starts an
#: activity: the services (`.BatteryService`, `.WiredService`) are not exported and `am start`
#: would refuse them.  The activity hands every extra of NtlExtras.ALL to its service
#: (found on a phone).
ADB_COMPONENTS = {"battery": "io.github.maxamiri.link.battery/.MainActivity",
                  "wired": "io.github.maxamiri.link.wired/.MainActivity"}
#: the flags of `am start` that make a new instance of the activity in a cleared task:
#: FLAG_ACTIVITY_NEW_TASK (0x10000000) | FLAG_ACTIVITY_CLEAR_TASK (0x00008000).  Without them a
#: start of an activity that is already open brings it to the front without the new extras and
#: the service is never told; the foreground service itself stays alive across the clear.
AM_FLAGS = "0x10008000"
LOG_TAG = "NTL"
EXTRA_NAMES = ("ntl.deviceId", "ntl.registry", "ntl.privateKey", "ntl.payload",
               "ntl.payloadBytes", "ntl.send", "ntl.offerNumber", "ntl.offerSize",
               "ntl.changes", "ntl.changesFile", "ntl.platformKey")

#: DEF-M-10, REQ-M-65: the battery's line for the ACK without a download: `NTL BATTERY: HELD
#: written (28 octets)` on BLE (a write) or `NTL BATTERY: HELD sent (28 octets)` on 802.15.4
#: (a frame); the app's line is the same without the prefix: `HELD written (28 octets)`.  It
#: is not a bench answer and is counted, not read as anything else.
HELD_LINE = re.compile(r"HELD (written|sent) \((\d+) octets\)")

#: how long the answer line of a command on a phone may take.  The bench measured 12 to 67 s for one message of a few octets on the
#: Motorola and the Huawei (a connection set-up and the 8 s cooldown included), and a push of
#: 65 535 octets over BLE is 269 pieces of 244 octets.  The limit is a base plus one second per
#: 512 octets: 90 s for a command that names no payload, 218 s for 65 535 octets.
ANSWER_BASE_S = 90.0
ANSWER_BYTES_PER_S = 512.0
#: How often the tool reads the phone's log while it waits for an answer line.
ANSWER_POLL_S = 0.2
#: how long the tool waits for the wired app's lines of an exchange (`payload received`,
#: `payload delivered`) after the battery's start has answered.  The app logs them while the
#: exchange runs; on a phone they can come a moment after the battery's answer line.
ANSWER_SETTLE_S = 2.0


def answer_timeout(n_octets: int = 0, base: float = None, per_second: float = None) -> float:
    """the time limit, in seconds, for the answer line of a command of `n_octets` octets."""
    base = ANSWER_BASE_S if base is None else base
    per_second = ANSWER_BYTES_PER_S if per_second is None else per_second
    return base + n_octets / per_second


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pattern(n: int) -> bytes:
    """payload[i] = 0xA5 ^ (i & 0xFF), i = 0 .. n-1."""
    return bytes(0xA5 ^ (i & 0xFF) for i in range(n))


# ---------------------------------------------------------------- the result line

class BenchLineError(ValueError):
    """A line that starts `NTL BENCH result` but does not have the words of §2 / §4 / §5."""


class Result:
    """One result line: the nine fixed words and the extras."""

    __slots__ = ("cmd", "outcome", "size", "pieces", "msgnum", "sha256", "regver", "ms",
                 "stack", "extras", "raw", "problems")

    def __init__(self, **kw):
        for name in self.__slots__:
            setattr(self, name, kw.get(name))
        self.problems = list(kw.get("problems", []))

    def __repr__(self):
        return "Result(cmd=%s outcome=%s size=%s pieces=%s msgnum=%s regver=%s)" % (
            self.cmd, self.outcome, self.size, self.pieces, self.msgnum, self.regver)

    @property
    def ok(self) -> bool:
        return self.outcome == "OK" and not self.problems


def parse_line(line: str):
    """The Result of a `NTL BENCH result` line, the error line as ('error', dict), or None.

    None: a line that is not a bench answer (everything else is the role's
    ordinary console line and is ignored).  Raises BenchLineError for a result line whose
    words are not those of §2.
    """
    line = line.strip("\r\n")
    if line.startswith(PREFIX_ERROR):
        words = line[len(PREFIX_ERROR):].split()
        return ("error", dict(w.split("=", 1) for w in words if "=" in w), line)
    if not line.startswith(PREFIX_RESULT):
        return None
    words = line[len(PREFIX_RESULT):].split()
    if len(words) < len(FIXED_WORDS):
        raise BenchLineError("fewer than the fixed words: %r" % line)
    out = {}
    for i, name in enumerate(FIXED_WORDS):
        key, sep, value = words[i].partition("=")
        if key != name or not sep:
            raise BenchLineError("word %d is `%s`, expected `%s=`" % (i + 1, words[i], name))
        out[name] = value
    extras = {}
    for word in words[len(FIXED_WORDS):]:
        key, sep, value = word.partition("=")
        if not sep:
            raise BenchLineError("extra `%s` is not key=value" % word)
        extras[key] = value
    problems = []
    res = Result(cmd=out["cmd"], outcome=out["outcome"],
                 size=_int(out["size"], "size", res_problems := problems),
                 pieces=_maybe_int(out["pieces"], "pieces", problems),
                 msgnum=_maybe_int(out["msgnum"], "msgnum", problems),
                 sha256=out["sha256"], regver=_int(out["regver"], "regver", problems),
                 ms=_int(out["ms"], "ms", problems), stack=_int(out["stack"], "stack", problems),
                 extras=extras, raw=line, problems=problems)
    validate(res)
    return res


def _int(text, name, problems):
    try:
        return int(text)
    except (TypeError, ValueError):
        problems.append("%s=%r is not a number" % (name, text))
        return None


def _maybe_int(text, name, problems):
    if text == "NONE":
        return None
    return _int(text, name, problems)


def validate(res: "Result") -> "Result":
    """The words and the extras doc/bench-commands.md §2, §4 and §5 require for that command."""
    p = res.problems
    if res.cmd not in COMMANDS:
        p.append("cmd=%s is not one of the commands of §4 and §5" % res.cmd)
    if res.outcome not in OUTCOME_WORDS:
        p.append("outcome=%s is not a word of §2" % res.outcome)
    if res.sha256 != "-" and not re.fullmatch(r"[0-9a-f]{64}", res.sha256 or "") \
            and not re.fullmatch(r"[0-9a-f]{0,64}\.\.\.", res.sha256 or ""):
        # 64 lower-case hex digits, `-` (no payload), or the abbreviated form the example
        # lines of §6 print (`sha256=1f0d...`)
        p.append("sha256=%r is neither - nor 64 lower-case hex" % res.sha256)
    for name in EXTRAS.get(res.cmd, ()):
        if name not in res.extras:
            p.append("the extra `%s` of §4/§5 is missing" % name)
    if res.outcome == "ERR" and "rc" not in res.extras:
        p.append("outcome=ERR without the extra rc=<negative>")
    if res.outcome == "ERR" and res.extras.get("rc", "").startswith("-") is False:
        p.append("outcome=ERR with rc=%s (not a negative code)" % res.extras.get("rc"))
    return res


def format_result(cmd, outcome, size, pieces, msgnum, sha256, regver, ms, stack, extras=None):
    """Build a result line in the form (the simulated firmware prints these)."""
    def w(v):
        return "NONE" if v is None else str(v)
    parts = ["NTL BENCH result", "cmd=%s" % cmd, "outcome=%s" % outcome, "size=%d" % size,
             "pieces=%s" % w(pieces), "msgnum=%s" % w(msgnum), "sha256=%s" % sha256,
             "regver=%d" % regver, "ms=%d" % ms, "stack=%d" % stack]
    for k, v in (extras or {}).items():
        parts.append("%s=%s" % (k, v))
    return " ".join(parts)


# ---------------------------------------------------------------- the simulated world

class SimWorld:
    """The two roles of one pair in one process: the reference devices of ntl_protocol.py.

    `binding`: an ntl_protocol.Binding (BleBinding(mtu) or Ieee154Binding()).  `cut`: what ends the
    exchange in the middle (ntl_protocol.SimLink: push_pieces, fetch_pieces, drop_ack); a real cut
    is a hand on the bench (power or distance), the simulated one is this dict.
    """

    def __init__(self, demo: "ntl_protocol.Demo", binding, version: int = 5):
        self.demo = demo
        self.binding = binding
        self.lock = threading.RLock()
        self.cut = None
        self.firmware = {}                 # role -> SimFirmware; the wired side's console
        self.reset(version)

    def reset(self, version: int = 5):
        d = self.demo
        reg = d.registry(version)
        self.wired = ntl_protocol.WiredDevice(d.wired_id, d.d_wired, reg, platform_point33=d.platform_pub)
        self.wired.position = (d.latitude_e4, d.longitude_e4)
        self.battery = ntl_protocol.BatteryDevice(d.battery_id, d.d_battery, reg,
                                          platform_point33=d.platform_pub)

    def submit(self, payload: bytes) -> dict:
        """One exchange: the battery device submits `payload`.  Returns what each side saw."""
        with self.lock:
            fetched_before = len(self.battery.fetched)
            received_before = len(self.wired.received)
            delivered_before = len(self.wired.delivered)
            link = ntl_protocol.SimLink(self.wired, self.binding, self.cut)
            t0 = time.perf_counter()
            outcome = self.battery.submit(payload, link, self.demo.wired_id)
            ms = (time.perf_counter() - t0) * 1000.0
            state_after = self.wired.state       # before the simulation closes the record
            self.wired.close_exchange()
            ex = dict(self.battery.last_exchange)
            self.last_submit = {
                "outcome": outcome, "ms": ms,
                "pieces_push": ex.get("pieces_push") if ex.get("built") else None,
                "pieces_fetch": ex.get("pieces_fetch", 0),
                "message_number": ex.get("message_number"),
                "not_ready": ex.get("not_ready", 0),
                "held": ex.get("held"),
                # the wired device's state at the end of the exchange, before the simulation
                # closes the record: on 802.15.4 the ACK without a download closes it at once
                # (ieee802154.md 9.6), on BLE the connection does (state.md 6.1)
                "wired_state_after": state_after,
                "fetched": list(self.battery.fetched[fetched_before:]),
                "received": list(self.wired.received[received_before:]),
                "delivered": list(self.wired.delivered[delivered_before:]),
                "battery_registry": self.battery.registry.version,
                "wired_registry": self.wired.registry.version,
            }
            # the wired board prints its delivery report on its own console while the
            # exchange runs (REQ-A-27)
            wired_fw = self.firmware.get("wired")
            if wired_fw is not None:
                for bid, number, ok in self.last_submit["delivered"]:
                    wired_fw.emit("NTL WIRED: delivery battery_id=%d msgnum=%d delivered=%d"
                                  % (bid, number, 1 if ok else 0))
                # and that the exchange is over, after its delivery report, as the boards do
                wired_fw.emit("NTL WIRED: exchange closed (simulated)")
            return self.last_submit


class SimFirmware:
    """The bench commands (battery) and §5 (wired) on a SimWorld.

    `handle(line)` returns the lines the simulated firmware prints for that command: the
    result line (`NTL BENCH result ...`), the error lines of §2, or several of them (the
    `changes` body).  `stack` is 0: the simulated firmware has no stack to measure.
    """

    def __init__(self, role: str, world: SimWorld, stack: int = 0,
                 notready_max: int = 2, notready_wait_ms: int = 2000):
        if role not in ("battery", "wired"):
            raise ValueError("role %r" % role)
        self.role = role
        self.world = world
        world.firmware[role] = self
        self.thread = None              # the FirmwareThread of the port, set when it starts
        self.stack = stack
        self.notready_max = notready_max
        self.notready_wait_ms = notready_wait_ms
        self.pushed = 0                 # battery: the n of `push <n>`
        self.tries = 0                  # the retries of the last submission (the bench battery)
        self.not_ready_count = 0
        self.payload = b""
        self.changes_mode = False
        self.changes_buffer = bytearray()
        self.changes_full = False
        self.last = None                # the Result of the last command

    # -- public
    def emit(self, text: str):
        """One ordinary console line, printed now and not in answer to a command (§7).

        The wired board reports a delivery (REQ-A-27) while the battery's `start` is in
        progress: on the simulated port the line goes to the wired side's pty when the
        exchange reports it, as the board prints it.
        """
        if self.thread is not None:
            try:
                os.write(self.thread.fd, (text + "\n").encode("ascii"))
            except OSError:
                pass

    def handle(self, line: str):
        line = line.strip()
        if not line:
            return []
        if self.changes_mode and not line.startswith("changes"):
            return self._changes_body(line)
        words = line.split()
        cmd = words[0]
        if cmd == "changes":
            return self._changes(words, line)
        fn = getattr(self, "_cmd_" + cmd, None)
        if fn is None or (self.role == "battery" and cmd in ("offer", "notready", "withdraw",
                                                             "position", "changes")) \
                or (self.role == "wired" and cmd in ("push", "start", "tries")):
            return ["NTL BENCH error cmd=%s reason=unknown" % cmd]
        return fn(words)

    # -- battery role (§4)
    def _cmd_push(self, words):
        if len(words) != 2:
            return ["NTL BENCH error cmd=push reason=unknown"]
        n = int(words[1])
        if n > MAX_PUSH:
            return self._line("push", "ERR", 0, None, None, "-", 0,
                              {"notready_max": self.notready_max,
                               "notready_wait_ms": self.notready_wait_ms, "rc": -1})
        self.pushed = n
        self.payload = pattern(n)
        return self._line("push", "NONE", n, None, None, sha256_hex(self.payload), 0,
                          {"notready_max": self.notready_max,
                           "notready_wait_ms": self.notready_wait_ms})

    def _cmd_registry(self, words):
        return self._line("registry", "NONE", 0, None, None, "-", 0)

    def _cmd_tries(self, words):
        return self._line("tries", "NONE", 0, None, None, "-", 0,
                          {"tries": self.tries, "notready": self.not_ready_count,
                           "notready_max": self.notready_max,
                           "notready_wait_ms": self.notready_wait_ms})

    def _cmd_start(self, words):
        payload = getattr(self, "payload", b"")
        r = self.world.submit(payload)
        self.not_ready_count = r["not_ready"]
        pieces = r["pieces_push"] if r["pieces_push"] is not None else None
        held = []
        if r.get("held"):
            # REQ-M-65: the battery's own line for the ACK without a download (DEF-M-10)
            held = ["NTL BATTERY: HELD %s (%d octets)" % (
                "written" if self.world.binding.pulled else "sent", r["held"])]
        fetched = ["NTL BATTERY: fetch outcome %s (0x0000) msgnum=%d len=%d sha256=%s" % (
            outcome, number, len(data) if outcome == "OK" else 0,
            sha256_hex(data) if outcome == "OK" and data else "-")
            for outcome, number, data in r["fetched"]]
        return held + fetched + self._line("start", r["outcome"], self.pushed, pieces,
                          r["message_number"],
                          sha256_hex(payload), int(round(r["ms"])),
                          {"tries": self.tries, "notready": r["not_ready"],
                           "notready_max": self.notready_max,
                           "notready_wait_ms": self.notready_wait_ms, "sent": self.pushed})

    # -- wired role (§5)
    def _cmd_offer(self, words):
        if len(words) != 4:
            return ["NTL BENCH error cmd=offer reason=unknown"]
        bid, mn, n = int(words[1]), int(words[2]), int(words[3])
        if not (1 <= mn <= 65534) or not (1 <= n <= MAX_PUSH):
            return self._line("offer", "ERR", 0, None, None, "-", 0, {"battery": bid, "rc": -1})
        self.world.wired.offer(bid, mn, pattern(n))
        return self._line("offer", "OK", n, None, mn, sha256_hex(pattern(n)), 0,
                          {"battery": bid})

    def _cmd_notready(self, words):
        if len(words) != 4:
            return ["NTL BENCH error cmd=notready reason=unknown"]
        bid, mn, n = int(words[1]), int(words[2]), int(words[3])
        if not (1 <= mn <= 65534) or not (1 <= n <= MAX_PUSH):
            return self._line("notready", "ERR", 0, None, None, "-", 0,
                              {"battery": bid, "rc": -1})
        self.world.wired.offer(bid, mn, pattern(n))
        self.world.wired.set_withdraw_after_accept(bid)
        return self._line("notready", "OK", n, None, mn, sha256_hex(pattern(n)), 0,
                          {"battery": bid})

    def _cmd_withdraw(self, words):
        if len(words) != 2:
            return ["NTL BENCH error cmd=withdraw reason=unknown"]
        bid = int(words[1])
        had = bid in self.world.wired.offers
        self.world.wired.withdraw_offer(bid)
        return self._line("withdraw", "OK" if had else "NONE", 0, None, None, "-", 0,
                          {"battery": bid, "rc": 0})

    def _cmd_position(self, words):
        if len(words) != 3:
            return ["NTL BENCH error cmd=position reason=unknown"]
        lat, lon = int(words[1]), int(words[2])
        if not (LAT_RANGE[0] <= lat <= LAT_RANGE[1]) or not (LON_RANGE[0] <= lon <= LON_RANGE[1]):
            return self._line("position", "ERR", 0, None, None, "-", 0,
                              {"lat": lat, "lon": lon, "rc": -3})
        self.world.wired.position = (lat, lon)
        return self._line("position", "OK", 0, None, None, "-", 0,
                          {"lat": lat, "lon": lon, "rc": 0})

    # -- changes (three lines: changes begin / hex lines / changes end): the octets are a list
    #    of signed changes (DEF-R-6, REQ-R-20), each of which holds one or more entries (DEF-R-5), and they go to the core as given: no rule of §4.6 is applied here
    def _changes(self, words, line):
        if len(words) == 2 and words[1] == "begin":
            self.changes_mode = True
            self.changes_buffer = bytearray()
            self.changes_full = False
            return []
        if len(words) == 2 and words[1] == "end":
            self.changes_mode = False
            if self.changes_full:
                return self._line("changes", "ERR", len(self.changes_buffer), None, None,
                                  sha256_hex(bytes(self.changes_buffer)), 0,
                                  {"rc": -6, "entries": len(self.world.wired.registry.entries)})
            data = bytes(self.changes_buffer)
            outcome = self.world.wired.give_registry_changes(data)
            rc = 0 if outcome == "OK" else outcome
            return self._line("changes", outcome, len(data), None, None, sha256_hex(data), 1,
                              {"rc": rc, "entries": len(self.world.wired.registry.entries)})
        return ["NTL BENCH error cmd=changes reason=unknown"]

    def _changes_body(self, line):
        text = line.strip()
        if len(text) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", text):
            return ["NTL BENCH error cmd=changes reason=hex"]
        if len(self.changes_buffer) + len(text) // 2 > MAX_CHANGES:
            if not self.changes_full:
                self.changes_full = True
                return ["NTL BENCH error cmd=changes reason=full"]
            return []
        self.changes_buffer += bytes.fromhex(text)
        return []

    # -- helpers
    def _line(self, cmd, outcome, size, pieces, msgnum, sha, ms=0, extras=None, **kw):
        regver = self.world.battery.registry.version if self.role == "battery" \
            else self.world.wired.registry.version
        line = format_result(cmd, outcome, size, pieces, msgnum, sha, regver,
                             kw.get("ms", ms), self.stack, extras)
        self.last = parse_line(line)
        return [line]


# ---------------------------------------------------------------- the serial port

class Console:
    """A serial console (a real port or a pty): line out, line back.

    `command(text)` writes one command line and returns the Result (or the error line as
    ('error', dict, line)) of the bench's answer; it raises ConsoleError on a timeout and
    BenchLineError on a line that is not doc/bench-commands.md §2.  Every line read is kept in
    `self.lines`; the ones that are not bench answers are kept in `self.other` and never
    decide anything.

    A thread reads the port all the time. A board prints while the tool talks to the other
    one; output that nobody reads overflows the port, and the next answer is cut or lost.
    """

    def __init__(self, fd, timeout: float = 10.0):
        self.fd = fd
        self.timeout = timeout
        self.buf = b""
        self.lines = []
        self.other = []
        self._new = threading.Condition()
        self._ended = False                 # the port closed: nothing more will come
        self._stop = False
        # everything the port says, unchanged, when NTL_BENCH_RAW names a folder
        self._raw = None
        raw = os.environ.get("NTL_BENCH_RAW")
        if raw:
            name = os.path.basename(os.ttyname(fd)) if os.isatty(fd) else "fd%d" % fd
            self._raw = open(os.path.join(raw, "raw-%s.log" % name), "ab", buffering=0)
        self._reader = threading.Thread(target=self._read_port, daemon=True)
        self._reader.start()

    def _read_port(self):
        import select
        while not self._stop:
            try:
                ready, _, _ = select.select([self.fd], [], [], 0.1)
                if not ready:
                    continue
                chunk = os.read(self.fd, 4096)
            except (OSError, ValueError):
                chunk = b""
            if chunk and self._raw is not None:
                self._raw.write(chunk)
            with self._new:
                if chunk:
                    self.buf += chunk
                else:
                    self._ended = True
                self._new.notify_all()
                if self._ended:
                    return

    def close(self):
        # the reader first: the number of a closed fd is used again by the next open
        self._stop = True
        self._reader.join(timeout=2.0)
        if self._raw is not None:
            self._raw.close()
        try:
            os.close(self.fd)
        except OSError:
            pass

    def write_line(self, text: str):
        os.write(self.fd, (text + "\n").encode("ascii"))

    def read_line(self, timeout=None):
        """One line (without the newline), or None after the timeout."""
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        with self._new:
            while b"\n" not in self.buf:
                left = deadline - time.monotonic()
                if left <= 0 or self._ended:
                    return None
                self._new.wait(left)
            line, _, self.buf = self.buf.partition(b"\n")
        return line.decode("ascii", "replace").rstrip("\r")

    def answer(self, timeout=None):
        """The next bench answer (result or error line); other lines go to self.other."""
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise ConsoleError("no bench answer within %.1f s" % self.timeout)
            line = self.read_line(timeout=left)
            if line is None:
                raise ConsoleError("the port closed or no line within %.1f s" % self.timeout)
            self.lines.append(line)
            if line.startswith(PREFIX_RESULT) or line.startswith(PREFIX_ERROR):
                return parse_line(line)
            self.other.append(line)

    def command(self, text: str):
        self.write_line(text)
        return self.answer()

    def poll(self, wait: float = 0.0) -> list:
        """The ordinary lines that have arrived since the last read, without a command.

        a line that does not start with `NTL BENCH` is never a bench answer.
        A board prints such lines while the *other* side's command runs (the wired board its
        `NTL WIRED: delivery ...`, REQ-A-27); a line that is a bench answer is left in the
        buffer for `answer()`.  With `wait` > 0 the port is given that long to deliver a
        first line (the reader thread may still be on its way).
        """
        out = self._drain()
        if out or wait <= 0:
            return out
        deadline = time.monotonic() + wait
        with self._new:
            while not self.buf and not self._ended:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self._new.wait(left)
        return self._drain()

    def _drain(self) -> list:
        out = []
        with self._new:
            data = self.buf
            while True:
                i = data.find(b"\n")
                if i < 0:
                    break
                line = data[:i].decode("ascii", "replace").rstrip("\r")
                if line.startswith(PREFIX_RESULT) or line.startswith(PREFIX_ERROR):
                    break
                out.append(line)
                self.other.append(line)
                self.lines.append(line)
                data = data[i + 1:]
            self.buf = data
        return out


class ConsoleError(RuntimeError):
    """No bench answer on the port: the device is silent or gone."""


def open_pty():
    """(master fd, slave fd) of a new pty pair in raw mode (a simulated serial port)."""
    import termios
    import tty
    master, slave = os.openpty()
    tty.setraw(master)
    tty.setraw(slave)
    attrs = termios.tcgetattr(slave)
    attrs[3] &= ~(termios.ECHO | termios.ICANON)
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    return master, slave


class FirmwareThread(threading.Thread):
    """The simulated firmware at the other end of a pty: `handle(line)` per line of input."""

    def __init__(self, firmware: SimFirmware, fd: int):
        super().__init__(daemon=True)
        self.firmware = firmware
        self.fd = fd
        self.stopped = False
        self.error = None
        firmware.thread = self          # the firmware prints its own lines on this port

    def run(self):
        buf = b""
        try:
            while not self.stopped:
                import select
                if self.stopped:
                    break
                ready, _, _ = select.select([self.fd], [], [], 0.2)
                if not ready or self.stopped:
                    continue
                try:
                    chunk = os.read(self.fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    raw, _, buf = buf.partition(b"\n")
                    line = raw.decode("ascii", "replace").strip()
                    for answer in self.firmware.handle(line):
                        try:
                            os.write(self.fd, (answer + "\n").encode("ascii"))
                        except OSError:
                            return
        except Exception as exc:                     # recorded; the runner reports it
            self.error = exc

    def stop(self):
        """Stop the thread and wait for it: its fd number must be free before another pty
        takes it (the fd of a closed pty is reused by the next open)."""
        self.stopped = True
        try:
            os.close(self.fd)
        except OSError:
            pass
        self.join(timeout=2.0)


# ---------------------------------------------------------------- the Android apps over adb

def adb_start_args(serial: str, role: str, extras: dict) -> list:
    """`adb -s <serial> shell am start -n <activity> -f 0x10008000 --es <extra> <value> ...`

    the extras of the two apps.  All extras are strings (`--es`): the apps read them
    with getStringExtra.
    the component is the app's activity (ADB_COMPONENTS) and the flags make a new instance
    in a cleared task, so that the extras reach the service of an app that is already running.
    """
    args = ["-s", serial, "shell", "am", "start", "-n", ADB_COMPONENTS[role], "-f", AM_FLAGS]
    for key, value in extras.items():
        if key not in EXTRA_NAMES:
            raise ValueError("extra %r is not one of the extras.md" % key)
        args += ["--es", key, str(value)]
    return args


def redact_args(args) -> list:
    """The command line with the value of every `--es` extra replaced by `***`.

    no message of the tool may carry the private key or the registry of the extras.
    """
    out, i = [], 0
    while i < len(args):
        out.append(args[i])
        if args[i] == "--es" and i + 2 < len(args):
            out += [args[i + 1], "***"]           # the name of the extra, never its value
            i += 3
            continue
        i += 1
    return out


class AppExtras:
    """The extras of one app start (the table)."""

    def __init__(self, role: str, demo: "ntl_protocol.Demo"):
        self.role = role
        self.demo = demo
        self.device_id = demo.battery_id if role == "battery" else demo.wired_id
        self.registry_hex = demo.registry().encode().hex()
        self.private_key_hex = (demo.doc["keys"]["d_battery"] if role == "battery"
                                else demo.doc["keys"]["d_wired"])
        self.platform_key_hex = demo.platform_pub.hex()
        self.values = {}

    def base(self) -> dict:
        return {"ntl.deviceId": self.device_id, "ntl.registry": self.registry_hex,
                "ntl.privateKey": self.private_key_hex, "ntl.platformKey": self.platform_key_hex}


def parse_app_lines(lines) -> list:
    """The app lines, read into dicts; the other lines are kept as ('other', text).

    the lines are the ones the apps print (`NtlLog` and the two services), not the ones an
    older simulated app printed: the start line `spec=1.0.0 role=.. device=.. registryVersion=N`,
    the payload line of the bench pattern, and the one answer line of each command:

        fetch outcome=OK number=7 bytes=12 sha256=<hex>
        fetch outcome=NOT_READY number=7 bytes=0 sha256=-
        outcome OK bytes=12 ms=214
        payload received: sender=202 bytes=12 sha256=<hex>
        payload delivered: battery=202 number=7 delivered=true
        registry changes: outcome=OK held=2
        NTL-RESULT role=wired id=101 peer=202 outcome=DELIVERED bytes=12 ms=214
        offer: battery=202 number=7 bytes=12
        offer withdrawn: battery=202 not ready
        offer refused: battery=202 outcome=BAD_STATE [reason=size]
        state WAIT_ACK->READ_FETCH peer=101     (a read for fetched data is sent: 'reading')
        state END_EXCHANGE->COOLDOWN peer=101   (the end of the exchange: 'ended')
        HELD written (28 octets)                (the ACK without a download, DEF-M-10: 'held';
                                                 the only line the parser counts that no
                                                 case reads as an answer)
    """
    out = []
    for text in lines:
        t = text.strip()
        m = re.search(r"spec=1\.0\.0 role=(\w+) device=(\d+) registryVersion=(\d+)", t)
        if m:
            out.append(("spec", {"role": m.group(1), "device": int(m.group(2)),
                                 "registryVersion": int(m.group(3))}))
            continue
        if re.search(r"state \w+->READ_FETCH peer=", t):
            out.append(("reading", {}))
            continue
        m = re.search(r"(fetch outcome=\w+ number=\d+ bytes=\d+ sha256=\S+)", t)
        if m:
            words = dict(w.split("=", 1) for w in m.group(1).split()[1:])
            out.append(("fetch", words))
            continue
        m = re.search(r"outcome (\w+) bytes=(\d+) ms=(\d+)", t)
        if m:
            out.append(("outcome", {"outcome": m.group(1), "bytes": int(m.group(2)),
                                    "ms": int(m.group(3))}))
            continue
        m = re.search(r"payload received: sender=(\d+) bytes=(\d+) sha256=(\S+)", t)
        if m:
            out.append(("received", {"sender": int(m.group(1)), "bytes": int(m.group(2)),
                                     "sha256": m.group(3)}))
            continue
        m = re.search(r"payload delivered: battery=(\d+) number=(\d+) delivered=(\w+)", t)
        if m:
            out.append(("delivered", {"battery": int(m.group(1)), "number": int(m.group(2)),
                                      "delivered": m.group(3) == "true"}))
            continue
        m = re.search(r"offer refused: battery=(\d+) outcome=(\w+)(?: reason=(\w+))?", t)
        if m:
            out.append(("offer_refused", {"battery": int(m.group(1)), "outcome": m.group(2),
                                          "reason": m.group(3) or "-"}))
            continue
        m = re.search(r"offer withdrawn: battery=(\d+) not ready", t)
        if m:
            out.append(("withdrawn", {"battery": int(m.group(1))}))
            continue
        m = re.search(r"offer: battery=(\d+) number=(\d+) bytes=(\d+)", t)
        if m:
            out.append(("offer", {"battery": int(m.group(1)), "number": int(m.group(2)),
                                  "bytes": int(m.group(3))}))
            continue
        m = re.search(r"registry changes: outcome=(\w+) held=(\d+)", t)
        if m:
            out.append(("changes", {"outcome": m.group(1), "held": int(m.group(2))}))
            continue
        m = HELD_LINE.search(t)
        if m:
            out.append(("held", {"how": m.group(1), "octets": int(m.group(2))}))
            continue
        m = re.search(r"payload: (\d+) octets of the bench pattern \(ntl\.payloadBytes\)", t)
        if m:
            out.append(("payload", {"bytes": int(m.group(1))}))
            continue
        m = re.search(r"NTL-RESULT role=(\w+) id=(\d+) peer=(\d+) outcome=(\w+) bytes=(\d+) "
                      r"ms=(\d+)", t)
        if m:
            out.append(("result", {"role": m.group(1), "id": int(m.group(2)),
                                   "peer": int(m.group(3)), "outcome": m.group(4),
                                   "bytes": int(m.group(5)), "ms": int(m.group(6))}))
            continue
        m = re.search(r"state \w+->COOLDOWN peer=(\d+)", t)
        if m:
            out.append(("ended", {"peer": int(m.group(1))}))
            continue
        out.append(("other", {"text": t}))
    return out


class AdbApp:
    """One simulated Android app: its extras, its log lines, on a SimWorld.

    The same two calls as AdbTool: `am_start(serial, role, extras)` and `logcat(serial)`.
    The extras are checked against the table, the command line is the one
    adb_start_args() builds, and the lines are the app's own (tag NTL).

    the lines and the payload are the ones the real apps print: the start line
    `spec=1.0.0 role=.. device=.. registryVersion=N` at each start, the bench pattern
    (`payload[i] = 0xA5 ^ (i & 0xFF)`, PayloadPattern.of) for `ntl.payloadBytes` and for the
    payload of an offer, and one answer line per command.
    """

    def __init__(self, world: SimWorld, demo: "ntl_protocol.Demo", role: str, serial: str = "sim0"):
        self.world = world
        self.demo = demo
        self.role = role
        self.serial = serial
        self.log = []
        self.seen = 0
        self.starts = []               # (role, extras) of every am start, for the tests

    def am_start(self, serial: str, role: str, extras: dict):
        if role != self.role:
            raise ValueError("this app is %s, not %s" % (self.role, role))
        argv = adb_start_args(serial, role, extras)
        if argv[:2] != ["-s", serial]:
            raise ValueError("adb argv without -s <serial>")
        self.starts.append(dict(extras))
        self.log.append("spec=1.0.0 role=%s device=%s registryVersion=%d" % (
            self.role, extras.get("ntl.deviceId", self._own_id()), self._regver()))
        if self.role == "battery":
            self._battery_app(extras)
        else:
            self._wired_app(extras)
        return "Starting: Intent { cmp=%s }" % ADB_COMPONENTS[role]

    def _own_id(self) -> str:
        return str(self.demo.battery_id if self.role == "battery" else self.demo.wired_id)

    def _regver(self) -> int:
        return (self.world.battery if self.role == "battery"
                else self.world.wired).registry.version

    def _battery_app(self, extras: dict):
        """the app submits only for a start that carries `ntl.send` (BatteryService.startFromExtras)."""
        if "ntl.payloadBytes" in extras:
            self.log.append("payload: %d octets of the bench pattern (ntl.payloadBytes)"
                            % int(extras["ntl.payloadBytes"]))
        if "ntl.send" not in extras:
            return
        n = int(extras.get("ntl.payloadBytes", 0))
        send = int(extras["ntl.send"])
        for _ in range(max(0, send)):
            r = self.world.submit(pattern(n))
            # the order of the real app (seen on the phone): the result of the push at
            # the ACK, then what was fetched, then the end of the exchange
            self.log.append("outcome %s bytes=%d ms=%d" % (r["outcome"], n, int(round(r["ms"]))))
            self.log.append("NTL-RESULT role=battery id=%d peer=%d outcome=%s bytes=%d ms=%d" % (
                self.demo.battery_id, self.demo.wired_id, r["outcome"], n,
                int(round(r["ms"]))))
            if r.get("held"):
                # REQ-M-65: the app's line for the ACK without a download (DEF-M-10)
                self.log.append("HELD %s (%d octets)" % (
                    "written" if self.world.binding.pulled else "sent", r["held"]))
            if r["pieces_fetch"]:
                self.log.append("state WAIT_ACK->READ_FETCH peer=%d" % self.demo.wired_id)
            for entry in r["fetched"]:
                outcome, number, payload = entry
                if outcome == "OK":
                    self.log.append("fetch outcome=OK number=%d bytes=%d sha256=%s" % (
                        number, len(payload), sha256_hex(payload)))
                else:
                    self.log.append("fetch outcome=%s number=%d bytes=0 sha256=-" % (
                        outcome, number))
            self.log.append("state END_EXCHANGE->COOLDOWN peer=%d" % self.demo.wired_id)

    def _wired_app(self, extras: dict):
        if "ntl.changes" in extras or "ntl.changesFile" in extras:
            if "ntl.changesFile" in extras:
                try:
                    with open(extras["ntl.changesFile"], "r", encoding="ascii") as fh:
                        text = "".join(fh.read().split())
                except OSError:
                    text = ""
            else:
                text = extras["ntl.changes"]
            data = bytes.fromhex(text) if text else b""
            outcome = self.world.wired.give_registry_changes(data)
            self.log.append("registry changes: outcome=%s held=%d" % (
                outcome, len(self.world.wired.registry.entries)))
        if "ntl.offerNumber" in extras:
            number = int(extras["ntl.offerNumber"])
            size = int(extras.get("ntl.offerSize", 0))
            if size < 0:
                self.world.wired.withdraw_offer(self.demo.battery_id)
                self.log.append("offer withdrawn: battery=%d not ready" % self.demo.battery_id)
            else:
                self.log.append("offer: battery=%d number=%d bytes=%d" % (
                    self.demo.battery_id, number, size))
                self.world.wired.offer(self.demo.battery_id, number, pattern(size))

    def note_exchange(self, r: dict):
        """The wired app's lines of one exchange (received, delivered)."""
        for sender, payload, _reg in r["received"]:
            self.log.append("payload received: sender=%d bytes=%d sha256=%s" % (
                sender, len(payload), sha256_hex(payload)))
        for bid, number, ok in r["delivered"]:
            self.log.append("payload delivered: battery=%d number=%d delivered=%s" % (
                bid, number, "true" if ok else "false"))

    def logcat(self, serial: str = None) -> list:
        new = self.log[self.seen:]
        self.seen = len(self.log)
        return list(new)


LOG_TIME = re.compile(r"^(\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\s")


def new_lines(before: list, dump: list) -> list:
    """The lines of `dump` that are newer than the dump `before`, by their time stamps.

    The log of a phone is no list that only grows: when it is full (256 KiB on the Motorola; one
    push of 65,535 octets logs 100 KiB) the oldest lines drop out, and repeated lines are dropped
    from the middle. A count of lines, or a comparison of whole dumps, took old answers for new
    ones (found on the phone). The time stamp of a line does not depend on that; of
    the lines with the very last stamp, those already read are left out. A log without time stamps
    (the fake `adb` of the tests) only grows and is counted.
    """
    if not before:
        return list(dump)
    stamps = [m.group(1) for m in map(LOG_TIME.match, before) if m]
    if not stamps:
        return dump[len(before):] if len(dump) >= len(before) else list(dump)
    last = max(stamps)
    read = [line for line in before if line.startswith(last)]
    out = []
    for line in dump:
        m = LOG_TIME.match(line)
        if m is None or m.group(1) < last:
            continue
        if m.group(1) == last and line in read:
            read.remove(line)
            continue
        out.append(line)
    return out


class AdbTool:
    """`adb` as a subprocess: the phones of the bench.

    `logcat` keeps a cursor per serial number and returns only the NTL lines that no
    earlier call returned.  The phone's log buffer keeps every old line and `logcat -d` prints
    all of it; an old line must never be taken for the answer to a new command.
    """

    def __init__(self, adb: str = "adb", timeout: float = 20.0):
        self.adb = adb
        self.timeout = timeout
        self.seen = {}                 # serial -> the raw NTL lines of the last dump

    def _run(self, args) -> str:
        try:
            proc = subprocess.run([self.adb] + args, capture_output=True, text=True,
                                  timeout=self.timeout)
        except FileNotFoundError as exc:
            raise ConsoleError("adb not found: %s (%s)" % (self.adb, exc))
        except subprocess.TimeoutExpired:
            # redact_args: the value of every --es extra (the private key, the registry) stays
            # out of every message of the tool
            raise ConsoleError("adb timed out: adb %s" % " ".join(redact_args(args)))
        return proc.stdout + proc.stderr

    def am_start(self, serial: str, role: str, extras: dict) -> str:
        """`am start` of the app's activity; a refusal of the platform is an error."""
        text = self._run(adb_start_args(serial, role, extras))
        first = next((line.strip() for line in text.splitlines() if line.strip()), "")
        if re.search(r"^\s*(Error|Exception|java\.[\w.$]*Exception)", text, re.M) \
                or "does not exist" in text:
            raise ConsoleError("am start of the %s app refused: %s" % (role, first))
        if "brought to the front" in text:
            raise ConsoleError(
                "am start of the %s app: the activity was already open and came to the front "
                "without the extras (the flags of `am start` were not taken): %s" % (role, first))
        return text

    def logcat(self, serial: str) -> list:
        """The NTL lines of the log that no earlier call for this serial has returned."""
        text = self._run(["-s", serial, "logcat", "-d", "-s", LOG_TAG + ":I"])
        dump = [line for line in text.splitlines() if re.search(r"NTL\s*:", line)]
        fresh = new_lines(self.seen.get(serial, []), dump)
        if dump:
            self.seen[serial] = dump
        return [re.search(r"NTL\s*:\s?(.*)$", line).group(1) for line in fresh]
