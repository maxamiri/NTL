#!/usr/bin/env python3
"""Interoperation matrix from bench logs (step 5).

Reads log files (logcat of the phones, the console of the DK, the output of the
host peers, in any mix and in any number) and prints the table wired x battery
with the accepted, failed and outcome counts of every pair — one column per
side — and any payload that was accepted twice.

One column per side : a session is recorded
once by the wired device (outcome ACCEPTED, or another outcome of its state
machine) and once by the battery device (outcome OK, or another); the two are
never added together. A pair whose two sides' counts differ is marked MISMATCH
in the note column (a message acknowledged but not delivered, or the reverse).
A side no given log covers prints "no log", not 0.

It does not drive a device. It reads only files.

The result lines it knows (the ones the three implementations print):

  Android (logcat, tag NTL; Common/NtlLog.kt):
    NTL-RESULT role=wired id=101 peer=202 outcome=ACCEPTED bytes=12 ms=632
    NTL-RESULT role=battery id=202 peer=101 outcome=OK bytes=8 ms=412
    (peer=0 when no peer is known: outcome IDLE, SETUP, DISCONNECTED, RADIO)

  DK console, wired role (app_wired.c):
    NTL KEYS: device 101 is a wired entry; 2 entries, registry version 1
    NTL WIRED: DATA delivered: sender_id=202 payload_len=12
    NTL WIRED: status notification sent (0x03)          <- a rejected DATA
    NTL WIRED: timer IDLE expired (10000 ms)

  DK console, battery role (app_battery.c):
    NTL KEYS: device 201 is a battery entry; 7 entries, registry version 1
    NTL BATTERY: connecting to device_id=101
    NTL BATTERY: outcome OK (0x0000)                     <- 0x0000 is OK

  host wired peer (tools/ntl_wired_peer.py):
    WIRED PEER: ready on /org/bluez/hci0: advertising device 103, ...
    [--] DATA accepted: sender_id=204 payload_len=7 payload=4e544c2d463242
    [--] DATA rejected: status 0x03 (BAD_STATE)
    WIRED PEER: exchange 1 OK | WIRED PEER: exchange 1 FAIL <reason>

  host battery peer (tools/ntl_peer.py):
    [--] demo keys: battery 202, wired 101, K_BW ..., K_WB ...
    [--] bench keys: battery 204, wired 103 (...)
    [--] payload (12 octets): 000102...
    [--] exchange 1 OK | PEER FAIL <reason>

Accepted = the outcome name ACCEPTED (wired side) or OK (battery side), and the
`DATA delivered` / `DATA accepted` lines. Every other outcome is failed.

The sides of a record line: an `NTL-RESULT role=wired` line, a `NTL WIRED:`
line and the wired peer's lines are the wired side; an `NTL-RESULT
role=battery` line, a `NTL BATTERY: outcome` line and the battery peer's lines
are the battery side. Which logs cover which device is read from the identity
lines (`NTL KEYS: device N is a wired|battery entry`, `WIRED PEER: ready …
advertising device N`, the wired peer's `bench identity` line, the battery
peer's `keys: battery B, wired W`, the apps' `config own=N …`) and from the
records themselves.

Payloads: the payload octets are printed only by the host peers
(ntl_wired_peer.py `payload=<hex>`, ntl_peer.py `payload (n octets): <hex>`);
the firmware and the apps never print the payload (REQ-A-19). "A payload
accepted twice" is therefore decided on the lines that carry the payload: the
same octets in more than one accepted result. ntl_peer.py gives every exchange
of a series its own payload (the exchange counter in the first octets), so a
duplicate is a real double acceptance; one payload accepted by two different
wired devices is flagged `DUPLICATE ACCEPTANCE`.

Use:

    python3 tools/bench_matrix.py logcat-wired.txt logcat-battery.txt dk-wired.log dk-battery.log peer-103.log peer-204.log

A log file that is given but cannot be read is reported (`MISSING ...`) and
makes the exit code 1; the other files are still read and the table printed.
"""

import argparse
import re
import sys

ACCEPTED_NAMES = ("ACCEPTED", "OK")
KNOWN_OUTCOMES = (
    "ACCEPTED",
    "UNSUPPORTED_VERSION",
    "UNKNOWN_DEVICE",
    "DISCONNECTED",
    "BAD_STATE",
    "BAD_NONCE",
    "BAD_TAG",
    "TOO_LARGE",
    "CANCELLED",
    "PROTOCOL",
    "TIMEOUT",
    "RADIO",
    "SETUP",
    "IDLE",
    "OK",
)
STATUS_NAMES = {0x01: "BAD_TAG", 0x02: "UNKNOWN_DEVICE", 0x03: "BAD_STATE"}

RE_NTL_RESULT = re.compile(r"NTL-RESULT\s+(.*)$")
RE_KV = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=([^\s]+)")
RE_KEYS = re.compile(r"NTL KEYS: device (\d+) is a (wired|battery) entry")
RE_WIRED_DELIVERED = re.compile(r"NTL WIRED: DATA delivered: sender_id=(\d+) payload_len=(\d+)")
RE_WIRED_STATUS = re.compile(r"NTL WIRED: status notification sent \(0x([0-9a-fA-F]{2})\)")
RE_WIRED_TIMER = re.compile(r"NTL WIRED: timer (SETUP|IDLE) expired")
RE_DK_CONNECTING = re.compile(r"NTL BATTERY: connecting to device_id=(\d+)")
RE_DK_OUTCOME = re.compile(r"NTL BATTERY: outcome (\w+) \(0x([0-9a-fA-F]{4})\)")
RE_PEER_KEYS = re.compile(r"\[--\] (?:demo|bench) keys: battery (\d+), wired (\d+)")
RE_PEER_PAYLOAD = re.compile(r"\[--\] payload \((\d+) octets\): ([0-9a-fA-F]*)\s*$")
RE_PEER_EXCHANGE_START = re.compile(r"\[--\] exchange (\d+) of (\d+)")
RE_PEER_EXCHANGE_OK = re.compile(r"\[--\] exchange (\d+) OK\b")
RE_PEER_FAIL = re.compile(r"PEER FAIL\s*(.*)$")
RE_WPEER_READY = re.compile(r"WIRED PEER: ready on .*: advertising device (\d+)")
RE_WPEER_IDENTITY = re.compile(r"\[--\] bench identity: device (\d+), registry version")
RE_CONFIG_OWN = re.compile(r"config own=(\d+)\b")
RE_WPEER_START = re.compile(r"\[--\] connected .*; exchange (\d+) started")
RE_WPEER_ACCEPTED = re.compile(
    r"\[--\] DATA accepted: sender_id=(\d+) payload_len=(\d+)(?: payload=([0-9a-fA-F]*))?"
)
RE_WPEER_REJECTED = re.compile(r"\[--\] DATA rejected: status 0x([0-9a-fA-F]{2}) \(([A-Z_]+)\)")
RE_WPEER_OK = re.compile(r"WIRED PEER: exchange (\d+) OK\b")
RE_WPEER_FAIL = re.compile(r"WIRED PEER: exchange (\d+) FAIL\s*(.*)$")


class Record:
    """One result line: the pair (wired, battery), the side that logged it, the outcome and the payload.

    `side` is "wired" for a line the wired device's log carries (its accepted
    outcome `ACCEPTED` or another outcome) and "battery" for one of the battery
    device's log (its outcome `OK` or another). The two sides are counted apart
    : one session appears once on each side.
    """

    __slots__ = ("wired", "battery", "side", "outcome", "accepted", "payload", "source", "line_no")

    def __init__(self, wired, battery, side, outcome, payload, source, line_no):
        self.wired = int(wired)
        self.battery = int(battery)
        self.side = side
        self.outcome = str(outcome)
        self.accepted = self.outcome in ACCEPTED_NAMES
        self.payload = payload  # hex text, or None when the line does not carry the payload
        self.source = source
        self.line_no = line_no

    def where(self):
        return "%s:%d" % (self.source, self.line_no)


def outcome_from_text(text: str) -> str:
    """The outcome name inside a reason text (e.g. 'TIMEOUT'), else FAIL."""
    pattern = r"\b(" + "|".join(sorted(KNOWN_OUTCOMES, key=len, reverse=True)) + r")\b"
    found = re.search(pattern, text or "")
    return found.group(1) if found else "FAIL"


def parse_result_fields(rest: str):
    """The key=value fields of an NTL-RESULT line."""
    return {key: value for key, value in RE_KV.findall(rest)}


class LogParser:
    """Parses one log file line by line into Records.

    `covers` collects the (side, device id) pairs this log speaks for: from its
    identity lines (`NTL KEYS: device N is a wired|battery entry`, `WIRED PEER:
    ready … advertising device N`, the wired peer's `bench identity` line, the
    battery peer's `demo|bench keys: battery B, wired W`, the apps'
    `config own=N …`) and from the records it produced. A cell of the matrix
    whose wired (or battery) device is not covered by any given log prints
    "no log" for that side instead of 0.
    """

    def __init__(self, source):
        self.source = source
        self.records = []
        self.covers = set()
        self.state = {
            "wired": 0,  # the wired device of the DK/peer whose lines are being read
            "battery": 0,  # the battery device of the DK/peer whose lines are being read
            "dk_target": 0,  # NTL BATTERY: connecting to device_id=N
            "payload": None,  # the battery peer's payload (hex)
            "peer_recorded": False,  # a result of this exchange was already recorded (battery peer)
            "wpeer_recorded": False,  # a result of this exchange was already recorded (wired peer)
        }

    def cover(self, side, device_id):
        if int(device_id) != 0:
            self.covers.add((side, int(device_id)))

    def add(self, wired, battery, side, outcome, payload, line_no):
        record = Record(wired, battery, side, outcome, payload, self.source, line_no)
        self.records.append(record)
        self.cover(side, wired if side == "wired" else battery)
        return record

    def feed(self, line: str, line_no: int):
        st = self.state

        match = RE_NTL_RESULT.search(line)
        if match:
            fields = parse_result_fields(match.group(1))
            role = fields.get("role", "")
            outcome = fields.get("outcome", "FAIL")
            own = fields.get("id", "0")
            peer = fields.get("peer", "0")
            if role == "wired":
                self.add(own, peer, "wired", outcome, None, line_no)
            elif role == "battery":
                self.add(peer, own, "battery", outcome, None, line_no)
            return True

        match = RE_KEYS.search(line)
        if match:
            device_id, role = int(match.group(1)), match.group(2)
            st["wired" if role == "wired" else "battery"] = device_id
            self.cover(role, device_id)
            return True

        match = RE_CONFIG_OWN.search(line)
        if match:
            # The apps' configuration line: the wired app logs "advertising=" and
            # "payload_octets=", the battery app "scan=" and the scan policy.
            device_id = int(match.group(1))
            if "advertising=" in line or "payload_octets=" in line:
                self.cover("wired", device_id)
            elif "scan=" in line:
                self.cover("battery", device_id)
            return True

        match = RE_WIRED_DELIVERED.search(line)
        if match:
            self.add(st["wired"], int(match.group(1)), "wired", "ACCEPTED", None, line_no)
            return True

        match = RE_WIRED_STATUS.search(line)
        if match:
            code = int(match.group(1), 16)
            self.add(st["wired"], 0, "wired", STATUS_NAMES.get(code, "0x%02x" % code), None, line_no)
            return True

        match = RE_WIRED_TIMER.search(line)
        if match:
            self.add(st["wired"], 0, "wired", match.group(1), None, line_no)
            return True

        match = RE_DK_CONNECTING.search(line)
        if match:
            st["dk_target"] = int(match.group(1))
            return True

        match = RE_DK_OUTCOME.search(line)
        if match:
            self.add(st["dk_target"], st["battery"], "battery", match.group(1), None, line_no)
            return True

        match = RE_PEER_KEYS.search(line)
        if match:
            st["battery"] = int(match.group(1))
            st["wired"] = int(match.group(2))
            self.cover("battery", st["battery"])
            return True

        match = RE_PEER_PAYLOAD.search(line)
        if match:
            st["payload"] = match.group(2).lower() if match.group(2) else ""
            return True

        match = RE_PEER_EXCHANGE_START.search(line)
        if match:
            st["peer_recorded"] = False
            return True

        match = RE_PEER_EXCHANGE_OK.search(line)
        if match:
            if not st["peer_recorded"]:
                st["peer_recorded"] = True
                self.add(st["wired"], st["battery"], "battery", "OK", st["payload"], line_no)
            return True

        match = RE_PEER_FAIL.search(line)
        if match:
            if not st["peer_recorded"]:
                st["peer_recorded"] = True
                self.add(
                    st["wired"], st["battery"], "battery", outcome_from_text(match.group(1)), st["payload"], line_no
                )
            return True

        match = RE_WPEER_READY.search(line)
        if match:
            st["wired"] = int(match.group(1))
            self.cover("wired", st["wired"])
            return True

        match = RE_WPEER_IDENTITY.search(line)
        if match:
            st["wired"] = int(match.group(1))
            self.cover("wired", st["wired"])
            return True

        match = RE_WPEER_START.search(line)
        if match:
            st["wpeer_recorded"] = False
            return True

        match = RE_WPEER_ACCEPTED.search(line)
        if match:
            payload = None if match.group(3) is None else match.group(3).lower()
            st["wpeer_recorded"] = True
            self.add(st["wired"], int(match.group(1)), "wired", "ACCEPTED", payload, line_no)
            return True

        match = RE_WPEER_REJECTED.search(line)
        if match:
            st["wpeer_recorded"] = True
            self.add(st["wired"], 0, "wired", match.group(2), None, line_no)
            return True

        match = RE_WPEER_OK.search(line)
        if match:
            if not st["wpeer_recorded"]:
                st["wpeer_recorded"] = True
                self.add(st["wired"], 0, "wired", "ACCEPTED", None, line_no)
            return True

        match = RE_WPEER_FAIL.search(line)
        if match:
            if not st["wpeer_recorded"]:
                st["wpeer_recorded"] = True
                self.add(st["wired"], 0, "wired", outcome_from_text(match.group(2)), None, line_no)
            return True

        return False

    def parse_text(self, text: str):
        for line_no, line in enumerate(text.splitlines(), start=1):
            self.feed(line, line_no)
        return self.records


def read_logs(paths):
    """(records, covered, missing) from the given log files; missing = [(path, reason)].

    `covered` is the set of (side, device id) pairs the logs speak for: a cell
    of the matrix is printed per side, and a side no given log covers prints
    "no log" instead of 0 .
    """
    records = []
    covered = set()
    missing = []
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            missing.append((path, str(exc)))
            continue
        parser = LogParser(path)
        records.extend(parser.parse_text(text))
        covered |= parser.covers
    return records, covered, missing


def aggregate(records):
    """{(wired, battery): {"wired": {"accepted", "failed", "outcomes"}, "battery": {...}}}

    One column per side: the wired device's log records its outcome (ACCEPTED
    or another) and the battery device's log its own (OK or another); the two
    are never added together.
    """
    cells = {}
    for record in records:
        key = (record.wired, record.battery)
        sides = cells.setdefault(
            key,
            {
                "wired": {"accepted": 0, "failed": 0, "outcomes": {}},
                "battery": {"accepted": 0, "failed": 0, "outcomes": {}},
            },
        )
        side = sides[record.side]
        if record.accepted:
            side["accepted"] += 1
        else:
            side["failed"] += 1
        side["outcomes"][record.outcome] = side["outcomes"].get(record.outcome, 0) + 1
    return cells


def duplicate_payloads(records):
    """[(payload_hex, [accepted records])] for payloads accepted more than once."""
    seen = {}
    for record in records:
        if record.accepted and record.payload is not None:
            seen.setdefault(record.payload, []).append(record)
    duplicates = [(payload, items) for payload, items in seen.items() if len(items) > 1]
    duplicates.sort(key=lambda item: (-len(item[1]), item[0]))
    return duplicates


def format_outcomes(outcomes):
    return ", ".join("%s=%d" % (name, outcomes[name]) for name in sorted(outcomes))


def cell_note(wired, battery, cell, covered):
    """The note of one cell: a mismatch of the two sides, or the side without a log."""
    if wired == 0 or battery == 0:
        return "no %s id in the line" % ("wired" if wired == 0 else "battery")
    has_wired = ("wired", wired) in covered
    has_battery = ("battery", battery) in covered
    if not (has_wired and has_battery):
        missing = []
        if not has_wired:
            missing.append("wired")
        if not has_battery:
            missing.append("battery")
        return "no %s log" % " and ".join(missing)
    w, b = cell["wired"], cell["battery"]
    differences = []
    if w["accepted"] != b["accepted"]:
        differences.append("accepted %d vs %d" % (w["accepted"], b["accepted"]))
    if w["failed"] != b["failed"]:
        differences.append("failed %d vs %d" % (w["failed"], b["failed"]))
    if differences:
        return "MISMATCH " + "; ".join(differences)
    return "ok"


def render_table(cells, covered):
    rows = sorted({wired for wired, _battery in cells})
    columns = sorted({battery for _wired, battery in cells})
    headers = [
        "wired",
        "battery",
        "w_acc",
        "w_fail",
        "w_outcomes",
        "b_acc",
        "b_fail",
        "b_outcomes",
        "note",
    ]
    table = []
    for wired in rows:
        for battery in columns:
            cell = cells.get((wired, battery))
            if cell is None:
                continue
            has_wired = wired != 0 and ("wired", wired) in covered
            has_battery = battery != 0 and ("battery", battery) in covered
            row = [str(wired), str(battery)]
            if has_wired:
                row += [str(cell["wired"]["accepted"]), str(cell["wired"]["failed"]), format_outcomes(cell["wired"]["outcomes"]) or "-"]
            else:
                row += ["no log", "no log", "-"]
            if has_battery:
                row += [str(cell["battery"]["accepted"]), str(cell["battery"]["failed"]), format_outcomes(cell["battery"]["outcomes"]) or "-"]
            else:
                row += ["no log", "no log", "-"]
            row.append(cell_note(wired, battery, cell, covered))
            table.append(row)
    if not table:
        return ["(no result line in the given logs)"]
    widths = [len(h) for h in headers]
    for row in table:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))
    lines = ["  ".join(h.ljust(width) for h, width in zip(headers, widths)).rstrip()]
    lines.append("  ".join("-" * width for width in widths))
    for row in table:
        lines.append("  ".join(part.ljust(width) for part, width in zip(row, widths)).rstrip())
    return lines


def render_payloads(records):
    accepted_with = [r for r in records if r.accepted and r.payload is not None]
    accepted_without = [r for r in records if r.accepted and r.payload is None]
    lines = []
    duplicates = duplicate_payloads(records)
    if duplicates:
        lines.append("payload accepted twice:")
        for payload, items in duplicates:
            wired_ids = sorted({r.wired for r in items})
            battery_ids = sorted({r.battery for r in items})
            kinds = []
            if len(wired_ids) > 1:
                kinds.append("%d wired devices: DUPLICATE ACCEPTANCE" % len(wired_ids))
            if len(battery_ids) > 1:
                kinds.append("%d battery devices" % len(battery_ids))
            if not kinds:
                kinds.append("same wired device and battery: a resubmission, or a replay that was accepted")
            lines.append(
                "  %s (%d octets): accepted %d time(s); wired %s; battery %s  [%s]"
                % (
                    payload if payload else "(empty)",
                    len(payload) // 2,
                    len(items),
                    ", ".join(str(i) for i in wired_ids),
                    ", ".join(str(i) for i in battery_ids),
                    "; ".join(kinds),
                )
            )
            for item in items:
                lines.append("      %s  wired %d battery %d" % (item.where(), item.wired, item.battery))
    else:
        lines.append("payload accepted twice: none")
    lines.append(
        "accepted result lines that carry the payload octets: %d; without them: %d "
        "(the firmware and the apps do not print the payload, REQ-A-19)" % (len(accepted_with), len(accepted_without))
    )
    return lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Print the interoperation matrix wired x battery (and any payload accepted twice) from bench log files"
    )
    parser.add_argument("logs", nargs="+", metavar="LOG", help="a log file: phone logcat, DK console, peer output")
    args = parser.parse_args(argv)

    records, covered, missing = read_logs(args.logs)
    cells = aggregate(records)

    print("bench_matrix: %d log file(s), %d result line(s)" % (len(args.logs), len(records)))
    for path, reason in missing:
        print("MISSING %s: %s" % (path, reason))
    by_source = {}
    for record in records:
        by_source[record.source] = by_source.get(record.source, 0) + 1
    for path in args.logs:
        if path in by_source:
            print("  %s: %d result line(s)" % (path, by_source[path]))
    if covered:
        print("  sides covered: wired %s; battery %s" % (
            ", ".join(str(i) for _s, i in sorted(covered) if _s == "wired") or "-",
            ", ".join(str(i) for _s, i in sorted(covered) if _s == "battery") or "-",
        ))

    print()
    for line in render_table(cells, covered):
        print(line)
    print()
    print("w_acc/w_fail/w_outcomes: the wired device's log (ACCEPTED and the other outcomes);")
    print("b_acc/b_fail/b_outcomes: the battery device's log (OK and the other outcomes) - one column")
    print("per side, never added together")
    print("MISMATCH: the two sides' counts differ for the pair (a message acknowledged but not")
    print("delivered, or the reverse); no log: no given log covers that side; -: nothing on that side")
    print()
    for line in render_payloads(records):
        print(line)

    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
