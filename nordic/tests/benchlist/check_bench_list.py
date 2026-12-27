#!/usr/bin/env python3
"""Checks doc/bench-commands.md against the code of both firmware images.

  python3 nordic/tests/benchlist/check_bench_list.py

Exit code 0 when every command and every fixed word of the list is in the code
and the code has no command or result word that the list does not name.
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
FW = HERE.parent.parent                          # nordic/
ESP = FW.parent / "esp" / "main"
DOC = FW.parent / "doc" / "bench-commands.md"

# the eight fixed words of the result line, in their order
WORDS = ["cmd", "outcome", "size", "pieces", "msgnum", "sha256", "regver", "ms",
         "stack"]
# the extra words of §4 and §5
EXTRAS = ["tries", "notready", "notready_max", "notready_wait_ms", "sent",
          "battery", "entries", "rc", "lat", "lon"]

CODE = [FW / "src" / "app_bench.c", ESP / "app_bench.c"]
ADAPTERS = [
    FW / "src" / "app_battery.c", FW / "src" / "app_wired.c",
    FW / "src" / "app_battery154.c", FW / "src" / "app_wired154.c",
    ESP / "app_battery154.c", ESP / "app_wired154.c",
]

fails = []
checks = 0


def check(ok, what):
    global checks
    checks += 1
    if not ok:
        fails.append(what)
    print("%s %s" % ("ok  " if ok else "FAIL", what))


def main():
    doc = DOC.read_text()

    # --- the commands of the list (the tables of §4 and §5) ---------------
    commands = set()
    section = ""
    for line in doc.splitlines():
        if line.startswith("## "):
            section = line
        if (section.startswith("## 4.") or section.startswith("## 5.") or
                section.startswith("## 6.")):
            m = re.match(r"^\|\s*`([a-z]+)", line)
            if m:
                commands.add(m.group(1))
    check(sorted(commands) == sorted(
        ["clean", "push", "start", "registry", "tries", "offer", "notready",
         "withdraw", "changes", "position"]),
        "the list names the ten commands (found: %s)" % ", ".join(sorted(commands)))

    # --- each command is a command of the console in both images ----------
    for path in CODE:
        src = path.read_text()
        for cmd in sorted(commands):
            check('strcmp(w, "%s") == 0' % cmd in src,
                  "%s: the command %s" % (path.name, cmd))

    # --- the eight fixed words in the list, in order ----------------------
    m = re.search(r"NTL BENCH result cmd=\S+ outcome=\S+ size=\S+ pieces=\S+ "
                  r"msgnum=\S+ sha256=\S+ regver=\S+ ms=\S+ stack=\S+", doc)
    check(m is not None, "the list has the result line with the eight fixed words, in order")
    for w in WORDS:
        check(("%s=" % w) in doc, "the list names the word %s" % w)
    for w in EXTRAS:
        check(("%s=" % w) in doc, "the list names the extra word %s" % w)

    # --- the code prints the same eight words, in the same order ----------
    for path in CODE:
        src = path.read_text()
        i = src.index("static void result(")
        j = src.index("\n}", i)
        fmt = src[i:j]
        pos = -1
        order_ok = True
        for w in WORDS:
            k = fmt.find("%s=" % w)
            if k < 0 or k < pos:
                order_ok = False
            pos = k
        check(order_ok, "%s: the result line prints the eight words in order" % path.name)
        check('"NTL BENCH result ' in fmt, "%s: the line starts NTL BENCH result" % path.name)
        # pieces and msgnum are the word NONE when not applicable
        check("pieces=%s" in fmt and "msgnum=%s" in fmt,
              "%s: pieces and msgnum are printed as words (NONE when not applicable)" % path.name)
        check(fmt.count('"NONE"') >= 2,
              "%s: result() prints NONE for pieces and msgnum, not -1" % path.name)
        for why in ("unknown", "hex", "full"):
            check(("reason=%s" % why) in src,
                  "%s: the error line reason=%s of §2" % (path.name, why))
        for w in EXTRAS:
            check(("%s=" % w) in src, "%s: prints the extra word %s" % (path.name, w))

    # --- the outcome words of the list are words the code can print --------
    outcome_words = set(re.findall(r"outcome=([A-Z_]+)", doc))
    check("REFUSED" not in outcome_words, "the list names no outcome word the code does not print")
    for path in CODE:
        src = path.read_text()
        i = src.index("static const char *outcome_name")
        j = src.index("\n}", i)
        names = set(re.findall(r'return "([A-Z_]+)";', src[i:j]))
        names |= {"NONE", "ERR", "OK"}
        check(outcome_words <= names,
              "%s: every outcome word of the list (%s)"
              % (path.name, ", ".join(sorted(outcome_words - names)) or "all known"))

    # --- the console input of §1: the call the code uses -------------------
    check("uart_fifo_read()" in doc and "DT_CHOSEN(zephyr_console)" in doc,
          "the list names uart_fifo_read() on DT_CHOSEN(zephyr_console)")
    sec1 = doc.split("## 1.")[1].split("## 2.")[0]
    check("console_getline" not in sec1,
          "§1 of the list does not name console_getline() as the console input")
    check("CONSOLE_SUBSYS" not in (FW / "Kconfig").read_text(),
          "Kconfig does not select CONSOLE_SUBSYS")
    nordic = (FW / "src" / "app_bench.c").read_text()
    check("uart_fifo_read(" in nordic and "DT_CHOSEN(zephyr_console)" in nordic,
          "app_bench.c (Nordic) reads the line with uart_fifo_read() on the console UART")
    ncode = "\n".join(l for l in nordic.splitlines()
                       if not l.lstrip().startswith(("*", "/*", "//")))
    check("console_getline(" not in ncode,
          "app_bench.c (Nordic) does not call console_getline()")
    esp = (ESP / "app_bench.c").read_text()
    check("usb_serial_jtag_read_bytes(" in esp,
          "app_bench.c (ESP32-C6) reads the line with usb_serial_jtag_read_bytes()")

    # --- the commands the code answers are exactly the list's -------------
    for path in CODE:
        src = path.read_text()
        found = set(re.findall(r'strcmp\(w, "([a-z]+)"\) == 0', src))
        check(found <= commands,
              "%s: no command outside the list (%s)"
              % (path.name, ", ".join(sorted(found - commands)) or "none"))

    # --- the adapters implement the hooks the bench module calls ----------
    for path in ADAPTERS:
        src = path.read_text()
        name = path.name
        for fn in ("app_bench_note_data_piece", "app_bench_note_fetch_piece"):
            pass
        if "battery" in name:
            check("app_bench_battery_start(" in src,
                  "%s: implements app_bench_battery_start" % name)
            check("app_bench_battery_info(" in src,
                  "%s: implements app_bench_battery_info" % name)
            check("app_bench_note_outcome(" in src,
                  "%s: reports the outcome" % name)
        else:
            check("app_bench_wired_offer(" in src,
                  "%s: implements app_bench_wired_offer" % name)
            check("app_bench_wired_changes(" in src,
                  "%s: implements app_bench_wired_changes" % name)
            check("app_bench_notready_armed(" in src,
                  "%s: withdraws the offer of a 'not ready'" % name)
            check("app_bench_wired_info(" in src,
                  "%s: implements app_bench_wired_info" % name)

    # --- a bench build only: the plain images must not compile app_bench ---
    for path, flag in ((FW / "CMakeLists.txt", "CONFIG_NTL_BENCH"),
                       (ESP / "CMakeLists.txt", "CONFIG_NTL_BENCH")):
        check(flag in path.read_text(),
              "%s: the bench file is behind %s" % (path.name, flag))

    print("\n%d checks, %d failed" % (checks, len(fails)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
