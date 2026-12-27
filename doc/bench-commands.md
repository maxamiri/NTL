# Test commands over the serial console

Firmware built with `CONFIG_NTL_BENCH=y` accepts these commands, one per line. The Nordic and the
ESP32-C6 images have the same commands and print the same lines.
`nordic/tests/benchlist/check_bench_list.py` checks this list against the code.

## 1. Build option

| | Nordic | ESP32-C6 |
|---|---|---|
| option | `CONFIG_NTL_BENCH=y` | `CONFIG_NTL_BENCH=y` |
| source | `nordic/src/app_bench.c` | `esp/main/app_bench.c` |
| console input | `uart_fifo_read()` in the receive interrupt of the console UART, `DEVICE_DT_GET(DT_CHOSEN(zephyr_console))`, into a buffer of 2048 octets | `usb_serial_jtag_read_bytes()` on the USB port of the chip (the console of `sdkconfig.defaults`), with its driver |

The plain images (`CONFIG_NTL_BENCH=n`, the default) do **not** compile
`app_bench.c` and have none of these commands.

In a bench build the automatic submit loop of the battery role is off (the
`start` command is the only thing that submits) and the battery role does not
submit anything at start. Everything else (broadcast, scan, the exchange) is the
ordinary code.

## 2. Line format

One command per line, words separated by single spaces, terminated by LF or CRLF.
At most 96 octets of command text (the `changes` body is given in several lines,
see §5). Three error lines exist (`NTL BENCH error cmd=<cmd> reason=<why>`):

| Line | When |
|---|---|
| `NTL BENCH error cmd=<word> reason=unknown` | a line that starts with no known command |
| `NTL BENCH error cmd=changes reason=hex` | a line of the `changes` body that is not an even number of hex digits (the line is dropped) |
| `NTL BENCH error cmd=changes reason=full` | a line of the `changes` body that would take the list over 1024 octets (printed once; the rest of the list is dropped, and `changes end` answers `outcome=ERR rc=-6`) |

**Every command prints exactly one result line** and nothing else on the bench's
own account. The line has eight fixed words in this order, then the extra words
of the command (§4, §5):

```
NTL BENCH result cmd=<cmd> outcome=<name> size=<n> pieces=<k> msgnum=<m> sha256=<hex> regver=<v> ms=<d> stack=<bytes> [extras]
```

| Word | Meaning |
|---|---|
| `cmd` | the command that printed the line: `clean`, `push`, `start`, `registry`, `tries`, `offer`, `notready`, `withdraw`, `changes`, `position` |
| `outcome` | `OK`, the outcome names of REQ-S-8 (`BAD_TAG`, `UNKNOWN_DEVICE`, `BAD_STATE`, `BAD_NONCE`, `UNSUPPORTED_VERSION`, `NOT_READY`, `TIMEOUT`, `DISCONNECTED`, `CANCELLED`, `RADIO`, `PROTOCOL`), `ERR` (a negative return code of the core; `rc=-<n>` in the extras), or `NONE` (not applicable to this command) |
| `size` | octets of the payload of the command: the pushed, offered or withdrawn payload; the octets of the signed-change list for `changes`; `0` when the command has no payload |
| `pieces` | number of pieces of the data message of the exchange the command is about, as the adapter handed them to (battery) or took them from (wired) the binding; `NONE` when no exchange took place |
| `msgnum` | the message number: the ACK's number on the battery (0 when the ACK carried `0`), the offered number on the wired device; `NONE` when there is none |
| `sha256` | SHA-256 of the payload in lower-case hex (64 characters), computed with `ntl_sha256`; `-` when the command has no payload |
| `regver` | the version of this device's registry (DEF-R-3) at the moment the line is printed |
| `ms` | duration of the command in ms, measured from the command to its result (`0` for the commands that return at once) |
| `stack` | the lowest free stack of the thread that runs the command, in bytes, at the moment the line is printed (`k_thread_stack_space_get` on Nordic, `uxTaskGetStackHighWaterMark` on ESP32-C6) |

## 3. The payload pattern (both roles)

A payload of `n` octets, `n = 0 … 65 535`, has `payload[i] = 0xA5 ^ (i & 0xFF)`
(`i` from 0 to `n-1`). Nothing of it is secret (`REQ-A-19`: the payload is opaque
to the protocol). `sha256=` of the line is the SHA-256 of exactly these octets.

## 4. Battery role commands (`CONFIG_NTL_ROLE_BATTERY`)

| Command | What it does |
|---|---|
| `push <n>` | make the payload of the next `start` `n` octets of the pattern, `0 ≤ n ≤ 65 535`. Larger `n`: `outcome=ERR rc=-1`. |
| `start` | submit the pushed payload (`ntl_battery_submit`) and wait for the one outcome of REQ-S-10; blocks until the exchange is over. The line is printed after the outcome. |
| `registry` | print the version of this device's registry (`regver`). |
| `tries` | print the retries and the "not ready" numbers of the last submission (see the extras below). |

Extras of the battery commands (after `stack=`):

- `start`: `tries=<k>` the retries of this submission that were used (`retryMax`
  counter of REQ-S-6), `notready=<c>` the "not ready" answers of this exchange,
  `notready_max=<m>`, `notready_wait_ms=<w>` the two parameters of REQ-A-21 the
  application supplies (`CONFIG_NTL_NOTREADY_MAX`, `CONFIG_NTL_NOTREADY_WAIT_MS`),
  `sent=<n>` the octets of the submitted payload (same as `size`).
- `push`: `notready_max=<m> notready_wait_ms=<w>`.
- `tries`: `tries=<k> notready=<c> notready_max=<m> notready_wait_ms=<w>`.

`pieces` on `start` is the number of pieces the data message was sent in: the
number of `SendMessage(DATA)` commands the core handed to the binding in this
exchange (`⌈(36 + n) / maxPiece⌉`, 0 for an exchange that never got to the data
message, `NONE` when the exchange ended before the data message was built).

## 5. Wired role commands (`CONFIG_NTL_ROLE_WIRED`)

| Command | What it does |
|---|---|
| `offer <battery_id> <msgnum> <n>` | offer a payload of `n` octets of the pattern with message number `msgnum` for `battery_id` (`ntl_wired_offer`, REQ-A-23). `1 ≤ msgnum ≤ 65 534`, `1 ≤ n ≤ 65 535`. The payload stays offered until `withdraw` or a second `offer` of the same battery device. |
| `notready <battery_id> <msgnum> <n>` | offer as above and withdraw the offer as soon as the data message of that battery device has been accepted (the `DELIVER_DATA` command / `NTL_154_WOP_DELIVER` operation of the exchange in progress): the ACK carried the number and the fetch read is answered with a fetched-data message of length 0, "not ready" (REQ-M-54). |
| `withdraw <battery_id>` | withdraw the offer of that battery device (`ntl_wired_withdraw_offer`). No offer for it: `outcome=NONE`. |
| `changes` … (3 lines) | the list of signed changes (REQ-R-20) as hex, in lines: `changes begin`, then one or more lines of hex octets (even number of hex digits per line, lower or upper case, no spaces), then `changes end`. On `changes end` the octets are given to `ntl_wired_give_registry_changes` (REQ-A-24). Lines are appended until `changes end`. A line that is not even hex digits: `NTL BENCH error cmd=changes reason=hex`, the line is dropped. More than 1024 octets: `NTL BENCH error cmd=changes reason=full` once, the rest is dropped, and `changes end` prints `outcome=ERR rc=-6` without calling the core. The result line is printed on `changes end`. `sha256` is the SHA-256 of the buffered list octets, `size` their number. |
| `position <lat_e4> <lon_e4>` | `ntl_wired_set_position` (REQ-A-20): the E4 coordinates, decimal, signed. A value outside the ranges of DEF-5 is refused: `outcome=ERR rc=-3` (the position in force is unchanged). |

Extras of the wired commands (after `stack=`):

- `offer`, `notready`, `withdraw`: `battery=<id>`; `withdraw` and `position` also carry
  `rc=<k>`, the return value of the call (`0`, or the negative code shown in `outcome=ERR`).
- `changes`: `rc=<k>` the return value of `ntl_wired_give_registry_changes` (0, or the
  outcome of the first change that failed), `entries=<c>` the number of entries of the
  registry after the call (the number of changes applied is `entries` minus the number
  before the call).
- `position`: `lat=<e4> lon=<e4>` the position now in force.

On the wired role `pieces` is `NONE` on every command: the result line is printed
when the command returns, before any exchange. `msgnum` is the offered number on
`offer` and `notready` and `NONE` elsewhere. The pieces of a data message are
counted on the battery's `start` line (§4).

## 6. Clean start (both roles)

A registry a device has committed stays in its store for good: after a signed
change was applied (the `changes` command of §5, or a registry update in an
exchange) the device's registry version is above the version it was provisioned
with, and a plain restart keeps it (REQ-R-12: only a provisioned registry or a
signed change may change the registry).

The bench command for a clean start is **`clean`**:

| Command | What it does |
|---|---|
| `clean` | write the provisioned registry (the demo registry of TC-21, or the bench registry of the image) and the provisioned platform key into the store again (`app_keys_provision()`): the store is as at a first start, where the two provisioned values are written when the store holds none. Nothing else of the store is touched: on a wired device the kept signed changes stay (REQ-R-19). **The running session keeps the registry it started with** — reset (power-cycle) the board after `clean` and the next start reads the provisioned registry. |

Result line (the eight fixed words of §2, then `rc`):

```
NTL BENCH result cmd=clean outcome=OK size=0 pieces=NONE msgnum=NONE sha256=- regver=<v> ms=0 stack=<bytes> rc=<k>
```

`regver` is the version of the provisioned registry written, `rc` the return of
`app_keys_provision()` (`0`, a negative code on failure; `outcome=ERR` then).
Example:

```
NTL BENCH result cmd=clean outcome=OK size=0 pieces=NONE msgnum=NONE sha256=- regver=1 ms=0 stack=1180 rc=0
```

## 7. Example lines

```
NTL BENCH result cmd=push outcome=NONE size=12 pieces=NONE msgnum=NONE sha256=1f0d... regver=1 ms=0 stack=1188 notready_max=2 notready_wait_ms=2000
NTL BENCH result cmd=start outcome=OK size=12 pieces=1 msgnum=0 sha256=1f0d... regver=1 ms=214 stack=1104 tries=0 notready=0 notready_max=2 notready_wait_ms=2000 sent=12
NTL BENCH result cmd=registry outcome=NONE size=0 pieces=NONE msgnum=NONE sha256=- regver=1 ms=0 stack=1200
NTL BENCH result cmd=tries outcome=NONE size=0 pieces=NONE msgnum=NONE sha256=- regver=1 ms=0 stack=1200 tries=0 notready=0 notready_max=2 notready_wait_ms=2000
NTL BENCH result cmd=offer outcome=OK size=100 pieces=NONE msgnum=1 sha256=... regver=1 ms=0 stack=1180 battery=202
NTL BENCH result cmd=notready outcome=OK size=100 pieces=NONE msgnum=1 sha256=... regver=1 ms=0 stack=1180 battery=202
NTL BENCH result cmd=withdraw outcome=OK size=0 pieces=NONE msgnum=NONE sha256=- regver=1 ms=0 stack=1180 battery=202 rc=0
NTL BENCH result cmd=changes outcome=OK size=139 pieces=NONE msgnum=NONE sha256=... regver=2 ms=37 stack=1160 rc=0 entries=3
NTL BENCH result cmd=position outcome=OK size=0 pieces=NONE msgnum=NONE sha256=- regver=1 ms=0 stack=1180 lat=-458712 lon=1705043 rc=0
```

## 8. Console lines that are not result lines

The role's ordinary console lines (state, timers, frames, `NTL WIRED: DATA
delivered: ...`, `NTL BATTERY: outcome ...`) stay as they are; the test tool
ignores every line that does not start with `NTL BENCH result`. A line that does
not start with `NTL BENCH` is never a bench answer.

## 9. More console lines

- **Fetch line.** In a bench image the battery role adds the checksum of what it received:
  `NTL BATTERY: fetch outcome <name> (0x....) msgnum=<m> len=<n> sha256=<hex or ->`. It stands before the result
  line of `start`; `sha256=` of the result line is still the pushed payload. The test round compares it with the
  offered payload; without this line a fetch case fails.
- **Full pieces are not printed** (Nordic, 802.15.4): no `tx`, `rx`, `timer` or `DATA written` line for a full piece
  that went well. `CONFIG_NTL_BENCH_TRACE=y` prints every frame.
- **Console in the background** (Nordic, `src/app_console.c`): printing no longer stops the interrupts. Output that
  does not fit is dropped and reported: `NTL CONSOLE: <n> octets of output lost`.
- **Repeated frames** (Nordic, 802.15.4): `NTL RADIO: frames sent again after a missing MAC acknowledgement: <n>`,
  printed with the counters when the number has changed.
