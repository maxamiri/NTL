# Building

Run everything from the top folder of the repository. See `toolchain.md` first.

## Boards

```sh
tools/build.sh nordic nrf54l15 battery ble     # nrf5340 | nrf54l15, wired | battery, ble | 154
tools/build.sh nordic nrf5340 wired 154
tools/build.sh esp wired                       # ESP32-C6, 802.15.4 only
```

The images go to `build/<name>/`. Add `bench` at the end for an image with the test commands of
`bench-commands.md`.

| Setting | File |
|---|---|
| Nordic: role, radio, time limits, retries, store size | `nordic/Kconfig` |
| ESP32-C6: the same settings | `esp/main/Kconfig.projbuild` |

## Android

```sh
cd android
ANDROID_HOME=$PWD/../toolchain/android-sdk \
  ./gradlew :BatteryApp:assembleDebug :WiredApp:assembleDebug
```

## Identities

The images contain test identities: wired device 101 and battery device 202. For several devices of
one role, `tools/make_bench_registry.py` makes a set with new random keys in `nordic/bench/`, which
Git ignores.
