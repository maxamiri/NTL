# NTL – Network Time Location

NTL is a short, authenticated protocol for industrial devices. A **battery device** meets a **wired
device**, for example one on a vehicle, learns the time and position from its broadcast, and hands
over its data in the same encounter. It can also fetch data that is waiting for it. The battery
device then needs its own GNSS and cellular radio less often.

This is **version 1.0.0**. It runs over Bluetooth LE and IEEE 802.15.4.

## Folders

| Folder | Content |
|---|---|
| `doc/` | guides: toolchain, building, testing, test commands of the boards |
| `spec/` | the specification, which is normative, and the test vectors |
| `proof/` | the formal model (Tamarin) and its results |
| `core/` | the protocol in C, shared by the Nordic and the ESP32-C6 firmware |
| `android/` | the protocol in Kotlin and the two apps |
| `nordic/` | firmware for the nRF5340 and nRF54L15 (Zephyr, nRF Connect SDK) |
| `esp/` | firmware for the ESP32-C6 (ESP-IDF) |
| `tools/` | Python tools: test devices, test rounds, bench identities |
| `toolchain/` | compilers and SDKs; not part of the repository, see `doc/toolchain.md` |

## Which device runs what

| Platform | Bluetooth LE | IEEE 802.15.4 |
|---|---|---|
| nRF5340, nRF54L15 | wired, battery | wired, battery |
| ESP32-C6 | – | wired, battery |
| Android | wired, battery | – |

## Start here

1. `spec/README.md`: the protocol and the reading order.
2. `doc/toolchain.md` and `doc/building.md`: build the firmware and the apps.
3. `doc/testing.md`: run the tests.

**The keys in this repository are test keys.** Never use them in a deployment.

## Earlier version

The prototype of the SmartIoT 2025 paper is on the branch `SmartIoT2025`:

> Max Amiri, David Eyers, and Morteza Biglari-Abhari, "Energy-Efficient Communication and
> Localisation Protocol for Industrial IoT Devices", *9th IEEE International Conference on Smart
> Internet of Things (SmartIoT 2025)*, Sydney, Australia, November 2025.

## Licence

MIT, see `LICENSE`.
