# NTL on the ESP32-C6

An ESP-IDF application with both roles over IEEE 802.15.4. There is no Bluetooth version. The
protocol itself is in `../core/ntl`; `main/` has the parts that belong to the chip.

| File | Purpose |
|---|---|
| `sdkconfig.wired`, `sdkconfig.battery` | the role |
| `sdkconfig.bench` | adds the test commands of `../doc/bench-commands.md` |
| `sdkconfig.selftest` | runs the test vectors at start |
| `main/Kconfig.projbuild` | the settings of NTL |

Build: `../doc/building.md`. Tests: `../doc/testing.md`.
