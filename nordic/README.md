# NTL on Nordic boards

One Zephyr application for the nRF5340 and nRF54L15 development kits. The protocol itself is in
`../core/ntl`; this folder has the parts that belong to the board.

| Files in `src/` | Purpose |
|---|---|
| `app_wired.c`, `app_battery.c` | the two roles over Bluetooth LE |
| `app_wired154.c`, `app_battery154.c`, `app_radio154.c` | the two roles over IEEE 802.15.4 |
| `app_store.c`, `app_keys.c` | stored registry, signed changes, keys |
| `app_demo_registry.c` | the test identities |
| `app_bench.c`, `app_console.c` | test commands over the serial console |

- Build: `../doc/building.md`. The settings are in `Kconfig`.
- Tests: `../doc/testing.md`. They are in `tests/`.
- Test commands: `../doc/bench-commands.md`.
