# Testing

| What | Command | Needs |
|---|---|---|
| Specification, C code on the computer | `tools/test.sh` | `gcc`, Python 3 with `cryptography` |
| Python tools | `cd tools && python3 -m unittest test_ntl_tools test_bench_tools` | Python 3 with `cryptography` |
| C code with real signatures, emulated board | `tools/test-emulator.sh` | Nordic toolchain |
| Kotlin and Android | `tools/test-android.sh` | JDK, Android SDK |
| Formal proofs | `cd proof && ./run.sh` | Tamarin; 6 GB of memory per job |
| Two real devices | `tools/ntl_test_round.py` | two boards, or a board and a phone, with `bench` images |

The store tests on the real flash drivers are `nordic/tests/store_nvs/run.sh`, which needs
`toolchain/ncs`, and `esp/tests/store_nvs/run.sh`, which runs inside the ESP-IDF image.

## Test vectors

`spec/scripts/ntl_vectors.py` makes the vectors without using any NTL code. The C and Kotlin tests
read the same values. After a change, run these in order:

```sh
python3 spec/scripts/ntl_vectors.py --write
python3 spec/scripts/copy_vectors.py
python3 nordic/tests/protocol/gen_ntl_vectors.py
python3 nordic/tests/protocol/gen_registry_vectors.py
cp spec/scripts/ntl-vectors.json android/protocol/src/test/resources/
```

Signatures contain a random value, so they differ each time the vectors are made.
