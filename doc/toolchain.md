# Toolchain

Everything needed to build sits in `toolchain/`, which Git ignores. Two compilers come as Docker
images, because their makers publish them that way; Docker keeps images in its own storage.

| Part | Version | Where |
|---|---|---|
| nRF Connect SDK (Zephyr, sources) | v3.4.3 | `toolchain/ncs/v3.4.3` |
| Nordic compiler and flash tools | v3.4.3 | Docker image `ncs-toolchain:v3.4.3`, built from `toolchain/ncs/image/Dockerfile` |
| ESP-IDF with its compiler | v6.1.1 | Docker image `espressif/idf:v6.1.1` |
| Android SDK | platform 34, build-tools 34.0.0 | `toolchain/android-sdk` |
| Gradle and its downloads | 8.9 | `~/.gradle`, Gradle's own shared folder |
| Tamarin and Maude | 1.12.0 and 3.5.1 | `toolchain/provers` |

Also needed on the computer: Docker, JDK 21, `gcc`, and Python 3 with the package `cryptography`.

## Set up from nothing

```sh
mkdir -p toolchain/ncs/image
printf 'FROM ghcr.io/nrfconnect/sdk-nrf-toolchain:v3.4.3\nENV ACCEPT_JLINK_LICENSE=1\n' > toolchain/ncs/image/Dockerfile
docker build -t ncs-toolchain:v3.4.3 toolchain/ncs/image
docker pull espressif/idf:v6.1.1

# the SDK sources
docker run --rm -v "$PWD/toolchain/ncs:/workdir" -w /workdir ncs-toolchain:v3.4.3 \
  "west init -m https://github.com/nrfconnect/sdk-nrf --mr v3.4.3 v3.4.3 && cd v3.4.3 && west update"
```

Install the Android SDK with Google's `sdkmanager` into `toolchain/android-sdk`, and unpack the
Tamarin and Maude releases into `toolchain/provers` (`bin/tamarin-prover`, `bin/maude`, `maude/`).
