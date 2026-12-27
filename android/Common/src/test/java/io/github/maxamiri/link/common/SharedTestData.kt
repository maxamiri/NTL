// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

/**
 * The demo pair of conformance.md §3 (TC-21: wired device 101, battery device 202, registry version
 * 1; TEST CREDENTIALS, SEC-14), the two directional keys of TC-3 and the broadcast key of wired
 * device 101, for the unit tests of the shared code only.
 *
 * These are the same values as `nordic/src/app_demo_registry.c` and the debug `DemoCredentials`
 * of the two apps; the test source set is part of no APK, so no build carries them in a release
 * artefact.
 */
object SharedTestData {
    const val BATTERY_ID: String = "202"

    const val WIRED_ID_TEXT: String = "101"

    const val WIRED_ID: UInt = 101u

    const val BATTERY_DEVICE_ID: UInt = 202u

    /** Battery device 202's own private scalar, 32 octets, hex. */
    const val BATTERY_SCALAR = "000000005a6b7c8d9eafb0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b"

    /** Wired device 101's own private scalar, 32 octets, hex (`nordic/src/app_demo_registry.c`). */
    const val WIRED_SCALAR = "000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5"

    /** The 134-octet demo registry of TC-21, hex. */
    const val REGISTRY =
        "4e544c520200000500020000006500021c4e364de9b0dae6d5cfd5f1aee84954" +
            "8c982529a17187ef4144828db1154f2400112233445566778899aabbccddeeff" +
            "00112233445566778899aabbccddeeff000000ca01034081abe6356bd585b3fe" +
            "8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba75800000000000000000000" +
            "000000000000"

    /** `K_BW` of the demo pair (battery 202 → wired 101), the vectors' `K_BW`. */
    const val PLATFORM_KEY = "03bd629835defd5cb0f5470b7c8e34147b2baa6f2fdb61ce578f271c921b9f48f7"

    const val PLATFORM_SCALAR = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"

    const val K_BW = "20e3f93df46fafa16c8315777f6a8613"

    /** `K_WB` of the demo pair (wired 101 → battery 202), the vectors' `K_WB`. */
    const val K_WB = "c36967cb54bb0b86b7707a09fb6fa3e9"

    /** The challenge `W` of the vector V1. */
    const val W = "0102030405060708"

    /** The nonce `B` of the vector V1. */
    const val B = "112233445566778899aabbcc"

    /** The broadcast key `K_bc` of wired device 101 (§4.2). */
    const val BROADCAST_KEY = "00112233445566778899aabbccddeeff"

    /** The service UUID of wired device 101, RFC 4122 order. */
    const val SERVICE_UUID = "12345678-1234-5678-1234-56789abcdef0"

    /**
     * The E4 coordinates of the demo position of the Nordic reference (-45.8712, 170.5043): the
     * record of TC-10 and TC-13.
     */
    const val DEMO_LATITUDE_E4 = -393176

    const val DEMO_LONGITUDE_E4 = 173840

    /** The epoch of the demo record of TC-10. */
    const val DEMO_TIME: ULong = 1767225600uL
}
