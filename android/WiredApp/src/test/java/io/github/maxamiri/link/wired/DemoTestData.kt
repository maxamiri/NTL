// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

/**
 * The demo pair of spec 1.0.0 (`spec/scripts/ntl-vectors.json`, TEST CREDENTIALS, SEC-14) for
 * the unit tests of the wired app only.
 *
 * These are the same values as the debug `DemoCredentials` of the two apps; the test source set
 * is part of no APK, so no build carries them in a release artefact.
 */
object DemoTestData {
    const val WIRED_ID_TEXT: String = "101"

    const val WIRED_ID: UInt = 101u

    const val BATTERY_DEVICE_ID: UInt = 202u

    /** Wired device 101's own private scalar of the 1.0.0 vectors, 32 octets, hex. */
    const val WIRED_SCALAR = "000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5"

    /** Battery device 202's own private scalar of the 1.0.0 vectors, 32 octets, hex. */
    const val BATTERY_SCALAR = "000000005a6b7c8d9eafb0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b"

    /** The 134-octet demo registry of spec 1.0.0 (version 5), hex. */
    const val REGISTRY =
        "4e544c520200000500020000006500021c4e364de9b0dae6d5cfd5f1aee84954" +
            "8c982529a17187ef4144828db1154f2400112233445566778899aabbccddeeff" +
            "00112233445566778899aabbccddeeff000000ca01034081abe6356bd585b3fe" +
            "8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba75800000000000000000000" +
            "000000000000"

    /** The 16-octet `K_bc` of the 1.0.0 vectors, hex (V2 `broadcast`). */
    const val BROADCAST_KEY = "00112233445566778899aabbccddeeff"

    /** `K_BW` of the demo pair (battery 202 → wired 101), the vectors' `K_BW`. */
    const val K_BW = "20e3f93df46fafa16c8315777f6a8613"

    /** `K_WB` of the demo pair (wired 101 → battery 202), the vectors' `K_WB`. */
    const val K_WB = "c36967cb54bb0b86b7707a09fb6fa3e9"

    /** The 8-octet challenge `W` of V1, hex. */
    const val W = "0102030405060708"

    /** The 12-octet nonce `B` of V1, hex. */
    const val B = "112233445566778899aabbcc"

    /** The demo position (-39.3176, 17.3840) in E4, the record of V2 `broadcast`. */
    const val DEMO_LATITUDE_E4 = -393176

    const val DEMO_LONGITUDE_E4 = 173840

    /** The time field of the V2 `broadcast`. */
    const val DEMO_TIME: ULong = 1767225600uL

    /** The demo payload of the bench (REQ-M-42). */
    const val PAYLOAD = "NTL1 demo payload"
}
