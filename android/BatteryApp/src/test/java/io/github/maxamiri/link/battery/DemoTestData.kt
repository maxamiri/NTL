// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.Constants
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.NonceMessage

/**
 * The demo pair of spec 1.0.0 (`spec/scripts/ntl-vectors.json`: wired device 101, battery device
 * 202, registry version 5; TEST CREDENTIALS, SEC-14) and the keys of the vectors, for the unit
 * tests only.
 *
 * These are the same values as the debug `DemoCredentials`; the test source set is part of no APK,
 * so no build carries them in a release artefact.
 */
object DemoTestData {
    const val BATTERY_ID = "202"

    const val WIRED_ID: UInt = 101u

    const val BATTERY_DEVICE_ID: UInt = 202u

    /** Battery device 202's own private scalar of the 1.0.0 vectors, 32 octets, hex. */
    const val BATTERY_SCALAR = "000000005a6b7c8d9eafb0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b"

    /** The 134-octet demo registry of spec 1.0.0 (version 5), hex. */
    const val REGISTRY =
        "4e544c520200000500020000006500021c4e364de9b0dae6d5cfd5f1aee84954" +
            "8c982529a17187ef4144828db1154f2400112233445566778899aabbccddeeff" +
            "00112233445566778899aabbccddeeff000000ca01034081abe6356bd585b3fe" +
            "8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba75800000000000000000000" +
            "000000000000"

    /** `K_BW` of the demo pair (battery 202 → wired 101), the vectors' `K_BW`. */
    const val K_BW = "20e3f93df46fafa16c8315777f6a8613"

    /** `K_WB` of the demo pair (wired 101 → battery 202), the vectors' `K_WB`. */
    const val K_WB = "c36967cb54bb0b86b7707a09fb6fa3e9"

    /** The challenge `W` of V1, hex. */
    const val W = "0102030405060708"

    /** The nonce `B` of V1, hex. */
    const val B = "112233445566778899aabbcc"

    /** The broadcast key `K_bc` of wired device 101, hex. */
    const val BROADCAST_KEY = "00112233445566778899aabbccddeeff"

    /** The service UUID of wired device 101, RFC 4122 order. */
    const val SERVICE_UUID = "12345678-1234-5678-1234-56789abcdef0"

    /** The time of the demo record of V1. */
    const val EPOCH: UInt = 1767225600u

    /**
     * The 21-octet nonce message of the demo pair for the challenge [challenge] (DEF-M-2, 1.0.0):
     * `u8(0x01) || u32be(101) || W || code(8)` under `K_bc` (REQ-M-41).
     *
     * @param challenge the 8-octet challenge W
     * @param issuerId the wired device ID the message comes from
     * @return the nonce message
     */
    fun nonceMessage(
        challenge: ByteArray,
        issuerId: UInt = WIRED_ID,
    ): ByteArray {
        val code = (NonceMessage.code(hex(BROADCAST_KEY), issuerId, challenge) as Decoded.Ok).value
        return NonceMessage(Constants.PROTOCOL_VERSION, issuerId, challenge, code).encode()
    }

    private fun hex(text: String): ByteArray {
        val out = ByteArray(text.length / 2)
        for (index in out.indices) {
            out[index] = text.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
