// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.Aead
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * the payload pattern
 * (`payload[i] = 0xA5 ^ (i & 0xFF)`), the one both apps use for `ntl.payloadBytes` and
 * `ntl.offerSize`.
 *
 * The expected SHA-256 values are those of `ntl_test_round.py` (dry run
 * `inputs/700-tools/dryrun/all-six-pairs.txt`, cases `push-1000` and `push-65535`, and `push-12` /
 * `push-208` for the small sizes): the script is independent of the code under test.
 */
class PayloadPatternTest {
    private fun sha256Hex(bytes: ByteArray): String = Aead.sha256(bytes).joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    @Test
    fun theSha256Of1000And65535OctetsAreTheValuesOfTheRoundScript() {
        assertEquals(
            "3373ed6eb01da9e694bf483b49daff5c03ab5bc0ba306c6773b7701124204ed2",
            sha256Hex(PayloadPattern.of(1000)),
        )
        assertEquals(
            "5b139015cba005d211cdc1d4998a7c12bc94612fca5facdf259faab353516da7",
            sha256Hex(PayloadPattern.of(65535)),
        )
    }

    @Test
    fun theSmallSizesAndTheEmptyPayloadAreTheValuesOfTheRoundScript() {
        assertEquals(
            "d28c726c7789249be891088093d2858dd64b77b0c5f287d4ff9c5db32c98e501",
            sha256Hex(PayloadPattern.of(12)),
        )
        assertEquals(
            "c5e89bc4bb8ada07ab6b709661316469a64d08682703e53e205df8850db0ed6e",
            sha256Hex(PayloadPattern.of(208)),
        )
        assertEquals(0, PayloadPattern.of(0).size)
        assertEquals(0xA5.toByte(), PayloadPattern.of(1)[0])
        assertEquals(0xA5.toByte(), PayloadPattern.of(258)[256])
        assertEquals((0xA5 xor 1).toByte(), PayloadPattern.of(2)[1])
        assertEquals((0xA5 xor 0xFF).toByte(), PayloadPattern.of(256)[255])
    }
}
