// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The source of the challenge `W` (REQ-C-5, REQ-C-12), at spec 1.0.0: `RandomSource.randomValue` is
 * the one place a challenge or a `B` is drawn; a generator failure and an all-zero value are a
 * failure (no challenge, never a fixed or a partly filled one).
 */
class NonceSourceTest {
    @Test
    fun theIssueIsTheChallengeOfTheGenerator() {
        val source = FakeRandom(listOf(hex("a1b2c3d4e5f60718")))
        val issued = source.randomValue(NonceMessage.CHALLENGE_LENGTH)
        assertNotNull(issued)
        assertArrayEquals(hex("a1b2c3d4e5f60718"), issued)
        assertEquals(8, issued!!.size)
        assertEquals(NonceMessage.CHALLENGE_LENGTH, issued.size)
    }

    @Test
    fun consecutiveIssuesAreDifferentChallenges() {
        val source = FakeRandom()
        val first = source.randomValue(8)!!
        val second = source.randomValue(8)!!
        assertEquals(8, first.size)
        assertEquals(8, second.size)
        assertFalse(first.contentEquals(second))
    }

    @Test
    fun aFailingGeneratorGivesNoChallenge() {
        val random = FakeRandom(listOf(hex("a1b2c3d4e5f60718")))
        random.fail = true
        assertNull(random.randomValue(8))
        assertEquals(0, random.draws)
    }

    @Test
    fun anAllZeroChallengeIsAFailure() {
        val source = FakeRandom(listOf(ByteArray(8)))
        assertNull(source.randomValue(8))
    }

    @Test
    fun aPartlyFilledChallengeIsAFailure() {
        // A source that cannot fill the 8 octets (it hands out a 4-octet value): a failure, never a
        // partly filled challenge.
        val source = FakeRandom(listOf(hex("a1b2c3d4")))
        assertNull(source.randomValue(8))
    }

    @Test
    fun theIssuerIsTheWiredDevicesId() {
        // 1.0.0: the wired device's ID is the 4 big-endian octets of the nonce message's code input.
        val input = NonceMessage.codeInput(101u, hex("a1b2c3d4e5f60718"))
        assertArrayEquals(hex("040100000065"), input.copyOfRange(0, 6))
        assertEquals(14, input.size)
        assertEquals(101u, Vectors.wiredId)
        assertTrue(NonceMessage.validate(Vectors.vector("V1").nonceMessage, 101u, Vectors.kBc) is Validation.Accepted)
    }
}
