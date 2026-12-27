// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The refusals of the envelope (REQ-C-7, REQ-C-9) that are not a numbered TC: a key, nonce or
 * value of a wrong length, and the constant-time comparison used for the ACK hash
 * (REQ-M-34 (d)).
 */
class AeadTest {
    private val key = hex("3bc0967b76e60c3d4379566844155690")
    private val nonce = hex("000000650000000000000000")
    private val aad = hex("01ca00000000000065a1b2c3d4e5f607186955b900")

    @Test
    fun sealRefusesAKeyThatIsNot16Octets() {
        assertEquals(DecodeError.BAD_LENGTH, Aead.seal(ByteArray(15), nonce, aad, ByteArray(12)).err())
        assertEquals(DecodeError.BAD_LENGTH, Aead.seal(ByteArray(32), nonce, aad, ByteArray(12)).err())
    }

    @Test
    fun sealRefusesANonceThatIsNot12Octets() {
        // The suite is 96-bit nonce only (DEF-C-1); the JCA would accept other IV lengths.
        for (length in intArrayOf(0, 8, 11, 13, 16)) {
            assertEquals(
                "nonce $length",
                DecodeError.BAD_LENGTH,
                Aead.seal(key, ByteArray(length), aad, ByteArray(12)).err(),
            )
        }
    }

    @Test
    fun openRefusesAValueShorterThanTheTag() {
        for (length in intArrayOf(0, 1, 15)) {
            assertEquals(
                "length $length",
                DecodeError.BAD_LENGTH,
                Aead.open(key, nonce, aad, ByteArray(length)).err(),
            )
        }
    }

    @Test
    fun openRefusesAWrongKeyOrNonceLength() {
        assertEquals(DecodeError.BAD_LENGTH, Aead.open(ByteArray(15), nonce, aad, ByteArray(20)).err())
        assertEquals(DecodeError.BAD_LENGTH, Aead.open(key, ByteArray(16), aad, ByteArray(20)).err())
    }

    @Test
    fun sha256is32Octets() {
        assertEquals(32, Aead.sha256(ByteArray(0)).size)
        assertEquals(KeyDerivation.HASH_LENGTH, Aead.sha256(ByteArray(44)).size)
    }

    @Test
    fun constantTimeEqualsIsTrueOnlyForTheSameOctets() {
        assertTrue(Aead.constantTimeEquals(hex("00ff10"), hex("00ff10")))
        assertTrue(Aead.constantTimeEquals(ByteArray(0), ByteArray(0)))
        assertFalse(Aead.constantTimeEquals(hex("00ff10"), hex("00ff11")))
        assertFalse(Aead.constantTimeEquals(hex("00ff10"), hex("00ff1000")))
        assertFalse(Aead.constantTimeEquals(hex("00ff10"), hex("00ee10")))
    }
}
