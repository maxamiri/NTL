// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TC-32 at spec 1.0.0: the nonce message of the wired device (REQ-M-41, DEF-M-2), 21 octets
 * `version(0x01) || u32be(wiredId) || W(8) || code(8)`; the code is the first 8 octets of
 * `AES-128-CMAC(K_bc, 0x04 || 0x01 || u32be(wiredId) || W)`.
 */
class Tc32NonceFrameTest {
    private val kbc = Vectors.kBc
    private val w1 = hex("a1b2c3d4e5f60718")

    private fun codeOf(w: ByteArray): String = NonceMessage.code(kbc, 101u, w).ok().toHex()

    private fun codeInput(w: ByteArray): String = NonceMessage.codeInput(101u, w).toHex()

    private fun messageOf(w: ByteArray): String = NonceMessage(0x01, 101u, w, NonceMessage.code(kbc, 101u, w).ok()).encode().toHex()

    @Test
    fun tc32_theCodeInputIs14Octets() {
        assertEquals(NonceMessage.CODE_INPUT_LENGTH, 14)
        assertEquals("040100000065a1b2c3d4e5f60718", codeInput(w1))
        assertEquals("04010000006518f7e6d5c4b3a291", codeInput(hex("18f7e6d5c4b3a291")))
        assertEquals("0401000000650000000000000000", codeInput(ByteArray(8)))
        assertEquals("040100000065" + "ffffffffffffffff", codeInput(hex("ffffffffffffffff")))
    }

    @Test
    fun tc32_theCodeIs8Octets() {
        assertEquals("8a0abb1877d1bd84", codeOf(w1))
        assertEquals("941a1f575c92dd22", codeOf(hex("18f7e6d5c4b3a291")))
        assertEquals("dad9a6da9609eea8", codeOf(ByteArray(8)))
        assertEquals("8bc5f34da8963ac1", codeOf(hex("ffffffffffffffff")))
        assertEquals(8, codeOf(w1).length / 2)
    }

    @Test
    fun tc32_theNonceMessageIs21Octets() {
        assertEquals("0100000065a1b2c3d4e5f607188a0abb1877d1bd84", messageOf(w1))
        assertEquals("010000006518f7e6d5c4b3a291941a1f575c92dd22", messageOf(hex("18f7e6d5c4b3a291")))
        assertEquals("01000000650000000000000000dad9a6da9609eea8", messageOf(ByteArray(8)))
        assertEquals("0100000065ffffffffffffffff8bc5f34da8963ac1", messageOf(hex("ffffffffffffffff")))
        assertEquals(21, messageOf(w1).length / 2)
        assertEquals(NonceMessage.LENGTH, 21)
    }

    @Test
    fun tc32_theVectorFileAgreesWithTheCode() {
        for (name in Vectors.names) {
            val vector = Vectors.vector(name)
            assertEquals(name, messageOf(vector.w), vector.nonceMessage.toHex())
            assertArrayEquals(
                vector.nonceMessage,
                NonceMessage(0x01, Vectors.wiredId, vector.w, NonceMessage.code(kbc, Vectors.wiredId, vector.w).ok()).encode(),
            )
        }
    }

    @Test
    fun tc32_theWiredIdIsTheIssuerAndTheMessageHasNoEpoch() {
        val message = NonceMessage.decode(hex(messageOf(w1))).ok()
        assertEquals(101u, message.wiredId)
        assertEquals(0x01, message.version)
        assertArrayEquals(w1, message.challenge)
        assertArrayEquals(hex("8a0abb1877d1bd84"), message.code)
        // The 21 octets are: one version, the 4-octet big-endian wired ID, W (8), the code (8).
        assertEquals("0100000065", message.encode().copyOfRange(0, 5).toHex())
        assertEquals(21, message.encode().size)
    }

    @Test
    fun tc32_theLargestWIsNotSpecial() {
        val maxW = hex("ffffffffffffffff")
        val message = NonceMessage.decode(hex(messageOf(maxW))).ok()
        assertArrayEquals(maxW, message.challenge)
        assertEquals(21, message.encode().size)
    }
}
