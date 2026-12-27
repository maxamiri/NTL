// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The vector file of spec 1.0.0 (`spec/scripts/ntl-vectors.json`, the same file the conformance
 * script reads), read by the shipped shapes: twelve checks on the vectors V1 … V7.
 */
class NtlVectorOctetsTest {
    private val names = Vectors.names

    @Test
    fun theVectorFileIsSpec700() {
        assertEquals("1.0.0", Vectors.spec)
        assertEquals("01", Vectors.protocolVersion)
        assertEquals(7, names.size)
        assertEquals(listOf("V1", "V2", "V3", "V4", "V5", "V6", "V7"), names.toList())
    }

    @Test
    fun theKeysOfZAreTheThreeKeysOfTheFile() {
        // K_BW and K_WB are the two directions of the exchange; K_bc is the broadcast key.
        val derived = KeyDerivation.directionalKeys(Vectors.z).ok()
        assertArrayEquals(Vectors.kBw, derived.kBW)
        assertArrayEquals(Vectors.kWb, derived.kWB)
        assertEquals(32, Vectors.z.size)
        assertEquals(32, Vectors.prk.size)
        assertEquals(16, Vectors.kBw.size)
        assertEquals(16, Vectors.kWb.size)
        assertEquals(16, Vectors.kBc.size)
        assertFalse(Vectors.kBw.contentEquals(Vectors.kWb))
    }

    @Test
    fun everyCaseHasTheCodeInputMessageAadAndAckAadOfTheFile() {
        for (name in names) {
            val vector = Vectors.vector(name)
            assertEquals("$name code input", 14, vector.nonceCodeInput.size)
            assertEquals("$name nonce message", 21, vector.nonceMessage.size)
            assertEquals("$name data AAD", 21, vector.dataAad.size)
            assertEquals("$name ack AAD", 47, vector.ackAad.size)
            assertArrayEquals("$name code input", NonceMessage.codeInput(Vectors.wiredId, vector.w), vector.nonceCodeInput)
            assertArrayEquals(
                "$name nonce message",
                NonceMessage(0x01, Vectors.wiredId, vector.w, NonceMessage.code(Vectors.kBc, Vectors.wiredId, vector.w).ok()).encode(),
                vector.nonceMessage,
            )
            assertArrayEquals(
                "$name data AAD",
                DataMessage.aad(Vectors.batteryId, vector.registryVersion, Vectors.wiredId, vector.w, vector.pushPayload.size),
                vector.dataAad,
            )
            assertArrayEquals(
                "$name ack AAD",
                AckMessage.aad(Vectors.wiredId, vector.w, Aead.sha256(vector.pushPayload), vector.messageNumber),
                vector.ackAad,
            )
        }
    }

    @Test
    fun everyCaseSealsTheDataMessageOfTheFile() {
        for (name in names) {
            val vector = Vectors.vector(name)
            val sealed =
                Aead.sealData(
                    Vectors.kBw,
                    vector.b,
                    Vectors.batteryId,
                    vector.registryVersion,
                    Vectors.wiredId,
                    vector.w,
                    vector.pushPayload,
                )
            assertArrayEquals(name, vector.data, sealed.ok().encode().ok())
        }
    }

    @Test
    fun everyCaseOpensTheDataMessageOfTheFile() {
        for (name in names) {
            val vector = Vectors.vector(name)
            val message = DataMessage.decode(vector.data).ok()
            assertArrayEquals(name, vector.pushPayload, Aead.openData(Vectors.kBw, message, Vectors.wiredId, vector.w).ok())
        }
    }

    @Test
    fun everyCaseSealsTheAckOfTheFile() {
        for (name in names) {
            val vector = Vectors.vector(name)
            val ack = Aead.sealAck(Vectors.kWb, vector.b, Vectors.wiredId, vector.w, vector.pushPayload, vector.messageNumber)
            assertArrayEquals(name, vector.ack, ack.ok().encode().ok())
        }
    }

    @Test
    fun everyCaseVerifiesTheAckOfTheFile() {
        for (name in names) {
            val vector = Vectors.vector(name)
            val ack = AckMessage.decode(vector.ack).ok()
            assertTrue(name, Aead.verifyAck(Vectors.kWb, vector.b, Vectors.wiredId, vector.w, vector.pushPayload, ack))
        }
    }

    @Test
    fun aDataMessageWithOneBitChangedInAnyFieldIsBadTag() {
        for (name in names) {
            val vector = Vectors.vector(name)
            for (index in vector.data.indices) {
                val altered = vector.data.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
                when (val decoded = DataMessage.decode(altered)) {
                    is Decoded.Err -> assertEquals("$name octet $index", DecodeError.BAD_LENGTH, decoded.error)
                    is Decoded.Ok ->
                        assertEquals(
                            "$name octet $index",
                            DecodeError.BAD_TAG,
                            Aead.openData(Vectors.kBw, decoded.value, Vectors.wiredId, vector.w).err(),
                        )
                }
            }
        }
    }

    @Test
    fun aDataMessageWithAnotherWIsBadTag() {
        // 1.0.0: the AAD binds the challenge W (REQ-M-25); there is no epoch in it.
        for (name in names) {
            val vector = Vectors.vector(name)
            val otherW = vector.w.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
            val message = DataMessage.decode(vector.data).ok()
            assertEquals(name, DecodeError.BAD_TAG, Aead.openData(Vectors.kBw, message, Vectors.wiredId, otherW).err())
        }
    }

    @Test
    fun aNonceMessageWithOneBitChangedInAnyFieldDoesNotVerify() {
        for (name in names) {
            val vector = Vectors.vector(name)
            val good = NonceMessage.validate(vector.nonceMessage, Vectors.wiredId, Vectors.kBc)
            assertTrue("$name good", good is Validation.Accepted)
            for (index in vector.nonceMessage.indices) {
                val altered = vector.nonceMessage.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
                assertTrue("$name octet $index", NonceMessage.validate(altered, Vectors.wiredId, Vectors.kBc) is Validation.Refused)
            }
        }
    }

    @Test
    fun anAckWithOneBitChangedInAnyFieldIsBadTag() {
        for (name in names) {
            val vector = Vectors.vector(name)
            for (index in vector.ack.indices) {
                val altered = vector.ack.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
                val ack = AckMessage.decode(altered).ok()
                assertFalse(
                    "$name octet $index",
                    Aead.verifyAck(Vectors.kWb, vector.b, Vectors.wiredId, vector.w, vector.pushPayload, ack),
                )
            }
        }
    }
}
