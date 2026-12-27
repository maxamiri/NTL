// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-9 at spec 1.0.0: the DATA message (DEF-M-4, REQ-M-25): vector V2 (12 octets of payload,
 * registry version 5, `W` `0102030405060708`, `B` `0f1e2d3c4b5a69788796a5b4`). The message is
 * 36 + n octets: `u32le(batteryId) || u16le(registryVersion) || B(12) || u16le(n) || ciphertext(n) || tag(16)`;
 * the AAD is the 21 octets of REQ-M-25.
 */
class Tc9DataMessageTest {
    private val kBw = Vectors.kBw
    private val vector = Vectors.vector("V2")
    private val w = vector.w
    private val registryVersion = vector.registryVersion
    private val b = vector.b
    private val payload = vector.pushPayload
    private val ciphertext = vector.data.copyOfRange(20, vector.data.size - 16)
    private val tag = vector.data.copyOfRange(vector.data.size - 16, vector.data.size)
    private val writeValue = vector.data

    private fun seal(payload: ByteArray = this.payload): Decoded<DataMessage> =
        Aead.sealData(kBw, b, Vectors.batteryId, registryVersion, Vectors.wiredId, w, payload)

    @Test
    fun tc9_sealDataIsTheCiphertextAndTheTag() {
        val message = seal().ok()
        assertArrayEquals(ciphertext, message.ciphertext)
        assertArrayEquals(tag, message.tag)
        assertEquals(Vectors.batteryId, message.senderId)
        assertEquals(registryVersion, message.registryVersion)
        assertArrayEquals(b, message.nonce)
        assertEquals(12, message.payloadLength)
    }

    @Test
    fun tc9_theWriteValueIs48Octets() {
        val value = seal().ok().encode().ok()
        assertArrayEquals(writeValue, value)
        assertEquals(48, value.size)
        assertEquals(DataMessage.OVERHEAD, 36)
        assertEquals(DataMessage.OVERHEAD + payload.size, value.size)
        assertEquals(32 + payload.size, value.size - 4)
    }

    @Test
    fun tc9_thePlaintextIsThePayloadAndNothingElse() {
        // REQ-M-18: n octets in, n octets of ciphertext out — no SHA-256, no length octet inside.
        val message = seal().ok()
        assertEquals(payload.size, message.payloadLength)
        assertEquals(12, message.ciphertext.size)
    }

    @Test
    fun tc9_openDataReturnsThePayload() {
        val message = DataMessage.decode(writeValue).ok()
        assertArrayEquals(b, message.nonce)
        assertArrayEquals(payload, Aead.openData(kBw, message, Vectors.wiredId, w).ok())
    }

    @Test
    fun tc9_theAadIsTheTypeTheSenderAndTheHeader() {
        assertArrayEquals(vector.dataAad, DataMessage.aad(Vectors.batteryId, registryVersion, Vectors.wiredId, w, payload.size))
        assertEquals(21, DataMessage.aad(Vectors.batteryId, registryVersion, Vectors.wiredId, w, payload.size).size)
        assertEquals(DataMessage.AAD_LENGTH, 21)
    }

    @Test
    fun tc9_anotherSenderIdInTheHeaderIsRefused() {
        // REQ-M-23: the sender ID is bound to the ciphertext by the AAD.
        val altered = writeValue.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val message = DataMessage.decode(altered).ok()
        assertEquals(DecodeError.BAD_TAG, Aead.openData(kBw, message, Vectors.wiredId, w).err())
    }

    @Test
    fun tc9_anotherNonceIsRefused() {
        // A DATA message with another B does not open under this B's tag.
        val message = DataMessage.decode(writeValue).ok()
        val otherB = message.nonce.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val other = DataMessage(message.senderId, message.registryVersion, otherB, message.ciphertext, message.tag)
        assertEquals(DecodeError.BAD_TAG, Aead.openData(kBw, other, Vectors.wiredId, w).err())
    }

    @Test
    fun tc9_theWrongDirectionKeyIsRefused() {
        val message = DataMessage.decode(writeValue).ok()
        assertEquals(DecodeError.BAD_TAG, Aead.openData(Vectors.kWb, message, Vectors.wiredId, w).err())
    }

    @Test
    fun tc9_aPayloadOver65535OctetsIsRefused() {
        // 1.0.0: the payload is 0 to 65 535 octets (REQ-M-42, TC-94); there is no 480-octet bound.
        assertEquals(DecodeError.BAD_LENGTH, seal(ByteArray(65_536)).err())
        assertEquals(Constants.MAX_PAYLOAD, 65_535)
        assertTrue(seal(ByteArray(65_535)).ok().payloadLength == 65_535)
    }
}
