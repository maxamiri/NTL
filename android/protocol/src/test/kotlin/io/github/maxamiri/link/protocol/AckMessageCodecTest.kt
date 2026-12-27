// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The ACK and DATA framing that needs no crypto at spec 1.0.0: the 18-octet ACK message
 * (`u16le(messageNumber) || tag(16)`, DEF-M-5), its 47-octet associated data (REQ-M-32), and the
 * 21-octet associated data of a DATA message (REQ-M-25). Vectors V1 and V4 of the JSON file.
 */
class AckMessageCodecTest {
    private val v1 = Vectors.vector("V1")
    private val v4 = Vectors.vector("V4")
    private val ackNotificationHex = v4.ack.toHex()

    @Test
    fun ackMessage_is18OctetsOfNumberAndTag() {
        val notification = hex(ackNotificationHex)
        assertEquals(18, notification.size)
        assertEquals(18, AckMessage.LENGTH)
        val decoded = AckMessage.decode(notification).ok()
        assertEquals(v4.messageNumber, decoded.messageNumber)
        assertEquals(16, decoded.tag.size)
        assertArrayEquals(notification.copyOfRange(2, 18), decoded.tag)
        assertArrayEquals(notification, decoded.encode().ok())
    }

    @Test
    fun ackNotification_rejectsEveryOtherLength() {
        for (length in intArrayOf(0, 1, 2, 16, 17, 19, 72)) {
            assertEquals("length $length", DecodeError.BAD_LENGTH, AckMessage.decode(ByteArray(length)).err())
        }
    }

    @Test
    fun ackMessage_encode_rejectsATagOfAnotherLength() {
        assertEquals(DecodeError.BAD_LENGTH, AckMessage(7, ByteArray(15)).encode().err())
        assertEquals(DecodeError.BAD_LENGTH, AckMessage(7, ByteArray(17)).encode().err())
    }

    @Test
    fun ackAad_isType02TheWiredIdTheChallengeTheHashAndTheNumber() {
        val hash = Aead.sha256(v4.pushPayload)
        val aad = AckMessage.aad(Vectors.wiredId, v4.w, hash, v4.messageNumber)
        assertArrayEquals(v4.ackAad, aad)
        assertEquals(47, aad.size)
        assertArrayEquals(hex("0265000000"), aad.copyOfRange(0, 5))
        assertArrayEquals(v4.w, aad.copyOfRange(5, 13))
        assertArrayEquals(hash, aad.copyOfRange(13, 45))
        assertArrayEquals(hex("0700"), aad.copyOfRange(45, 47))
    }

    @Test
    fun ackAad_isTheAadOfV4() {
        // The 47 octets of V4: type 0x02, wired ID, W, SHA-256(payload), u16le(message number 7).
        assertArrayEquals(v4.ackAad, AckMessage.aad(Vectors.wiredId, v4.w, Aead.sha256(v4.pushPayload), v4.messageNumber))
    }

    @Test
    fun ackAad_isAlways47OctetsWhateverTheNumberOrTheWiredId() {
        val hash = Aead.sha256(ByteArray(0))
        assertEquals(47, AckMessage.aad(1u, v1.w, hash, 0).size)
        assertEquals(47, AckMessage.aad(Vectors.wiredId, v1.w, hash, 65535).size)
        assertEquals(47, AckMessage.aad(0xFFFFFFFFu, v1.w, hash, 1).size)
    }

    @Test
    fun ackAssociatedData_isType02AndTheWiredIdLittleEndian() {
        val hash = Aead.sha256(v1.pushPayload)
        assertArrayEquals(hex("0265000000"), AckMessage.aad(101u, v1.w, hash, 0).copyOfRange(0, 5))
        assertArrayEquals(hex("02ca000000"), AckMessage.aad(202u, v1.w, hash, 0).copyOfRange(0, 5))
    }

    @Test
    fun dataAssociatedData_is21OctetsOfType01SenderAndTheHeader() {
        // REQ-M-25: 0x01 || u32le(batteryId) || u16le(registryVersion) || u32be(wiredId) || W(8) || u16le(length).
        val aad = DataMessage.aad(Vectors.batteryId, v1.registryVersion, Vectors.wiredId, v1.w, v1.pushPayload.size)
        assertArrayEquals(v1.dataAad, aad)
        assertEquals(21, aad.size)
        assertEquals(DataMessage.AAD_LENGTH, aad.size)
        assertArrayEquals(hex("01ca000000050000000065"), aad.copyOfRange(0, 11))
        assertArrayEquals(v1.w, aad.copyOfRange(11, 19))
        assertArrayEquals(hex("0000"), aad.copyOfRange(19, 21))
    }
}
