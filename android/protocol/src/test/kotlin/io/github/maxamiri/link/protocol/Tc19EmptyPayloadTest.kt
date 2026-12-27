// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-19: the 0-octet payload (REQ-M-24: 0 to 65 535 octets) at spec 1.0.0, on vector V1 (the
 * empty data message: 36 octets, no ciphertext, the 16-octet tag only; the 18-octet ACK of 0).
 */
class Tc19EmptyPayloadTest {
    private val kBw = Vectors.kBw
    private val kWb = Vectors.kWb
    private val vector = Vectors.vector("V1")
    private val w = vector.w
    private val b = vector.b
    private val empty = ByteArray(0)
    private val emptyHash = hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    @Test
    fun tc19_theDataMessageIsTheTagOnly() {
        val message =
            Aead
                .sealData(kBw, b, Vectors.batteryId, vector.registryVersion, Vectors.wiredId, w, empty)
                .ok()
        assertEquals(0, message.ciphertext.size)
        assertEquals(0, message.payloadLength)
        val value = message.encode().ok()
        assertArrayEquals(vector.data, value)
        assertEquals(36, value.size)
        assertEquals(DataMessage.MIN_LENGTH, value.size)
        assertEquals(DataMessage.OVERHEAD, value.size)
        // 4 sender + 2 registry version + 12 nonce + 2 length + 16 tag = 36 octets.
        assertArrayEquals(vector.b, value.copyOfRange(6, 18))
        assertArrayEquals(byteArrayOf(0, 0), value.copyOfRange(18, 20))
        assertArrayEquals(vector.b, DataMessage.decode(value).ok().nonce)
    }

    @Test
    fun tc19_theDataMessageOpensToAnEmptyPayload() {
        val message = DataMessage.decode(vector.data).ok()
        assertArrayEquals(empty, Aead.openData(kBw, message, Vectors.wiredId, w).ok())
    }

    @Test
    fun tc19_sha256OfTheEmptyPayload() {
        assertArrayEquals(emptyHash, Aead.sha256(empty))
        assertArrayEquals(emptyHash, vector.ackAad.copyOfRange(13, 45))
    }

    @Test
    fun tc19_theAckOfTheEmptyPayload() {
        val ack = Aead.sealAck(kWb, b, Vectors.wiredId, w, empty, vector.messageNumber).ok()
        assertEquals(vector.messageNumber, ack.messageNumber)
        assertEquals(16, ack.tag.size)
        assertEquals(18, ack.encode().ok().size)
        assertArrayEquals(vector.ack, ack.encode().ok())
        assertTrue(
            AckMessage
                .decode(vector.ack)
                .ok()
                .tag
                .contentEquals(vector.ack.copyOfRange(2, 18)),
        )
    }

    @Test
    fun tc19_theAckOfTheEmptyPayloadVerifies() {
        val ack = AckMessage.decode(vector.ack).ok()
        assertTrue(Aead.verifyAck(kWb, b, Vectors.wiredId, w, empty, ack))
    }
}
