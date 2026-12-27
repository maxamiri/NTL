// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-15 at spec 1.0.0, the cryptographic part: the ACK message sealed and verified (REQ-M-32 …
 * REQ-M-34, vector V4).
 *
 * Valid: the 18-octet ACK of vector V4 (`070001e67c70c9848436016de067ee900dc2`: message number 7
 * and a 16-octet tag), `K_WB` of the vectors, AAD `0265000000 || W || SHA-256(payload) || u16le(7)`
 * (`ackAad`), nonce `B` of V4 (`0102030405060708090a0b0c`, the DATA message's own nonce); the
 * notification value is 18 octets.
 * Negative: another `W`; another `B`; the last octet of the hash flipped; one bit of the tag
 * flipped; `K_BW` in place of `K_WB`; `K_v1` in place of `K_WB`; another payload; another wired
 * device ID — each rejected (`BAD_TAG` for the tag, false for `verifyAck`).
 *
 * The ACK has no ciphertext: the tag is the GCM tag of an empty plaintext (DEF-M-5), and
 * the message number is part of the AAD (REQ-M-32).
 */
class Tc15AckTest {
    private val kWb = Vectors.kWb
    private val kBw = Vectors.kBw
    private val kV1 = hex("2562acba04203f12e9f24941896d83e8")
    private val vector = Vectors.vector("V4")
    private val w = vector.w
    private val b = vector.b
    private val payload = vector.pushPayload
    private val messageNumber = vector.messageNumber
    private val hash = Aead.sha256(payload)
    private val ack = AckMessage.decode(vector.ack).ok()
    private val notification = vector.ack

    @Test
    fun tc15_theAckIs18Octets() {
        assertEquals(18, notification.size)
        assertEquals(AckMessage.LENGTH, notification.size)
        assertEquals(2, AckMessage.NUMBER_FIELD)
        assertEquals(16, AckMessage.TAG_LENGTH)
        assertEquals(18, ack.encode().ok().size)
        assertArrayEquals(vector.ack, ack.encode().ok())
        assertEquals(messageNumber, ack.messageNumber)
    }

    @Test
    fun tc15_sealAckIsTheMessageNumberAndTheTag() {
        val sealed = Aead.sealAck(kWb, b, Vectors.wiredId, w, payload, messageNumber).ok()
        assertArrayEquals(ack.tag, sealed.tag)
        assertEquals(messageNumber, sealed.messageNumber)
        assertArrayEquals(notification, sealed.encode().ok())
    }

    @Test
    fun tc15_theAadIsTheHashOfThePayload() {
        // 1.0.0: there is no plaintext; the hash of the payload is in the AAD (REQ-M-32).
        assertArrayEquals(vector.ackAad, AckMessage.aad(Vectors.wiredId, w, hash, messageNumber))
        assertEquals(47, AckMessage.aad(Vectors.wiredId, w, hash, messageNumber).size)
    }

    @Test
    fun tc15_verifyAckAcceptsTheValidNotification() {
        assertTrue(Aead.verifyAck(kWb, b, Vectors.wiredId, w, payload, ack))
        val message = AckMessage.decode(notification).ok()
        assertEquals(messageNumber, message.messageNumber)
        assertArrayEquals(ack.tag, message.tag)
    }

    @Test
    fun tc15_verifyAckAcceptsTheNotificationDecodedAsAMessage() {
        // The notification value split by AckMessage.decode and verified as it is.
        val message = AckMessage.decode(notification).ok()
        assertTrue(Aead.verifyAck(kWb, b, Vectors.wiredId, w, payload, message))
    }

    @Test
    fun tc15_anotherW_isBadTag() {
        // REQ-M-34: the ACK's W must be the challenge of the exchange.
        val otherW = w.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertFalse(Aead.verifyAck(kWb, b, Vectors.wiredId, otherW, payload, ack))
    }

    @Test
    fun tc15_anotherB_isBadTag() {
        // The nonce of the ACK is the B of the data message it acknowledges (REQ-M-32).
        val otherB = b.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertFalse(Aead.verifyAck(kWb, otherB, Vectors.wiredId, w, payload, ack))
    }

    @Test
    fun tc15_anAckSealedWithAnotherW_isBadTag() {
        // The wired device used another challenge: the tag does not verify with the exchange's W.
        val otherW = w.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val altered =
            Aead
                .sealAck(kWb, b, Vectors.wiredId, otherW, payload, messageNumber)
                .ok()
                .encode()
                .ok()
        assertFalse(Aead.verifyAck(kWb, b, Vectors.wiredId, w, payload, AckMessage.decode(altered).ok()))
    }

    @Test
    fun tc15_theLastOctetOfTheHashFlipped_isBadTag() {
        val alteredHash = hash.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        val aad = AckMessage.aad(Vectors.wiredId, w, alteredHash, messageNumber)
        val sealed = Aead.seal(kWb, b, aad, ByteArray(0)).ok()
        assertFalse(Aead.verifyAck(kWb, b, Vectors.wiredId, w, payload, AckMessage(messageNumber, sealed)))
    }

    @Test
    fun tc15_oneBitOfTheTagFlipped_isBadTag() {
        val altered = notification.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        assertFalse(Aead.verifyAck(kWb, b, Vectors.wiredId, w, payload, AckMessage.decode(altered).ok()))
    }

    @Test
    fun tc15_kBwInPlaceOfKWb_isBadTag() {
        assertFalse(Aead.verifyAck(kBw, b, Vectors.wiredId, w, payload, ack))
    }

    @Test
    fun tc15_kV1InPlaceOfKWb_isBadTag() {
        assertFalse(Aead.verifyAck(kV1, b, Vectors.wiredId, w, payload, ack))
    }

    @Test
    fun tc15_anotherPayload_isBadTag() {
        // The hash covers the payload the battery submitted.
        val otherPayload = payload.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        assertFalse(Aead.verifyAck(kWb, b, Vectors.wiredId, w, otherPayload, ack))
    }

    @Test
    fun tc15_anotherWiredIdIsBadTag() {
        // REQ-M-32: the AAD carries the wired device's ID.
        assertFalse(Aead.verifyAck(kWb, b, 202u, w, payload, ack))
    }

    @Test
    fun tc15_aNotificationOfAnotherLength_isRefusedBeforeTheCrypto() {
        assertEquals(DecodeError.BAD_LENGTH, AckMessage.decode(notification.copyOf(17)).err())
        assertEquals(DecodeError.BAD_LENGTH, AckMessage.decode(notification.copyOf(19)).err())
        assertEquals(DecodeError.BAD_LENGTH, AckMessage.decode(notification.copyOf(55)).err())
        assertEquals(DecodeError.BAD_LENGTH, AckMessage.decode(notification + byteArrayOf(0x00)).err())
    }
}
