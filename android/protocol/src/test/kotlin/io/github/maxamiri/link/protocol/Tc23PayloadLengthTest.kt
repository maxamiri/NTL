// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-23 at spec 1.0.0: the payload length arithmetic and the DATA write value length (DEF-M-4):
 * the write value is 36 + n octets (`u32le(batteryId) || u16le(registryVersion) || B(12) ||
 * u16le(n) || ciphertext(n) || tag(16)`), the payload is 0 to 65 535 octets, and a piece is
 * `maxPiece(MTU) = min(MTU − 3, 512)` octets (REQ-M-20). There is no 480-octet bound and no "too
 * large" outcome in 1.0.0 (REQ-M-42, TC-94).
 */
class Tc23PayloadLengthTest {
    private val b = Vectors.vector("V2").b

    private fun dataMessage(
        ciphertext: ByteArray,
        tag: ByteArray = ByteArray(16),
        nonce: ByteArray = b,
    ): DataMessage = DataMessage(Vectors.batteryId, 5, nonce, ciphertext, tag)

    @Test
    fun tc23_maxPiece_isMtuMinus3() {
        assertEquals(32, Constants.maxPiece(35))
        assertEquals(63, Constants.maxPiece(66))
        assertEquals(64, Constants.maxPiece(67))
        assertEquals(65, Constants.maxPiece(68))
        assertEquals(244, Constants.maxPiece(247))
        assertEquals(509, Constants.maxPiece(512))
        assertEquals(512, Constants.maxPiece(515))
        assertEquals(Constants.MAX_PIECE_AT_MIN_MTU, Constants.maxPiece(Constants.MIN_MTU))
        assertEquals(Constants.MAX_PIECE, Constants.maxPiece(1000))
    }

    @Test
    fun tc23_theLongestPayloadIs65535Octets() {
        assertEquals(65_535, Constants.MAX_PAYLOAD)
        assertEquals(65_535, DataMessage.MAX_LENGTH - DataMessage.OVERHEAD)
        assertEquals(36, DataMessage.MIN_LENGTH)
        assertEquals(36, DataMessage.OVERHEAD)
        assertEquals(Constants.DATA_OVERHEAD, DataMessage.OVERHEAD)
        // The largest data message at MTU 247: ceil((36 + 65535) / 244) = 269 pieces.
        assertEquals(269, (36 + 65_535 + 244 - 1) / 244)
    }

    @Test
    fun tc23_writeValue_isThePayloadPlus36() {
        for (payloadLength in intArrayOf(0, 12, 32, 71, 224, 480)) {
            val ciphertext = ByteArray(payloadLength) { index -> (index and 0xFF).toByte() }
            val tag = ByteArray(DataMessage.TAG_LENGTH) { index -> (0xA0 + index).toByte() }
            val value = dataMessage(ciphertext, tag).encode().ok()
            assertEquals(payloadLength + 36, value.size)
            val decoded = DataMessage.decode(value).ok()
            assertEquals(Vectors.batteryId, decoded.senderId)
            assertEquals(5, decoded.registryVersion)
            assertArrayEquals(b, decoded.nonce)
            assertEquals(payloadLength, decoded.payloadLength)
            assertArrayEquals(ciphertext, decoded.ciphertext)
            assertArrayEquals(tag, decoded.tag)
        }
    }

    @Test
    fun tc23_a36OctetWriteValue_isAnEmptyPayload() {
        // The smallest DATA message is 36 octets: 4 sender + 2 registry version + 12 B + 2 length
        // + 0 ciphertext + 16 tag.
        val value = ByteArray(36)
        value[0] = 0xCA.toByte()
        val decoded = DataMessage.decode(value).ok()
        assertEquals(202u, decoded.senderId)
        assertEquals(0, decoded.payloadLength)
        assertEquals(0, decoded.ciphertext.size)
        assertEquals(16, decoded.tag.size)
        assertEquals(36, value.size)
        assertEquals(36, DataMessage.OVERHEAD)
    }

    @Test
    fun tc23_aPayloadOf29Octets_doesNotFitOnePieceAtMtu67() {
        // With MTU 67 a piece is 64 octets: a data message of 36 + n octets fits in one piece for
        // n <= 28 and needs two pieces from n = 29 (REQ-M-20).
        val payload28 = ByteArray(28)
        val payload29 = ByteArray(29)
        assertTrue(payload28.size + 36 <= Constants.maxPiece(67))
        assertTrue(payload29.size + 36 > Constants.maxPiece(67))
        assertEquals(1, Pieces.cut(dataMessage(payload28).encode().ok(), Constants.maxPiece(67)).size)
        assertEquals(2, Pieces.cut(dataMessage(payload29).encode().ok(), Constants.maxPiece(67)).size)
    }

    @Test
    fun tc23_aWriteValueOver65535OctetsOfPayload_isRejected() {
        val ciphertext = ByteArray(65_536)
        assertEquals(DecodeError.BAD_LENGTH, dataMessage(ciphertext).encode().err())
        assertEquals(DecodeError.BAD_LENGTH, DataMessage.decode(ByteArray(65_536 + 36)).err())
        assertEquals(DecodeError.BAD_LENGTH, DataMessage.decode(ByteArray(65_536 + 37)).err())
        assertEquals(DecodeError.BAD_LENGTH, dataMessage(ByteArray(480), ByteArray(15)).encode().err())
        assertEquals(DataMessage.MAX_LENGTH, dataMessage(ByteArray(65_535)).encode().ok().size)
        assertEquals(65_535 + 36, DataMessage.MAX_LENGTH)
    }

    @Test
    fun tc23_aWriteValueUnder36Octets_isRejected() {
        for (length in intArrayOf(0, 4, 16, 20, 35)) {
            assertEquals("length $length", DecodeError.BAD_LENGTH, DataMessage.decode(ByteArray(length)).err())
        }
    }

    @Test
    fun tc23_aNonceBNotOf12Octets_isRefused() {
        try {
            dataMessage(ByteArray(0), ByteArray(16), nonce = ByteArray(11))
            throw AssertionError("a DATA message with 11 octets of B was built")
        } catch (e: IllegalArgumentException) {
            assertEquals(true, e.message!!.contains("B"))
        }
    }

    @Test
    fun tc23_theTwoBoundsOf700() {
        // The binding bound: the ATT value of one piece, 512 octets (REQ-M-20); the payload bound:
        // 65 535 octets (REQ-M-42). A payload of 65 535 octets is 65 571 octets of data message,
        // 269 pieces of 244 octets at MTU 247 (vector V3 is the 150-octet piece check: 3 × 64).
        assertEquals(512, Constants.MAX_PIECE)
        assertEquals(65535, Constants.MAX_PAYLOAD)
        assertEquals(64, Constants.maxPiece(Constants.MIN_MTU))
        assertEquals(269, (36 + 65_535 + 244 - 1) / 244)
        assertEquals(3, Vectors.vector("V3").pieces.size)
        assertEquals(64, Vectors.vector("V3").pieceSize)
    }
}
