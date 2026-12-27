// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The message sizes, the layouts and the refusals of spec 1.0.0 (TC-66 … TC-84, TC-94): the
 * lengths of DEF-7, the checks of REQ-M-13, the refusal byte of REQ-M-38 and the largest payload
 * of REQ-M-42.
 */
class MessagesTest {
    private val v1 = Vectors.vector("V1")
    private val v2 = Vectors.vector("V2")
    private val v4 = Vectors.vector("V4")
    private val v5 = Vectors.vector("V5")
    private val v6 = Vectors.vector("V6")

    @Test
    fun theLengthsOfTheEightMessagesAndTheRefusalByte() {
        assertEquals(24, v1.broadcast.size)
        assertEquals(21, v1.nonceMessage.size)
        assertEquals(36 + v1.pushPayload.size, v1.data.size)
        assertEquals(18, v1.ack.size)
        assertEquals(30 + v4.fetchedPayload.size, v4.fetchedMessage?.size)
        assertEquals(16, v4.ack8?.size)
        assertEquals(30, v5.fetchedMessage?.size)
        assertEquals(1, Refusal.encode(Outcome.BAD_TAG).size)
        assertEquals(36, v1.data.size)
    }

    @Test
    fun theDataMessageOffsetsOfTc70() {
        val decoded = DataMessage.decode(v2.data).ok()
        assertEquals(Vectors.batteryId, decoded.senderId)
        assertEquals(5, decoded.registryVersion)
        assertArrayEquals(v2.b, decoded.nonce)
        assertEquals(12, decoded.payloadLength)
        assertEquals(12, decoded.ciphertext.size)
        assertArrayEquals(v2.pushPayload, Aead.openData(Vectors.kBw, decoded, Vectors.wiredId, v2.w).ok())
        assertEquals(20, DataMessage.CIPHERTEXT_OFFSET)
        assertEquals(36, DataMessage.OVERHEAD)
    }

    @Test
    fun tc69_theNonceMessageThatMustBeRefused() {
        // (a) a bit flipped in the version, the wired ID, W or the code.
        val version = v2.nonceMessage.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertEquals(Outcome.UNSUPPORTED_VERSION, (NonceMessage.validate(version, 101u, Vectors.kBc) as Validation.Refused).outcome)
        val wiredId = v2.nonceMessage.copyOf().also { it[4] = (it[4].toInt() xor 0x01).toByte() }
        assertEquals(Outcome.BAD_NONCE, (NonceMessage.validate(wiredId, 101u, Vectors.kBc) as Validation.Refused).outcome)
        val w = v2.nonceMessage.copyOf().also { it[5] = (it[5].toInt() xor 0x01).toByte() }
        assertEquals(Outcome.BAD_NONCE, (NonceMessage.validate(w, 101u, Vectors.kBc) as Validation.Refused).outcome)
        val code = v2.nonceMessage.copyOf().also { it[13] = (it[13].toInt() xor 0x01).toByte() }
        assertEquals(Outcome.BAD_NONCE, (NonceMessage.validate(code, 101u, Vectors.kBc) as Validation.Refused).outcome)
        // (b) a 20- or 22-octet message is PROTOCOL.
        assertEquals(
            Outcome.PROTOCOL,
            (NonceMessage.validate(v2.nonceMessage.copyOfRange(0, 20), 101u, Vectors.kBc) as Validation.Refused).outcome,
        )
        assertEquals(
            Outcome.PROTOCOL,
            (NonceMessage.validate(v2.nonceMessage + byteArrayOf(0), 101u, Vectors.kBc) as Validation.Refused).outcome,
        )
        // (c) version 0x05 is UNSUPPORTED_VERSION.
        val v5Version = v2.nonceMessage.copyOf().also { it[0] = 0x05 }
        assertEquals(Outcome.UNSUPPORTED_VERSION, (NonceMessage.validate(v5Version, 101u, Vectors.kBc) as Validation.Refused).outcome)
    }

    @Test
    fun tc71_aDataMessageWithOneBitChangedFailsTheTagCheck() {
        for (index in listOf(4, 5, 6, 17, 20, 32, 47)) {
            val changed = v2.data.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
            val decoded = DataMessage.decode(changed)
            assertTrue(
                "octet $index",
                decoded is Decoded.Err || Aead.openData(Vectors.kBw, (decoded as Decoded.Ok).value, 101u, v2.w) is Decoded.Err,
            )
        }
        val length = v2.data.copyOf().also { it[18] = (it[18].toInt() xor 0x01).toByte() }
        assertEquals(DecodeError.BAD_LENGTH, DataMessage.decode(length).err())
    }

    @Test
    fun tc73_anAckWithAnotherMessageNumberOrOneBitChangedIsBadTag() {
        val other =
            AckMessage
                .decode(v2.ack)
                .ok()
                .let { AckMessage(7, it.tag) }
                .encode()
                .ok()
        assertFalse(Aead.verifyAck(Vectors.kWb, v2.b, 101u, v2.w, v2.pushPayload, AckMessage.decode(other).ok()))
        val numberBit = v2.ack.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertFalse(Aead.verifyAck(Vectors.kWb, v2.b, 101u, v2.w, v2.pushPayload, AckMessage.decode(numberBit).ok()))
        val tagBit = v2.ack.copyOf().also { it[17] = (it[17].toInt() xor 0x01).toByte() }
        assertFalse(Aead.verifyAck(Vectors.kWb, v2.b, 101u, v2.w, v2.pushPayload, AckMessage.decode(tagBit).ok()))
    }

    @Test
    fun tc75_aFetchedDataMessageWithOneBitChangedIsBadTag() {
        val fetched = v4.fetchedMessage ?: throw AssertionError("V4 has no fetched data")
        for (index in listOf(0, 12, 14, 34)) {
            val changed = fetched.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
            val decoded = FetchedData.decode(changed)
            assertTrue(
                "octet $index",
                decoded is Decoded.Err ||
                    Aead.openFetched(Vectors.kWb, (decoded as Decoded.Ok).value, 101u, Vectors.batteryId, v4.b, 7) is Decoded.Err,
            )
        }
    }

    @Test
    fun tc76_theEmptyDataMessageIs36OctetsAndTheAckCarries0() {
        assertEquals(36, v1.data.size)
        assertEquals(0, DataMessage.decode(v1.data).ok().payloadLength)
        assertEquals(0, AckMessage.decode(v1.ack).ok().messageNumber)
        assertArrayEquals(ByteArray(0), Aead.openData(Vectors.kBw, DataMessage.decode(v1.data).ok(), 101u, v1.w).ok())
    }

    @Test
    fun tc82_theRefusalByteIsOneOctetOf01To03() {
        assertArrayEquals(byteArrayOf(1), Refusal.encode(Outcome.BAD_TAG))
        assertArrayEquals(byteArrayOf(2), Refusal.encode(Outcome.UNKNOWN_DEVICE))
        assertArrayEquals(byteArrayOf(3), Refusal.encode(Outcome.BAD_STATE))
        assertEquals(Outcome.BAD_TAG, Refusal.decode(byteArrayOf(1)))
        assertEquals(Outcome.UNKNOWN_DEVICE, Refusal.decode(byteArrayOf(2)))
        assertEquals(Outcome.BAD_STATE, Refusal.decode(byteArrayOf(3)))
        assertEquals(Outcome.PROTOCOL, Refusal.decode(byteArrayOf(0)))
        assertEquals(Outcome.PROTOCOL, Refusal.decode(byteArrayOf(7)))
    }

    @Test
    fun tc83_theNotReadyMessageIs30OctetsWithAnEmptyPlaintext() {
        val fetched = v5.fetchedMessage ?: throw AssertionError("V5 has no fetched data")
        val decoded = FetchedData.decode(fetched).ok()
        assertTrue(decoded.notReady)
        assertEquals(0, decoded.payloadLength)
        assertArrayEquals(ByteArray(0), Aead.openFetched(Vectors.kWb, decoded, 101u, Vectors.batteryId, v5.b, 7).ok())
    }

    @Test
    fun tc94_theLargestPayloadIs65535Octets() {
        val payload = ByteArray(65535) { index -> (index and 0xFF).toByte() }
        val sealed = Aead.sealData(Vectors.kBw, v1.b, Vectors.batteryId, 5, Vectors.wiredId, v1.w, payload).ok()
        val encoded = sealed.encode().ok()
        assertEquals(65571, encoded.size)
        assertEquals(0xFF, encoded[18].toInt() and 0xFF)
        assertEquals(0xFF, encoded[19].toInt() and 0xFF)
        assertEquals(1025, Pieces.cut(encoded, 64).size)
        assertEquals(1025, Pieces.cut(ByteArray(65565), 64).size)
        // A payload above 65 535 is refused by submit (REQ-A-5).
        val fixture = BatteryFixture()
        try {
            fixture.session.beginSubmit(ByteArray(65536))
            throw AssertionError("a payload of 65536 octets was accepted")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("65535"))
        }
    }

    @Test
    fun theDataMessageIsCompleteAt36PlusNAndAnOverrunIsRefused() {
        val assembly = DataMessageAssembly()
        val pieces = Pieces.cut(v2.data, 20)
        assertEquals(3, pieces.size)
        assertTrue(assembly.append(pieces[0]) is AssemblyResult.NeedMore)
        assertTrue(assembly.append(pieces[1]) is AssemblyResult.NeedMore)
        val complete = assembly.append(pieces[2])
        assertTrue(complete is AssemblyResult.Complete)
        assertArrayEquals(v2.data, (complete as AssemblyResult.Complete).value.encode().ok())
        val overrun = DataMessageAssembly()
        for (piece in Pieces.cut(v2.data, 20)) {
            overrun.append(piece)
        }
        assertTrue(overrun.append(byteArrayOf(0)) is AssemblyResult.Overrun)
    }

    @Test
    fun theFetchedDataIsCompleteAt30PlusNAndAnOverrunIsRefused() {
        val fetched = v4.fetchedMessage ?: throw AssertionError("V4 has no fetched data")
        val assembly = FetchedDataAssembly()
        val pieces = Pieces.cut(fetched, 20)
        var last: AssemblyResult<FetchedData> = AssemblyResult.NeedMore(0, null)
        for (piece in pieces) {
            last = assembly.append(piece)
        }
        assertTrue(last is AssemblyResult.Complete)
        assertArrayEquals(fetched, (last as AssemblyResult.Complete).value.encode().ok())
        val overrun = FetchedDataAssembly()
        for (piece in pieces) {
            overrun.append(piece)
        }
        assertTrue(overrun.append(byteArrayOf(0)) is AssemblyResult.Overrun)
    }

    @Test
    fun thePieceTableOfTheBleBinding() {
        assertEquals(20, Constants.maxPiece(23))
        assertEquals(63, Constants.maxPiece(66))
        assertEquals(64, Constants.maxPiece(67))
        assertEquals(65, Constants.maxPiece(68))
        assertEquals(97, Constants.maxPiece(100))
        assertEquals(244, Constants.maxPiece(247))
        assertEquals(509, Constants.maxPiece(512))
        assertEquals(512, Constants.maxPiece(515))
        assertEquals(64, Constants.MAX_PIECE_AT_MIN_MTU)
        assertEquals(512, Constants.MAX_PIECE)
    }

    @Test
    fun theStartUpLineQuotesTheNumbersOfReqK1() {
        val line = Constants.startupLine()
        assertTrue(line.startsWith("spec 1.0.0 "))
        assertTrue(line.contains("NTL_PROTOCOL_VERSION 0x01"))
        assertTrue(line.contains("NTL_CHALLENGE_LEN 8"))
        assertTrue(line.contains("NTL_NONCE_LEN 12"))
        assertTrue(line.contains("NTL_DATA_OVERHEAD 36"))
        assertTrue(line.contains("NTL_FETCH_OVERHEAD 30"))
        assertTrue(line.contains("NTL_MAX_PAYLOAD 65535"))
    }

    @Test
    fun theV6RegistryUpdateIsTheTwoSignedChanges() {
        assertEquals(266, v6.fetchedPayload.size)
        val changes = SignedChange.parseList(v6.fetchedPayload).ok()
        assertEquals(2, changes.size)
        assertEquals(5, changes[0].from)
        assertEquals(6, changes[0].to)
        assertEquals(1, changes[0].count)
        assertEquals(125, changes[0].length)
        assertEquals(6, changes[1].from)
        assertEquals(7, changes[1].to)
        assertEquals(1, changes[1].count)
        assertEquals(141, changes[1].length)
        assertTrue(RegistryUpdates.verify(Vectors.platformPublicKey, changes[0].sigInput(), changes[0].signature))
        assertTrue(RegistryUpdates.verify(Vectors.platformPublicKey, changes[1].sigInput(), changes[1].signature))
    }
}
