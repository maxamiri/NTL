// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * DEF-M-10, REQ-M-65, REQ-M-66, REQ-N-17 (spec §3.9, `crypto.md` §2.5): the ACK without a
 * download — its 28 octets, its 19-octet associated data, the check of the tag — against the
 * vector V4 of `conformance.md` §2.1 and the negative cases of §2.3 (TC-110).
 */
class HeldAckTest {
    private val v4 = Vectors.vector("V4")
    private val v1 = Vectors.vector("V1")

    private fun h4(): ByteArray = v4.h ?: throw AssertionError("V4 has no H")

    @Test
    fun tc110_theHeldAckOfV4IsOctetForOctetTheVector() {
        assertEquals(28, HeldAck.LENGTH)
        assertEquals(19, HeldAck.AAD_LENGTH)
        assertEquals(12, HeldAck.NONCE_LENGTH)
        assertArrayEquals(v4.heldAad, HeldAck.aad(Vectors.batteryId, v4.b, v4.messageNumber))
        assertEquals(19, v4.heldAad?.size)
        val sealed = HeldAck.seal(Vectors.kBw, h4(), Vectors.batteryId, v4.b, v4.messageNumber).ok()
        assertArrayEquals(v4.held, sealed)
        assertEquals(28, sealed.size)
        assertArrayEquals(h4(), sealed.copyOfRange(0, 12))
        assertTrue(HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, v4.messageNumber, sealed))
    }

    @Test
    fun tc110_theTwoNewNegativeCasesOfTheFileAreRefused() {
        val cases = Vectors.negatives.filter { it.message == "held" }
        assertEquals(2, cases.size)
        assertEquals(setOf("H", "tag"), cases.map { it.field }.toSet())
        for (case in cases) {
            assertEquals(case.case, 28, case.messageLength)
            assertEquals(case.case, "fail", case.expected)
            assertFalse(
                case.case,
                HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, v4.messageNumber, case.changed),
            )
        }
    }

    @Test
    fun tc110_oneBitOfHOrOfTheTagChangedIsRefused() {
        val held = v4.held ?: throw AssertionError("V4 has no held")
        for (octet in 0 until HeldAck.LENGTH) {
            val changed = held.copyOf().also { it[octet] = (it[octet].toInt() xor 0x01).toByte() }
            assertFalse(
                "octet $octet of H or of the tag",
                HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, v4.messageNumber, changed),
            )
        }
    }

    @Test
    fun tc110_theBOfAnotherExchangeIsRefused() {
        val held = v4.held ?: throw AssertionError("V4 has no held")
        assertFalse(HeldAck.verify(Vectors.kBw, Vectors.batteryId, v1.b, v4.messageNumber, held))
        assertNotEquals(v4.b.toList(), v1.b.toList())
    }

    @Test
    fun tc110_anotherNumberIsRefused() {
        val held = v4.held ?: throw AssertionError("V4 has no held")
        assertFalse(HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, 8, held))
        assertFalse(HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, 0, held))
        val sealed8 = HeldAck.seal(Vectors.kBw, h4(), Vectors.batteryId, v4.b, 8).ok()
        assertFalse(HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, 7, sealed8))
        assertArrayEquals(
            "the AAD carries the message number, little-endian",
            hex("06ca0000000102030405060708090a0b0c0800"),
            HeldAck.aad(Vectors.batteryId, v4.b, 8),
        )
    }

    @Test
    fun tc110_anotherBatteryOrAnotherKeyIsRefused() {
        val held = v4.held ?: throw AssertionError("V4 has no held")
        assertFalse(HeldAck.verify(Vectors.kBw, 203u, v4.b, v4.messageNumber, held))
        assertFalse(HeldAck.verify(Vectors.kWb, Vectors.batteryId, v4.b, v4.messageNumber, held))
    }

    @Test
    fun tc110_27And29OctetsAreRefused() {
        val held = v4.held ?: throw AssertionError("V4 has no held")
        assertEquals(28, held.size)
        assertFalse(HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, v4.messageNumber, held.copyOfRange(0, 27)))
        assertFalse(HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, v4.messageNumber, held + byteArrayOf(0)))
        assertFalse(HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, v4.messageNumber, ByteArray(0)))
    }

    @Test
    fun tc110_theHeldAckIsNotTheLastAckAndTheLastAckIsNotTheHeldAck() {
        val held = v4.held ?: throw AssertionError("V4 has no held")
        val n = v4.n ?: throw AssertionError("V4 has no N")
        assertFalse(
            "the type octet 0x06 differs from 0x05",
            LastAck.verify(Vectors.kBw, n, Vectors.batteryId, v4.b, v4.fetchedPayload, held.copyOfRange(12, 28)),
        )
        assertFalse(
            "a 16-octet last ACK is not the 28-octet held ACK",
            HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, v4.messageNumber, v4.ack8 ?: ByteArray(0)),
        )
    }

    @Test
    fun tc110_theSealUsesHAsItsNonceNeverB() {
        val h = h4()
        val withH = HeldAck.seal(Vectors.kBw, h, Vectors.batteryId, v4.b, v4.messageNumber).ok()
        val withB = HeldAck.seal(Vectors.kBw, v4.b, Vectors.batteryId, v4.b, v4.messageNumber).ok()
        assertArrayEquals(h, withH.copyOfRange(0, 12))
        assertArrayEquals(v4.b, withB.copyOfRange(0, 12))
        assertNotEquals(withH.toList(), withB.toList())
        assertEquals(28, withB.size)
        assertFalse(
            "the tag of the message with H plus the H of the message sealed with B does not verify",
            HeldAck.verify(Vectors.kBw, Vectors.batteryId, v4.b, v4.messageNumber, h + withB.copyOfRange(12, 28)),
        )
    }
}
