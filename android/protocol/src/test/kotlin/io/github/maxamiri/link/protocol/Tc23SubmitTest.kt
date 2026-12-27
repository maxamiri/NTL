// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-23 at spec 1.0.0: `submit`, a second `submit` while one is pending and `cancel` (REQ-A-5,
 * REQ-A-6, REQ-S-4).
 *
 * The payload is `0 ≤ n ≤ 65 535` (REQ-M-42): there is no "too large" outcome and no MTU bound on
 * the payload — the data message is cut into pieces of `maxPiece(MTU)` (REQ-M-20) and an MTU below
 * 67 ends the exchange with `PROTOCOL` (REQ-G-12).
 */
class Tc23SubmitTest {
    private val payload = Vectors.vector("V2").pushPayload

    private fun accepted(fixture: BatteryFixture): List<BatteryCommand> {
        fixture.session.onEvent(acceptedBroadcast())
        return fixture.transport.commands.toList()
    }

    private fun connectingWithPayload(size: Int): BatteryFixture {
        val fixture = BatteryFixture(random = FakeRandom.of(Vectors.vector("V1").b))
        fixture.session.beginSubmit(ByteArray(size))
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        return fixture
    }

    @Test
    fun tc23_submitOf481OctetsIsAcceptedWithoutASession() {
        val fixture = BatteryFixture()
        val outcome = fixture.session.beginSubmit(ByteArray(481))
        assertNull(outcome)
        assertEquals(BatteryState.LISTENING, fixture.session.state)
        assertTrue(fixture.session.pending)
        assertTrue(fixture.transport.commands.isEmpty())
    }

    @Test
    fun tc23_beginSubmitAccepts65535AndRefuses65536() {
        val fixture = BatteryFixture()
        assertNull(fixture.session.beginSubmit(ByteArray(65_535)))
        assertTrue(fixture.session.pending)
        val fresh = BatteryFixture()
        assertThrows(IllegalArgumentException::class.java) { fresh.session.beginSubmit(ByteArray(65_536)) }
        assertFalse(fresh.session.pending)
    }

    @Test
    fun tc23_aSecondSubmitWhilePendingIsBadStateAndLeavesThePendingOne() {
        val fixture = BatteryFixture()
        assertNull(fixture.session.beginSubmit(payload))
        assertEquals(Outcome.BAD_STATE, fixture.session.beginSubmit(ByteArray(1)))
        assertTrue(fixture.session.pending)
        assertTrue(fixture.transport.commands.isEmpty())
    }

    @Test
    fun tc23_theImmediateBoundsAreTheEmptyPayloadAndThe65535OctetPayload() {
        val fixture = BatteryFixture()
        assertNull(fixture.session.beginSubmit(ByteArray(0)))
        assertTrue(fixture.session.pending)
        val full = BatteryFixture()
        assertNull(full.session.beginSubmit(ByteArray(65_535)))
        assertTrue(full.session.pending)
    }

    @Test
    fun tc23_aPayloadOf33OctetsAtMtu67IsCutIntoTwoPieces() {
        // 36 + 33 = 69 octets of data message, maxPiece(67) = 64: two pieces, no refusal.
        val fixture = connectingWithPayload(33)
        val commands = fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        assertTrue(commands.none { it is BatteryCommand.ReportOutcome })
        assertEquals(BatteryState.CANDIDATE, fixture.session.state)
        assertEquals(64, Constants.maxPiece(67))
        assertEquals(2, Pieces.cut(ByteArray(36 + 33), Constants.maxPiece(67)).size)
    }

    @Test
    fun tc23_aPayloadOf32OctetsAtMtu67Proceeds() {
        val fixture = connectingWithPayload(32)
        val commands = fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        assertTrue(commands.none { it is BatteryCommand.ReportOutcome })
        assertEquals(BatteryState.CANDIDATE, fixture.session.state)
    }

    @Test
    fun tc23_anEmptyPayloadAtMtu67Proceeds() {
        val fixture = connectingWithPayload(0)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        assertEquals(BatteryState.CANDIDATE, fixture.session.state)
        assertEquals(1, Pieces.cut(ByteArray(36), Constants.maxPiece(67)).size)
    }

    @Test
    fun tc23_anMtuOf66EndsTheExchangeWithProtocol() {
        // REQ-G-12: the MTU is at least 67 (MIN_MTU); below it the exchange ends with PROTOCOL.
        val fixture = connectingWithPayload(0)
        val commands = fixture.session.handle(BatteryEvent.MtuNegotiated(66))
        assertEquals(Outcome.PROTOCOL, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertEquals(67, Constants.MIN_MTU)
    }

    @Test
    fun tc23_thePieceTableOfTheMtuBoundaries() {
        // REQ-M-20: maxPiece(MTU) = min(MTU − 3, 512); a data message of 36 + n octets is cut into
        // that many pieces.
        val cases = listOf(Triple(212, 247, 2), Triple(213, 247, 2), Triple(208, 247, 1), Triple(209, 247, 2), Triple(0, 67, 1))
        for ((payloadLength, mtu, pieces) in cases) {
            val value = ByteArray(36 + payloadLength)
            assertEquals("payload $payloadLength at MTU $mtu", pieces, Pieces.cut(value, Constants.maxPiece(mtu)).size)
        }
        assertEquals(244, Constants.maxPiece(247))
        assertEquals(64, Constants.maxPiece(67))
        assertEquals(509, Constants.maxPiece(512))
        assertEquals(512, Constants.maxPiece(515))
    }

    @Test
    fun tc23_cancelMakesAPendingSubmitReturnCancelled() {
        val fixture = BatteryFixture()
        fixture.session.beginSubmit(payload)
        accepted(fixture)
        assertEquals(BatteryState.CANDIDATE, fixture.session.state)
        fixture.session.cancel()
        assertEquals(Outcome.CANCELLED, fixture.session.outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertTrue(fixture.transport.commands.any { it is BatteryCommand.Disconnect })
    }

    @Test
    fun tc23_cancelWithNoSubmissionPendingDoesNothing() {
        val fixture = BatteryFixture()
        val before = fixture.session.state
        fixture.session.cancel()
        assertEquals(before, fixture.session.state)
        assertTrue(fixture.transport.commands.isEmpty())
        assertNull(fixture.session.outcome)
    }
}
