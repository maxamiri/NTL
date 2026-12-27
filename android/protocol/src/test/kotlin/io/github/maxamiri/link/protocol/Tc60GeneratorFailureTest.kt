// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-60 at spec 1.0.0: the random generator fails, on both sides, and returns all zeros or a
 * partly filled buffer (REQ-C-12).
 *
 * Wired: no nonce message, the read is refused `0x80` (NOT_NOW on BLE), no `W` outstanding, the
 * state unchanged, and a later request with a working generator is served. Battery: no data
 * message, the outcome is `PROTOCOL`, no `B` is kept (the next attempt draws again). `B` is drawn anew for every data message (REQ-N-15, TC-97).
 */
class Tc60GeneratorFailureTest {
    private val peer = "AA:BB:CC:DD:EE:FF"
    private val v1 = Vectors.vector("V1")
    private val payload = Vectors.vector("V2").pushPayload

    private fun wiredInExchange(fixture: WiredFixture) {
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
    }

    private fun batteryInReadNonce(fixture: BatteryFixture) {
        val session = fixture.session
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        assertEquals(BatteryState.READ_NONCE, session.state)
    }

    private fun wiredAnswers(commands: List<WiredCommand>): List<WiredCommand> =
        commands.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer }

    @Test
    fun tc60_wiredAFailedGeneratorIsRefused80WithNoFrameAndNoOutstandingChallenge() {
        // (a) the generator reports failure at a request for the nonce message.
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        fixture.random.fail = true
        wiredInExchange(fixture)
        val commands = wiredAnswers(fixture.session.handle(WiredEvent.Requested(peer)))
        assertEquals(listOf<WiredCommand>(WiredCommand.AttErrorResponse(peer, 0x80)), commands)
        assertEquals(0, fixture.random.draws)
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
        assertNull(fixture.session.record(peer)?.outstandingW)
        // A later request with a working generator is served.
        fixture.random.fail = false
        val served = fixture.session.handle(WiredEvent.Requested(peer))
        val message = served.filterIsInstance<WiredCommand.RespondRead>().single().value
        assertArrayEquals(v1.nonceMessage, message)
        assertArrayEquals(v1.w, NonceMessage.decode(message).ok().challenge)
        assertEquals(WiredState.NONCE_ISSUED, fixture.session.state)
    }

    @Test
    fun tc60_wiredAnAllZeroChallengeIsAFailureToo() {
        // (b) it returns 8 zero octets.
        val fixture = WiredFixture(random = FakeRandom(listOf(ByteArray(8))))
        wiredInExchange(fixture)
        val commands = wiredAnswers(fixture.session.handle(WiredEvent.Requested(peer)))
        assertEquals(listOf<WiredCommand>(WiredCommand.AttErrorResponse(peer, 0x80)), commands)
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
        assertNull(fixture.session.record(peer)?.outstandingW)
    }

    @Test
    fun tc60_wiredAPartlyFilledChallengeIsAFailureToo() {
        // (c) it fills 7 of the 8 octets: the buffer is not valid and is not used.
        val fixture = WiredFixture(random = FakeRandom(listOf(hex("01020304050607"))))
        wiredInExchange(fixture)
        val commands = fixture.session.handle(WiredEvent.Requested(peer))
        assertTrue(commands.none { it is WiredCommand.RespondRead })
        assertEquals(listOf<WiredCommand>(WiredCommand.AttErrorResponse(peer, 0x80)), wiredAnswers(commands))
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
        assertNull(fixture.session.record(peer)?.outstandingW)
        assertEquals(0, fixture.random.draws)
    }

    @Test
    fun tc60_batteryAGeneratorFailureAtTheFirstUseWritesNoDataMessage() {
        // (d) the generator reports failure at the draw of B.
        val fixture = BatteryFixture(random = FakeRandom(listOf(v1.b)))
        fixture.random.fail = true
        batteryInReadNonce(fixture)
        val commands = fixture.session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(Outcome.PROTOCOL, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertTrue(commands.none { it is BatteryCommand.WriteDataPiece })
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertEquals(0, fixture.random.draws)
        assertFalse(fixture.session.pending)
    }

    @Test
    fun tc60_batteryAnAllZeroBIsAFailureToo() {
        // (e) it returns 12 zero octets.
        val fixture = BatteryFixture(random = FakeRandom(listOf(ByteArray(12))))
        batteryInReadNonce(fixture)
        val commands = fixture.session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(Outcome.PROTOCOL, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertTrue(commands.none { it is BatteryCommand.WriteDataPiece })
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }

    @Test
    fun tc60_batteryAPartlyFilledBIsAFailureTooAndTheNextAttemptDrawsAgain() {
        // (f) it fills 11 of the 12 octets: no B, PROTOCOL, nothing kept; the next attempt draws.
        val fixture = BatteryFixture(random = FakeRandom(listOf(hex("0f1e2d3c4b5a69788796a5"))))
        batteryInReadNonce(fixture)
        val commands = fixture.session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(Outcome.PROTOCOL, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertTrue(commands.none { it is BatteryCommand.WriteDataPiece })
        assertEquals(0, fixture.random.draws)
        // A second attempt with a working generator draws a new B and writes the data message.
        val session = fixture.session
        session.onEvent(BatteryEvent.Closed)
        session.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        val retry = session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(1, retry.filterIsInstance<BatteryCommand.WriteDataPiece>().size)
        assertEquals(BatteryState.SENDING, session.state)
        assertEquals(1, fixture.random.draws)
    }

    @Test
    fun tc60_generatorFailureAtTheNextMessageLeavesNoBAndTheNextAttemptDrawsAgain() {
        // 1.0.0 (REQ-N-15): B is drawn for every data message. A failure at the draw of the second
        // message is PROTOCOL, no data message; nothing of the first B is reused, and the next
        // attempt draws a new B.
        val fixture = BatteryFixture(random = FakeRandom(listOf(v1.b)))
        val session = fixture.session
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(BatteryState.SENDING, session.state)
        assertEquals(1, fixture.random.draws)
        session.onEvent(BatteryEvent.Cancel)

        // A second submission with a failing generator: no data message, PROTOCOL.
        fixture.random.fail = true
        session.onEvent(BatteryEvent.Closed)
        session.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        val failed = session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(Outcome.PROTOCOL, failed.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertTrue(failed.none { it is BatteryCommand.WriteDataPiece })
        assertEquals(BatteryState.END_EXCHANGE, session.state)

        // The next attempt with a working generator draws again: not the B of the first message.
        session.onEvent(BatteryEvent.Closed)
        session.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        fixture.random.fail = false
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        val next = session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        val piece = next.filterIsInstance<BatteryCommand.WriteDataPiece>().single()
        val message = DataMessage.decode(piece.bytes).ok()
        assertFalse(message.nonce.contentEquals(v1.b))
        assertEquals(2, fixture.random.draws)
    }
}
