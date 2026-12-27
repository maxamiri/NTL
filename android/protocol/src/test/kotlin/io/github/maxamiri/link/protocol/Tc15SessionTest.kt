// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-15 at spec 1.0.0: the complete exchange of the battery device with the ACK of the vectors
 * (REQ-M-31 … REQ-M-34, vector V2: 12 octets of payload, `W` `0102030405060708`, `B`
 * `0f1e2d3c4b5a69788796a5b4`, message number 0, ACK `00002f2c…`).
 */
class Tc15SessionTest {
    private val v2 = Vectors.vector("V2")
    private val payload = v2.pushPayload

    private fun inWaitAck(): BatteryFixture {
        val fixture = BatteryFixture(random = FakeRandom.of(v2.b))
        val session = fixture.session
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        session.onEvent(BatteryEvent.ReadResponse(v2.nonceMessage))
        session.onEvent(BatteryEvent.WriteResult(true))
        assertEquals(BatteryState.WAIT_ACK, session.state)
        return fixture
    }

    private fun ackWith(
        b: ByteArray = v2.b,
        w: ByteArray = v2.w,
        number: Int = 0,
    ): ByteArray {
        val ack = Aead.sealAck(Vectors.kWb, b, Vectors.wiredId, w, payload, number)
        return (ack as Decoded.Ok).value.encode().let { (it as Decoded.Ok).value }
    }

    @Test
    fun tc15_aCompleteExchangeEndsWithOkAndTheAckOfTheVector() {
        val fixture = inWaitAck()
        val commands = fixture.session.handle(BatteryEvent.Notification(v2.ack))
        assertEquals(Outcome.OK, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertArrayEquals(v2.ack, ackWith())
        assertEquals(18, v2.ack.size)
    }

    @Test
    fun tc15_theAckIsSealedWithTheBAndWOfTheExchange() {
        val fixture = inWaitAck()
        val sent =
            fixture.transport.commands
                .filterIsInstance<BatteryCommand.WriteDataPiece>()
                .single()
        val message = DataMessage.decode(sent.bytes).ok()
        assertArrayEquals(v2.b, message.nonce)
        assertArrayEquals(v2.data, message.encode().ok())
        val ack = AckMessage.decode(v2.ack).ok()
        assertEquals(0, ack.messageNumber)
        assertTrue(Aead.verifyAck(Vectors.kWb, message.nonce, Vectors.wiredId, v2.w, payload, ack))
        assertArrayEquals(v2.ackAad, AckMessage.aad(Vectors.wiredId, v2.w, Aead.sha256(payload), 0))
    }

    @Test
    fun tc15_aTamperedAckIsBadTagInTheSession() {
        val fixture = inWaitAck()
        val tampered = v2.ack.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        val commands = fixture.session.handle(BatteryEvent.Notification(tampered))
        assertEquals(Outcome.BAD_TAG, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }

    @Test
    fun tc15_anAckWithAnotherBIsBadTagInTheSession() {
        val fixture = inWaitAck()
        val otherB = v2.b.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val commands = fixture.session.handle(BatteryEvent.Notification(ackWith(b = otherB)))
        assertEquals(Outcome.BAD_TAG, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }

    @Test
    fun tc15_anAckWithAnotherWIsBadTagInTheSession() {
        val fixture = inWaitAck()
        val otherW = v2.w.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val commands = fixture.session.handle(BatteryEvent.Notification(ackWith(w = otherW)))
        assertEquals(Outcome.BAD_TAG, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }

    @Test
    fun tc15_anAckOutOfTheBlueIsIgnored() {
        val fixture = BatteryFixture(random = FakeRandom.of(v2.b))
        val commands = fixture.session.handle(BatteryEvent.Notification(v2.ack))
        assertEquals(BatteryState.LISTENING, fixture.session.state)
        assertTrue(commands.isEmpty())
        assertNull(fixture.session.outcome)
        assertTrue(fixture.transport.commands.isEmpty())
    }

    @Test
    fun tc15_submitReturnsOkOverOnEventAndTheTransportCarriesTheCommands() {
        val fixture = BatteryFixture(random = FakeRandom.of(v2.b))
        assertNull(fixture.session.beginSubmit(payload))
        fixture.session.onEvent(acceptedBroadcast())
        assertTrue(fixture.transport.commands.any { it is BatteryCommand.Connect })
        assertEquals(BatteryState.CANDIDATE, fixture.session.state)
        assertTrue(fixture.session.pending)
    }
}
