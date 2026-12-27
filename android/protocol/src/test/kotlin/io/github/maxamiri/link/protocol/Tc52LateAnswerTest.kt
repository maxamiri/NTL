// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-52 … TC-54 at spec 1.0.0: a message the state does not expect (REQ-S-12). In `SENDING` a
 * message other than an ACK or a refusal byte, and in `WAIT_ACK` a nonce message (a late copy of
 * the read answer), are dropped and counted: nothing is used, no command is emitted, no timer
 * restarts (REQ-S-9), the state does not change. The ACK, a refusal byte and the timeout that
 * follow are the ones the exchange would have had.
 */
class Tc52LateAnswerTest {
    private val v1 = Vectors.vector("V2")
    private val payload = v1.pushPayload

    /** A battery session with the payload pushed and the data message of V1 written: WAIT_ACK. */
    private fun inWaitAck(): BatteryFixture {
        val fixture = BatteryFixture(random = FakeRandom.of(v1.b))
        val session = fixture.session
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(BatteryState.SENDING, session.state)
        session.onEvent(BatteryEvent.WriteResult(true))
        assertEquals(BatteryState.WAIT_ACK, session.state)
        return fixture
    }

    private fun inSending(): BatteryFixture {
        val fixture = BatteryFixture(random = FakeRandom.of(v1.b))
        val session = fixture.session
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(BatteryState.SENDING, session.state)
        return fixture
    }

    @Test
    fun tc52_everyAnswerInSendingAndWaitAckIsDroppedAndCounted() {
        val sending = inSending()
        val read = sending.session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(BatteryState.SENDING, sending.session.state)
        assertEquals(1, sending.session.droppedRepeatCount)
        assertTrue(read.none { it is BatteryCommand.ReportOutcome })
        assertEquals(0, sending.session.ignoredAckCount)

        val waiting = inWaitAck()
        val late = waiting.session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(BatteryState.WAIT_ACK, waiting.session.state)
        assertEquals(1, waiting.session.droppedRepeatCount)
        assertTrue(late.none { it is BatteryCommand.ReportOutcome })
        assertNull(waiting.session.outcome)
    }

    @Test
    fun tc52_theAckAfterTheDropsStillEndsTheExchangeWithOk() {
        val fixture = inWaitAck()
        val session = fixture.session
        session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(2, session.droppedRepeatCount)
        val commands = session.handle(BatteryEvent.Notification(v1.ack))
        val outcome = commands.filterIsInstance<BatteryCommand.ReportOutcome>().single()
        assertEquals(Outcome.OK, outcome.outcome)
        assertEquals(BatteryState.END_EXCHANGE, session.state)
    }

    @Test
    fun tc53_aDroppedAnswerRestartsNoTimerAndTheTimeoutIsTheOriginalOne() {
        val fixture = inWaitAck()
        val session = fixture.session
        val dropped = session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertTrue(dropped.none { it is BatteryCommand.StartTimer })
        assertTrue(dropped.none { it is BatteryCommand.CancelTimer })
        assertEquals(BatteryState.WAIT_ACK, session.state)
        // The ACK timeout is the one the state started with the last piece (5000 ms by default).
        val expired = session.handle(BatteryEvent.TimerFired(BatteryTimer.ACK))
        assertEquals(Outcome.TIMEOUT, expired.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertEquals(BatteryState.END_EXCHANGE, session.state)
    }

    @Test
    fun tc54_theOtherOutcomesAreUnchangedAfterADroppedAnswerInWaitAck() {
        val fixture = inWaitAck()
        val session = fixture.session
        session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(1, session.droppedRepeatCount)
        val bad = v1.ack.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        val commands = session.handle(BatteryEvent.Notification(bad))
        assertEquals(Outcome.BAD_TAG, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertEquals(BatteryState.END_EXCHANGE, session.state)

        val second = inWaitAck()
        second.session.handle(BatteryEvent.ReadResponse(v1.nonceMessage))
        val refused = second.session.handle(BatteryEvent.Notification(byteArrayOf(0x02)))
        assertEquals(Outcome.UNKNOWN_DEVICE, refused.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
    }

    @Test
    fun tc54_inSendingANotificationOfAnotherLengthIsDroppedAndCounted() {
        val fixture = inSending()
        val session = fixture.session
        val commands = session.handle(BatteryEvent.Notification(ByteArray(5)))
        assertEquals(1, session.droppedRepeatCount)
        assertEquals(0, session.ignoredAckCount)
        assertTrue(commands.none { it is BatteryCommand.StartTimer })
        assertTrue(commands.none { it is BatteryCommand.ReportOutcome })
        assertEquals(BatteryState.SENDING, session.state)
        assertFalse(session.pending.not())
    }

    @Test
    fun tc52_aReadAnswerInOtherStatesIsNotCounted() {
        // The read answer of the nonce phase (READ_NONCE) is the message the state expects: it is
        // used, not dropped; nothing is counted until a message arrives in SENDING or WAIT_ACK.
        val fixture = BatteryFixture(random = FakeRandom.of(v1.b))
        val session = fixture.session
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(0, session.droppedRepeatCount)
        assertEquals(0, session.ignoredAckCount)
        assertEquals(BatteryState.SENDING, session.state)
    }
}
