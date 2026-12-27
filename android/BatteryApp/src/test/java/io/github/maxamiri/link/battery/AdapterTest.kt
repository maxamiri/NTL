// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.BatteryCommand
import io.github.maxamiri.link.protocol.BatteryEvent
import io.github.maxamiri.link.protocol.BatteryState
import io.github.maxamiri.link.protocol.Outcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The 1.0.0 adapter (REQ-S-6, REQ-G-20): the operation queue's failure events for the
 * commands of spec 1.0.0, the hold of a notification delivered before the write result
 * ([AckHold]), and the words the screen shows for a lost payload ([Delivery]).
 */
class AdapterTest {
    private class QueueFixture {
        val started = ArrayList<BatteryCommand>()
        val failed = ArrayList<BatteryCommand>()
        val queue =
            GattOperationQueue(
                start = { command ->
                    started.add(command)
                    true
                },
                fail = { command -> failed.add(command) },
            )
    }

    @Test
    fun aRefusedPieceIsWriteRefusedAndTheRetryRuleOfReqS6Applies() {
        val fixture = QueueFixture()
        val piece = BatteryCommand.WriteDataPiece(ByteArray(36))
        fixture.queue.submit(piece)
        assertEquals(BatteryEvent.WriteRefused, GattFailure.eventFor(piece))
    }

    @Test
    fun aRefusedReadOfTheFetchIsAnEmptyReadResponseAndARefusedLastAckIsDisconnected() {
        val fixture = QueueFixture()
        assertEquals(BatteryEvent.ReadResponse(null), GattFailure.eventFor(BatteryCommand.ReadFetched))
        assertEquals(
            BatteryEvent.Disconnected,
            GattFailure.eventFor(BatteryCommand.SendLastAck(ByteArray(16))),
        )
        assertNull(GattFailure.eventFor(BatteryCommand.FetchReport(Outcome.OK, 7, ByteArray(1))))
        assertNull(GattFailure.eventFor(BatteryCommand.BroadcastReport(1, 2, 3)))
    }

    @Test
    fun oneOperationAtATimeAndTheNextStartsOnTheCallback() {
        val fixture = QueueFixture()
        val first = BatteryCommand.ReadNonce
        val second = BatteryCommand.WriteDataPiece(ByteArray(4))
        fixture.queue.submit(first)
        fixture.queue.submit(second)
        assertEquals(1, fixture.queue.waiting())
        assertEquals(first, fixture.queue.inFlight())
        fixture.queue.complete(first)
        assertEquals(second, fixture.queue.inFlight())
        assertEquals(0, fixture.queue.waiting())
    }

    @Test
    fun theHoldLetsTheWriteResultGoFirstAndReleasesTheAckAfterIt() {
        val hold = AckHold()
        val ack = BatteryEvent.Notification(ByteArray(18))
        hold.arm()
        val first = hold.route(ack)
        assertTrue("the notification is held", first.isEmpty())
        assertTrue(hold.hasHeld())
        val second = hold.route(BatteryEvent.WriteResult(true))
        assertEquals(2, second.size)
        assertTrue(second[0] is BatteryEvent.WriteResult)
        assertEquals(ack, second[1])
        assertFalse(hold.hasHeld())
        val third = hold.route(ack)
        assertEquals(1, third.size)
    }

    @Test
    fun aHeldNotificationIsDroppedWhenTheExchangeEnds() {
        val hold = AckHold()
        hold.arm()
        hold.route(BatteryEvent.Notification(ByteArray(18)))
        assertTrue(hold.hasHeld())
        hold.discard()
        assertFalse(hold.hasHeld())
        assertNull(hold.route(BatteryEvent.Closed).firstOrNull { it is BatteryEvent.Notification })
    }

    @Test
    fun theDeliveryWordsOfReqS6() {
        assertEquals(
            Delivery.Case.NOT_SENT,
            Delivery.of(BatteryState.SENDING, BatteryEvent.WriteRefused, Outcome.DISCONNECTED),
        )
        assertEquals(
            Delivery.Case.UNKNOWN,
            Delivery.of(BatteryState.WAIT_ACK, BatteryEvent.TimerFired(io.github.maxamiri.link.protocol.BatteryTimer.ACK), Outcome.TIMEOUT),
        )
        assertEquals(
            Delivery.Case.UNKNOWN,
            Delivery.of(BatteryState.SENDING, BatteryEvent.Disconnected, Outcome.DISCONNECTED),
        )
        assertEquals(
            Delivery.Case.NOT_SENT,
            Delivery.of(BatteryState.CANDIDATE, BatteryEvent.Disconnected, Outcome.DISCONNECTED),
        )
        assertEquals(Delivery.Case.NONE, Delivery.of(BatteryState.WAIT_ACK, BatteryEvent.Notification(ByteArray(18)), Outcome.OK))
        assertEquals("unknown", Delivery.label(Delivery.Case.UNKNOWN))
        assertEquals("not sent", Delivery.label(Delivery.Case.NOT_SENT))
        assertEquals("-", Delivery.label(Delivery.Case.NONE))
    }
}
