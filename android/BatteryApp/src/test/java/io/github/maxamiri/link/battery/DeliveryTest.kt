// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.BatteryEvent
import io.github.maxamiri.link.protocol.BatteryState
import io.github.maxamiri.link.protocol.BatteryTimer
import io.github.maxamiri.link.protocol.Outcome
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * "refused write against issued write" (REQ-S-6, REQ-A-8): the two
 * cases the battery screen and the `NTL` log show apart — **delivery unknown** (the DATA write was
 * issued: a `TIMEOUT` or `DISCONNECTED` is final, no retry) and **not sent** (the platform refused
 * the write at once, or the session ended before the DATA write: nothing was on the air).
 */
class DeliveryTest {
    @Test
    fun aTimeoutOrDisconnectAfterTheIssuedWriteIsDeliveryUnknown() {
        // The state before the event is SENDING (the write issued) or WAIT_ACK.
        assertEquals(
            Delivery.Case.UNKNOWN,
            Delivery.of(BatteryState.SENDING, BatteryEvent.Disconnected, Outcome.DISCONNECTED),
        )
        assertEquals(
            Delivery.Case.UNKNOWN,
            Delivery.of(BatteryState.SENDING, BatteryEvent.TimerFired(BatteryTimer.WRITE), Outcome.TIMEOUT),
        )
        assertEquals(
            Delivery.Case.UNKNOWN,
            Delivery.of(BatteryState.WAIT_ACK, BatteryEvent.Disconnected, Outcome.DISCONNECTED),
        )
        assertEquals(
            Delivery.Case.UNKNOWN,
            Delivery.of(BatteryState.WAIT_ACK, BatteryEvent.TimerFired(BatteryTimer.ACK), Outcome.TIMEOUT),
        )
    }

    @Test
    fun aWriteRefusedAtOnceIsNotSent() {
        // REQ-S-6: the platform's write call returned failure and no ATT write request was sent.
        assertEquals(
            Delivery.Case.NOT_SENT,
            Delivery.of(BatteryState.SENDING, BatteryEvent.WriteRefused, Outcome.DISCONNECTED),
        )
    }

    @Test
    fun anOutcomeBeforeTheDataWriteIsNotSent() {
        // The DATA write was never issued: a TIMEOUT or DISCONNECTED of CONNECTING … READ_NONCE.
        assertEquals(
            Delivery.Case.NOT_SENT,
            Delivery.of(BatteryState.CANDIDATE, BatteryEvent.TimerFired(BatteryTimer.CONNECT), Outcome.TIMEOUT),
        )
        assertEquals(
            Delivery.Case.NOT_SENT,
            Delivery.of(BatteryState.CANDIDATE, BatteryEvent.Disconnected, Outcome.DISCONNECTED),
        )
        assertEquals(
            Delivery.Case.NOT_SENT,
            Delivery.of(BatteryState.READ_NONCE, BatteryEvent.Disconnected, Outcome.DISCONNECTED),
        )
        assertEquals(
            Delivery.Case.NOT_SENT,
            Delivery.of(BatteryState.CANDIDATE, BatteryEvent.Disconnected, Outcome.DISCONNECTED),
        )
    }

    @Test
    fun everyOtherOutcomeSaysNothingAboutADelivery() {
        for (outcome in Outcome.entries) {
            if (outcome == Outcome.TIMEOUT || outcome == Outcome.DISCONNECTED) {
                continue
            }
            assertEquals(
                "outcome $outcome of SENDING",
                Delivery.Case.NONE,
                Delivery.of(BatteryState.SENDING, BatteryEvent.WriteResult(false, code = 0x80), outcome),
            )
            assertEquals(
                "outcome $outcome of WAIT_ACK",
                Delivery.Case.NONE,
                Delivery.of(BatteryState.WAIT_ACK, BatteryEvent.Notification(ByteArray(18)), outcome),
            )
        }
        // An ATT_ERROR_RSP to the DATA write is PROTOCOL and final (REQ-S-4 SENDING); it is not a
        // lost payload: the wired device answered.
        assertEquals(
            Delivery.Case.NONE,
            Delivery.of(BatteryState.SENDING, BatteryEvent.WriteResult(false, code = 0x80), Outcome.PROTOCOL),
        )
    }

    @Test
    fun theLabelsOfTheScreenAreDistinct() {
        assertEquals("unknown", Delivery.label(Delivery.Case.UNKNOWN))
        assertEquals("not sent", Delivery.label(Delivery.Case.NOT_SENT))
        assertEquals("-", Delivery.label(Delivery.Case.NONE))
    }
}
