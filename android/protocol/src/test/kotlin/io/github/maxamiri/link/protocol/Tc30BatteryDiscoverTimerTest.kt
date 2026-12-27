// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-30 (conformance.md): the battery `DISCOVERING` timer restarts on every ATT
 * response received in the state: responses every 2 s for 18 s do not time out, a 10 s gap gives
 * `TIMEOUT` (REQ-S-9; REQ-S-4 `DISCOVERING`; REQ-K-1). A fake clock, no radio; a submission
 * pending.
 */
class Tc30BatteryDiscoverTimerTest {
    /** A submission pending and the session in `DISCOVERING` at t = 0. */
    private fun enterDiscoveringAtZero(
        fixture: BatteryFixture,
        wheel: BatteryTimerWheel,
    ) {
        fixture.clock.set(0L)
        fixture.session.beginSubmit(SESS_PAYLOAD)
        wheel.arm(fixture.session.handle(BatteryEvent.Broadcast(SESS_RECORD, Verdict.ACCEPT, SESS_ADDRESS, -40)))
        wheel.arm(fixture.session.handle(BatteryEvent.Connected))
        val mtu = fixture.session.handle(BatteryEvent.MtuNegotiated(247))
        wheel.arm(mtu)
        assertEquals(BatteryState.CANDIDATE, fixture.session.state)
        assertTrue(mtu.contains(BatteryCommand.StartTimer(BatteryTimer.DISCOVER, TEST_DISCOVER_TIMEOUT_MS)))
        assertEquals(10_000L, wheel.dueAt(BatteryTimer.DISCOVER))
        assertTrue(!wheel.isArmed(BatteryTimer.CONNECT))
    }

    @Test
    fun tc30_run1_responsesEveryTwoSecondsForEighteenSecondsDoNotTimeOut() {
        val fixture = BatteryFixture()
        val wheel = BatteryTimerWheel(fixture.clock, fixture.session)
        enterDiscoveringAtZero(fixture, wheel)

        // Nine ATT responses of the discovery at t = 2 000, 4 000, … 18 000 ms.
        for (t in 2_000L..18_000L step 2_000L) {
            assertTrue("t = $t", wheel.advanceTo(t).isEmpty())
            val commands = fixture.session.handle(BatteryEvent.AttResponse)
            assertEquals(
                "t = $t",
                listOf(BatteryCommand.StartTimer(BatteryTimer.DISCOVER, TEST_DISCOVER_TIMEOUT_MS)),
                commands,
            )
            wheel.arm(commands)
            assertEquals("t = $t", t + TEST_DISCOVER_TIMEOUT_MS, wheel.dueAt(BatteryTimer.DISCOVER))
            assertEquals("t = $t", BatteryState.CANDIDATE, fixture.session.state)
        }

        // No expiry and no outcome before t = 28 000 ms; the state stays DISCOVERING.
        assertTrue(wheel.advanceTo(27_999L).isEmpty())
        assertEquals(BatteryState.CANDIDATE, fixture.session.state)
        assertTrue(fixture.session.outcome == null)
        assertEquals(0, fixture.session.retryCount(SESS_WIRED_ID))

        // At t = 28 000 ms TimerFired(DISCOVER): retry[d] = 1, Disconnect, DISCONNECT, no outcome.
        val expiry = wheel.advanceTo(28_000L)
        assertEquals(
            listOf(
                BatteryCommand.CancelTimer(BatteryTimer.DISCOVER),
                BatteryCommand.Disconnect,
            ),
            expiry,
        )
        assertTrue(expiry.none { it is BatteryCommand.ReportOutcome })
        assertFalse(hasReportOutcome(expiry))
        assertEquals(1, fixture.session.retryCount(SESS_WIRED_ID))
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertTrue(fixture.session.pending)
    }

    @Test
    fun tc30_run2_noResponseAfterTheStateIsEnteredTimesOutAtTenSeconds() {
        val fixture = BatteryFixture()
        val wheel = BatteryTimerWheel(fixture.clock, fixture.session)
        enterDiscoveringAtZero(fixture, wheel)

        assertTrue(wheel.advanceTo(9_999L).isEmpty())
        val expiry = wheel.advanceTo(10_000L)
        assertEquals(
            listOf(
                BatteryCommand.CancelTimer(BatteryTimer.DISCOVER),
                BatteryCommand.Disconnect,
            ),
            expiry,
        )
        assertFalse(hasReportOutcome(expiry))
        assertEquals(1, fixture.session.retryCount(SESS_WIRED_ID))
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }
}
