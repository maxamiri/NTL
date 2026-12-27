// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-28 at spec 1.0.0: the SETUP timer of the wired device (REQ-S-3): 30 000 ms by default
 * (`WiredSession` handles the expiry as `WiredEvent.TimerFired(peer, WiredTimer.SETUP)`), and the
 * ATT MTU response restarts neither timer (doc/implementing.md §2.3a; at the adapter level
 * `WiredAdapterTest.theMtuResponseRestartsNeitherTimer`). The test
 * delivers the expiry itself.
 */
class Tc28WiredSetupTimerTest {
    private val peer = "AA:BB:CC:DD:EE:FF"

    @Test
    fun tc28_run1_aConnectionWithNoNtlOperationIsDisconnectedAtTheSetupTimeout() {
        val fixture = WiredFixture()
        val opened = fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        assertEquals(WiredCommand.StartTimer(peer, WiredTimer.SETUP, 30_000), opened.filterIsInstance<WiredCommand.StartTimer>().single())
        assertTrue(opened.none { it is WiredCommand.StartTimer && it.timer == WiredTimer.IDLE })
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
        assertEquals(1, fixture.session.sessionCount)

        // No Disconnect before the expiry; at the expiry: Disconnect and the restart delay (2000 ms
        // of NtlWiredConfig by default), and the state is BROADCASTING again.
        val expired = fixture.session.handle(WiredEvent.TimerFired(peer, WiredTimer.SETUP))
        assertTrue(expired.contains(WiredCommand.Disconnect(peer)))
        assertTrue(expired.contains(WiredCommand.RestartBroadcastAfter(2000)))
        assertEquals(WiredState.BROADCASTING, fixture.session.state)
        assertEquals(0, fixture.session.sessionCount)
        assertTrue(fixture.session.record(peer) == null)
    }

    @Test
    fun tc28_run2_theMtuResponseTouchesNeitherTimer() {
        val fixture = WiredFixture()
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        fixture.session.setMtu(247)
        // The MTU response is not an NTL operation: the state is unchanged, the record carries no
        // timer command of its own, and the setup timer is the one that still runs (the first NTL
        // operation cancels it and starts the idle timer).
        assertEquals(247, fixture.session.mtu)
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
        val read = fixture.session.handle(WiredEvent.Requested(peer))
        assertTrue(read.contains(WiredCommand.CancelTimer(peer, WiredTimer.SETUP)))
        assertTrue(read.any { it is WiredCommand.StartTimer && it.timer == WiredTimer.IDLE })
        assertEquals(WiredState.NONCE_ISSUED, fixture.session.state)
    }
}
