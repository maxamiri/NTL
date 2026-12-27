// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-12 (T10): the state machine and an unknown device, at spec 1.0.0.
 *
 * A broadcast from device ID 999, not in the registry, has the verdict `UNKNOWN_DEVICE`: no
 * connection is attempted, no exception, the verdict is counted and no state changes. The value of
 * Outcome.UNKNOWN_DEVICE is `0x02`. Nothing is stored of a broadcast.
 */
class Tc12UnknownDeviceTest {
    private val payload = Vectors.vector("V2").pushPayload

    private fun broadcast(
        record: LocationRecord,
        verdict: Verdict,
    ): BatteryEvent = BatteryEvent.Broadcast(record, verdict, ADDRESS, -40)

    private fun unknownRecord(): LocationRecord = LocationRecord(999u, Vectors.time, 0, 0)

    @Test
    fun tc12_unknownDeviceMakesNoConnectionAndChangesNoState() {
        val fixture = BatteryFixture()
        val session = fixture.session
        session.beginSubmit(payload)
        val commands = session.handle(broadcast(unknownRecord(), Verdict.UNKNOWN_DEVICE))
        assertTrue(commands.none { it is BatteryCommand.Connect })
        assertTrue(commands.none { it is BatteryCommand.Disconnect })
        assertEquals(BatteryState.LISTENING, session.state)
        assertEquals(1, session.verdictCount(Verdict.UNKNOWN_DEVICE))
        assertNull(session.outcome)
        assertTrue(session.pending)
        assertEquals(0x02, Outcome.UNKNOWN_DEVICE.value)
    }

    @Test
    fun tc12_everyOtherVerdictIsCountedAndDropped() {
        val fixture = BatteryFixture()
        val session = fixture.session
        session.beginSubmit(payload)
        val verdicts = listOf(Verdict.BAD_LENGTH, Verdict.UNKNOWN_DEVICE, Verdict.BAD_MAC)
        for (verdict in verdicts) {
            val commands = session.handle(broadcast(record(), verdict))
            assertTrue("verdict $verdict", commands.isEmpty())
            assertEquals(BatteryState.LISTENING, session.state)
        }
        for (verdict in verdicts) {
            assertEquals(1, session.verdictCount(verdict))
        }
        // The submission is still pending.
        assertTrue(session.pending)
        assertNull(session.outcome)
    }

    @Test
    fun tc12_anAcceptedBroadcastWithoutAPayloadPendingIsCountedOnly() {
        val fixture = BatteryFixture()
        val session = fixture.session
        val commands = session.handle(broadcast(record(), Verdict.ACCEPT))
        assertTrue(commands.none { it is BatteryCommand.Connect })
        assertTrue(commands.none { it is BatteryCommand.ReportOutcome })
        assertEquals(BatteryState.LISTENING, session.state)
        assertEquals(1, session.verdictCount(Verdict.ACCEPT))
        assertFalse(session.pending)
        assertNull(session.outcome)
    }

    private fun record(): LocationRecord = LocationRecord(Vectors.wiredId, Vectors.time, Vectors.latitudeE4, Vectors.longitudeE4)

    companion object {
        private const val ADDRESS = "AA:BB:CC:DD:EE:FF"
    }
}
