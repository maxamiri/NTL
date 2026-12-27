// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-40 at spec 1.0.0: a DATA write that was issued is not retried (REQ-S-6).
 *
 * The test supplies `retryMax` = 2, `backoffMs` = {2000, 4000}, `writeTimeoutMs` = 5000,
 * `cooldownMs` = 8000 (REQ-A-21). The session runs from the broadcast of the vectors (verdict
 * `ACCEPT`), `CONNECTING`, the MTU 247, the discovery, the nonce message of V1 and the first piece
 * of the data message — the 12-octet payload of V2 fits one piece at MTU 247 (`maxPiece` 244).
 */
class Tc40DataWriteNotRetriedTest {
    private val params =
        testBatteryConfig(
            retryMax = 2,
            backoffMs = longArrayOf(2000, 4000),
            writeTimeoutMs = 5000,
            cooldownMs = 8000,
        )

    private val payload = Vectors.vector("V2").pushPayload

    /** A battery session driven to `SENDING` with the first data piece issued. */
    private fun enterSending(): BatteryFixture {
        val fixture = BatteryFixture(config = params)
        val session = fixture.session
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        session.onEvent(BatteryEvent.ReadResponse(Vectors.vector("V1").nonceMessage))
        assertEquals(BatteryState.SENDING, session.state)
        val issued = fixture.transport.commands.filterIsInstance<BatteryCommand.WriteDataPiece>()
        assertEquals(1, issued.size)
        val message = DataMessage.decode(issued.single().bytes).ok()
        assertTrue(Aead.openData(Vectors.kBw, message, Vectors.wiredId, Vectors.vector("V1").w).ok().contentEquals(payload))
        return fixture
    }

    @Test
    fun tc40_run1_aTimeoutAfterTheWriteWasIssuedIsFinalAndThePayloadIsDeliveredOnce() {
        val fixture = enterSending()
        val session = fixture.session
        fixture.transport.commands.clear()
        val expiry = session.handle(BatteryEvent.TimerFired(BatteryTimer.WRITE))
        val outcomes = expiry.filterIsInstance<BatteryCommand.ReportOutcome>()
        assertEquals(1, outcomes.size)
        assertEquals(Outcome.TIMEOUT, outcomes.single().outcome)
        assertEquals(BatteryState.END_EXCHANGE, session.state)
        // No retry: the DATA piece was issued (REQ-S-6). retry[d] = 0, no new Connect, no second
        // WriteDataPiece, the payload is no longer pending.
        assertEquals(0, session.retryCount(Vectors.wiredId))
        assertTrue(expiry.none { it is BatteryCommand.Connect })
        assertTrue(expiry.none { it is BatteryCommand.WriteDataPiece })
        assertFalse(session.pending)
        assertEquals(0, fixture.transport.commands.count { it is BatteryCommand.WriteDataPiece })

        // Closed -> COOLDOWN for cooldownMs (8000), then LISTENING with nothing pending.
        val closed = session.handle(BatteryEvent.Closed)
        assertEquals(listOf<BatteryCommand>(BatteryCommand.StartTimer(BatteryTimer.COOLDOWN, 8000)), closed)
        assertEquals(BatteryState.COOLDOWN, session.state)
        assertTrue(session.handle(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN)).isEmpty())
        assertEquals(BatteryState.LISTENING, session.state)
        assertFalse(session.pending)
    }

    @Test
    fun tc40_run2_aWriteThePlatformRefusesAtOnceIsNotIssuedAndIsRetried() {
        val fixture = enterSending()
        val session = fixture.session
        fixture.transport.commands.clear()

        // The platform refused the write at once — no ATT write request was sent (REQ-S-6):
        // retryMax = 2, so retry[d] = 1 and no outcome yet.
        val refused = session.handle(BatteryEvent.WriteRefused)
        assertTrue(refused.none { it is BatteryCommand.ReportOutcome })
        assertEquals(BatteryState.END_EXCHANGE, session.state)
        assertEquals(1, session.retryCount(Vectors.wiredId))
        assertTrue(refused.any { it is BatteryCommand.Disconnect })
        assertTrue(session.pending)
        val closed = session.handle(BatteryEvent.Closed)
        assertEquals(listOf<BatteryCommand>(BatteryCommand.StartTimer(BatteryTimer.COOLDOWN, 2000)), closed)
        assertEquals(BatteryState.COOLDOWN, session.state)
        session.handle(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        assertEquals(BatteryState.LISTENING, session.state)
        assertTrue(session.pending)

        // A new connection: the DATA piece was not issued, so no data message was on the air.
        assertEquals(0, fixture.transport.commands.count { it is BatteryCommand.WriteDataPiece })
        val again = session.handle(acceptedBroadcast())
        assertTrue(again.any { it is BatteryCommand.Connect })
        assertEquals(BatteryState.CANDIDATE, session.state)
    }

    @Test
    fun tc40_afterARefusedWriteTheSessionContinuesAndReportsTheNextOutcome() {
        val fixture = enterSending()
        val session = fixture.session
        session.handle(BatteryEvent.WriteRefused)
        session.handle(BatteryEvent.Closed)
        session.handle(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        session.handle(acceptedBroadcast())
        session.handle(BatteryEvent.Connected)
        session.handle(BatteryEvent.MtuNegotiated(247))
        session.handle(BatteryEvent.ServicesDiscovered(true))
        session.onEvent(BatteryEvent.ReadResponse(Vectors.vector("V1").nonceMessage))
        val commands = session.handle(BatteryEvent.WriteResult(false, 0x0D))
        val outcomes = commands.filterIsInstance<BatteryCommand.ReportOutcome>()
        assertEquals(1, outcomes.size)
        assertEquals(Outcome.PROTOCOL, outcomes.single().outcome)
        assertEquals(0, session.retryCount(Vectors.wiredId))
        assertEquals(BatteryState.END_EXCHANGE, session.state)
    }
}
