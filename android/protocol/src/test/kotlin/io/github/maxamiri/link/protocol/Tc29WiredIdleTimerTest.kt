// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-29 at spec 1.0.0: the idle timer of the wired device (REQ-S-3): 10 000 ms by default,
 * started by the first NTL operation of an exchange and restarted by every NTL operation and every
 * message the adapter sends in answer to one (doc/implementing.md §2.3a).
 *
 * No activity time is stored: the first NTL
 * operation is the read of the nonce characteristic, and a data message without an outstanding `W`
 * is still an NTL operation (REQ-S-12: it is answered with the refusal byte 3).
 */
class Tc29WiredIdleTimerTest {
    private val peer = "AA:BB:CC:DD:EE:FF"
    private val v1 = Vectors.vector("V1")

    private fun fixture(): WiredFixture = WiredFixture(random = FakeRandom.of(v1.w))

    /** The idle timer is started by the operation and restarted by the answer: the last start. */
    private fun idleStart(commands: List<WiredCommand>): Long? =
        commands
            .filterIsInstance<WiredCommand.StartTimer>()
            .filter { it.timer == WiredTimer.IDLE }
            .lastOrNull()
            ?.durationMs

    @Test
    fun tc29_run1_anNtlOperationEveryNineSecondsDoesNotTimeOut() {
        val fixture = fixture()
        val wired = fixture.session
        wired.handle(WiredEvent.ExchangeOpened(peer))
        val read = wired.handle(WiredEvent.Requested(peer))
        assertEquals(10_000L, idleStart(read))
        assertEquals(WiredState.NONCE_ISSUED, wired.state)
        // Another request (refused 0x80) is still an NTL operation of the exchange: it restarts the
        // idle timer with the same 10 000 ms — no second CancelTimer(SETUP).
        val again = wired.handle(WiredEvent.Requested(peer))
        assertEquals(10_000L, idleStart(again))
        assertTrue(again.none { it is WiredCommand.CancelTimer })
        assertEquals(WiredState.NONCE_ISSUED, wired.state)
        // The idle timeout ends the exchange: Disconnect and the restart delay.
        val expired = wired.handle(WiredEvent.TimerFired(peer, WiredTimer.IDLE))
        assertTrue(expired.contains(WiredCommand.Disconnect(peer)))
        assertTrue(expired.contains(WiredCommand.RestartBroadcastAfter(2000)))
        assertEquals(WiredState.BROADCASTING, wired.state)
    }

    @Test
    fun tc29_run2_aReadOfTheNonceCharacteristicIsTheFirstNtlOperation() {
        val fixture = fixture()
        val wired = fixture.session
        val opened = wired.handle(WiredEvent.ExchangeOpened(peer))
        assertEquals(listOf(30_000L), opened.filterIsInstance<WiredCommand.StartTimer>().map { it.durationMs })
        val read = wired.handle(WiredEvent.Requested(peer))
        assertTrue(read.contains(WiredCommand.CancelTimer(peer, WiredTimer.SETUP)))
        assertEquals(10_000L, idleStart(read))
        assertEquals(WiredState.NONCE_ISSUED, wired.state)
    }

    @Test
    fun tc29_run3_aDataWriteWithNoOutstandingNonceIsStillAnNtlOperation() {
        val fixture = fixture()
        val wired = fixture.session
        wired.handle(WiredEvent.ExchangeOpened(peer))
        val commands = wired.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealedDataWithoutChallenge()))
        // REQ-S-12: a data message without an outstanding W is answered with the refusal byte 3...
        val notification = commands.filterIsInstance<WiredCommand.SendNotification>().single().value
        assertEquals(3, notification[0].toInt())
        // ...and it is an NTL operation all the same: the setup timer is cancelled and the idle
        // timer is started with 10 000 ms.
        assertTrue(commands.contains(WiredCommand.CancelTimer(peer, WiredTimer.SETUP)))
        assertEquals(10_000L, idleStart(commands))
        assertEquals(WiredState.REJECTED, wired.state)
    }

    /** A data message of V2 sealed under a challenge that was never issued. */
    private fun sealedDataWithoutChallenge(): ByteArray {
        val v2 = Vectors.vector("V2")
        val sealed =
            Aead.sealData(
                Vectors.kBw,
                v2.b,
                Vectors.batteryId,
                v2.registryVersion,
                Vectors.wiredId,
                hex("0102030405060709"),
                v2.pushPayload,
            )
        return (sealed as Decoded.Ok).value.encode().let { (it as Decoded.Ok).value }
    }
}
