// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.BatteryCommand
import io.github.maxamiri.link.protocol.BatteryEvent
import io.github.maxamiri.link.protocol.BatteryTimer
import io.github.maxamiri.link.protocol.Outcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * the GATT operation queue — the order, one operation at a time, and
 * the failure of each call (REQ-G-2 … REQ-G-4, REQ-M-12 … REQ-M-19). Also: the MTU the core asks
 * for, the ATT error code of a write result and `WriteRefused` for the DATA write the platform
 * refuses at once (REQ-S-6).
 */
class GattOperationQueueTest {
    private class Calls {
        val started: MutableList<BatteryCommand> = ArrayList()
        var refuseOnly: BatteryCommand? = null

        fun start(command: BatteryCommand): Boolean {
            started.add(command)
            return command !== refuseOnly
        }
    }

    private val connect = BatteryCommand.Connect(101u, "AA:BB:CC:DD:EE:FF")
    private val mtu = BatteryCommand.ExchangeMtu(247)
    private val discover = BatteryCommand.DiscoverServices
    private val subscribe = BatteryCommand.Subscribe
    private val infoRequestCommand = BatteryCommand.ReadFetched
    private val infoResponse = BatteryCommand.SendLastAck(ByteArray(16))
    private val nonce = BatteryCommand.ReadNonce
    private val data = BatteryCommand.WriteDataPiece(ByteArray(36))

    @Test
    fun anIdleQueueStartsTheCommandAtOnce() {
        val calls = Calls()
        val queue = GattOperationQueue(calls::start) { }
        queue.submit(discover)
        assertEquals(listOf<BatteryCommand>(discover), calls.started)
        assertSame(discover, queue.inFlight())
        assertEquals(0, queue.waiting())
    }

    @Test
    fun aSecondCommandWaitsForTheFirstToComplete() {
        val calls = Calls()
        val queue = GattOperationQueue(calls::start) { }
        queue.submit(discover)
        queue.submit(subscribe)
        queue.submit(infoRequestCommand)
        // One at a time: only the first call was made.
        assertEquals(listOf<BatteryCommand>(discover), calls.started)
        assertEquals(2, queue.waiting())
        queue.complete(discover)
        assertEquals(listOf(discover, subscribe), calls.started)
        queue.complete(subscribe)
        assertEquals(listOf(discover, subscribe, infoRequestCommand), calls.started)
        queue.complete(infoRequestCommand)
        assertNull(queue.inFlight())
        assertEquals(3, calls.started.size)
    }

    @Test
    fun discoverAndSubscribeKeepTheEmittedOrder() {
        // The core emits DiscoverServices and Subscribe together (REQ-S-4 DISCOVERING row).
        val calls = Calls()
        val queue = GattOperationQueue(calls::start) { }
        queue.submit(discover)
        queue.submit(subscribe)
        assertEquals(listOf<BatteryCommand>(discover), calls.started)
        queue.complete(discover)
        assertEquals(listOf<BatteryCommand>(discover, subscribe), calls.started)
    }

    @Test
    fun aCompletionOfACommandThatIsNotInFlightIsIgnored() {
        val calls = Calls()
        val queue = GattOperationQueue(calls::start) { }
        queue.submit(discover)
        queue.complete(subscribe)
        assertSame(discover, queue.inFlight())
        assertEquals(1, calls.started.size)
    }

    @Test
    fun clearDropsTheOperationInFlightAndEverythingWaiting() {
        val calls = Calls()
        val queue = GattOperationQueue(calls::start) { }
        queue.submit(discover)
        queue.submit(subscribe)
        queue.clear()
        assertNull(queue.inFlight())
        assertEquals(0, queue.waiting())
        queue.complete(discover)
        assertEquals(1, calls.started.size)
    }

    @Test
    fun theEndOfTheExchangeWaitsForTheLastAck() {
        val calls = Calls()
        var closed = 0
        val queue = GattOperationQueue(calls::start) { }
        queue.submit(infoResponse)
        queue.closeAfterLastAck { closed++ }
        assertEquals(0, closed)
        assertEquals(true, queue.closeWaits())
        assertSame(infoResponse, queue.inFlight())
        queue.complete(infoResponse)
        assertEquals(1, closed)
        assertEquals(false, queue.closeWaits())
    }

    @Test
    fun theEndOfTheExchangeDoesNotWaitForAnythingElse() {
        val calls = Calls()
        var closed = 0
        val queue = GattOperationQueue(calls::start) { }
        queue.submit(nonce)
        queue.closeAfterLastAck { closed++ }
        assertEquals(1, closed)
        assertEquals(null, queue.inFlight())
    }

    @Test
    fun aRefusedConnectIsATransportLoss() {
        assertRefused(connect, BatteryEvent.Disconnected)
    }

    @Test
    fun aRefusedMtuExchangeIsATransportLoss() {
        assertRefused(mtu, BatteryEvent.Disconnected)
    }

    @Test
    fun aRefusedDiscoveryIsServicesDiscoveredFalse() {
        assertRefused(discover, BatteryEvent.ServicesDiscovered(false))
    }

    @Test
    fun aRefusedSubscribeIsServicesDiscoveredFalse() {
        assertRefused(subscribe, BatteryEvent.ServicesDiscovered(false))
    }

    @Test
    fun aRefusedInfoRequestIsATransportLoss() {
        // REQ-S-6: the refusal is the platform's, not an ATT_ERROR_RSP of the wired device — the
        // 5-octet request never left the phone, so the outcome is DISCONNECTED and a retry is
        // allowed (the DATA write was not issued).
        assertRefused(infoRequestCommand, BatteryEvent.ReadResponse(null))
    }

    @Test
    fun aRefusedInfoResponseReadIsAnEmptyReadResponse() {
        assertRefused(infoResponse, BatteryEvent.Disconnected)
    }

    @Test
    fun aRefusedNonceReadIsAnEmptyReadResponse() {
        assertRefused(nonce, BatteryEvent.ReadResponse(null))
    }

    @Test
    fun aRefusedDataWriteIsAWriteRefusedAndNotAnAttErrorResponse() {
        // REQ-S-6: the platform refused the DATA write at once — no ATT write
        // request was sent, the DATA write was not issued. `WriteResult(false)` would be an
        // ATT_ERROR_RSP: PROTOCOL in SENDING and final, and a retry would be refused.
        assertRefused(data, BatteryEvent.WriteRefused)
        assertTrue(GattFailure.eventFor(data) != BatteryEvent.WriteResult(false, code = null))
    }

    @Test
    fun theFailureMappingCoversTheGattOperationsOnly() {
        assertNull(GattFailure.eventFor(BatteryCommand.StartTimer(BatteryTimer.CONNECT, 1L)))
        assertNull(GattFailure.eventFor(BatteryCommand.CancelTimer(BatteryTimer.CONNECT)))
        assertNull(GattFailure.eventFor(BatteryCommand.Disconnect))
        assertNull(GattFailure.eventFor(BatteryCommand.ReportOutcome(Outcome.OK)))
    }

    @Test
    fun theEndOfTheExchangeWaitsForTheHeldAckToo() {
        // REQ-M-65, REQ-A-27: the ACK without a download is a write with response; the client
        // closes only after its callback, as it does for the last ACK.
        val calls = Calls()
        var closed = 0
        val held = BatteryCommand.SendHeldAck(ByteArray(28))
        val queue = GattOperationQueue(calls::start) { }
        queue.submit(held)
        queue.closeAfterLastAck { closed++ }
        assertEquals(0, closed)
        assertEquals(true, queue.closeWaits())
        assertSame(held, queue.inFlight())
        queue.complete(held)
        assertEquals(1, closed)
        assertEquals(false, queue.closeWaits())
    }

    @Test
    fun aRefusedHeldAckIsATransportLoss() {
        assertRefused(BatteryCommand.SendHeldAck(ByteArray(28)), BatteryEvent.Disconnected)
    }

    /**
     * A first command is accepted; [command] waits behind it and is refused when its turn comes; a
     * third command waits behind [command] and must never be started.
     */
    private fun assertRefused(
        command: BatteryCommand,
        expected: BatteryEvent,
    ) {
        val calls = Calls()
        val failed = ArrayList<BatteryCommand>()
        val events = ArrayList<BatteryEvent>()
        val queue =
            GattOperationQueue(
                calls::start,
                { c ->
                    failed.add(c)
                    GattFailure.eventFor(c)?.let { events.add(it) }
                },
            )
        val first: BatteryCommand = if (command === subscribe) infoRequestCommand else subscribe
        val third: BatteryCommand =
            when (command) {
                subscribe, infoRequestCommand -> mtu
                else -> infoRequestCommand
            }
        calls.refuseOnly = command
        queue.submit(first)
        queue.submit(command)
        queue.submit(third)
        assertEquals(listOf<BatteryCommand>(first), calls.started)
        queue.complete(first)
        assertEquals(listOf(first, command), calls.started)
        assertEquals(listOf(command), failed)
        assertEquals(listOf(expected), events)
        assertNull(queue.inFlight())
        assertEquals(0, queue.waiting())
        queue.complete(third)
        assertTrue(third !in calls.started)
        assertEquals(2, calls.started.size)
    }
}
