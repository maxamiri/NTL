// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.common.RegistrySessionKeys
import io.github.maxamiri.link.common.ScalarOwnKey
import io.github.maxamiri.link.protocol.Aead
import io.github.maxamiri.link.protocol.BatteryCommand
import io.github.maxamiri.link.protocol.BatteryConfig
import io.github.maxamiri.link.protocol.BatteryEvent
import io.github.maxamiri.link.protocol.BatterySession
import io.github.maxamiri.link.protocol.BatteryState
import io.github.maxamiri.link.protocol.Clock
import io.github.maxamiri.link.protocol.DataMessage
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.LocationRecord
import io.github.maxamiri.link.protocol.NtlBleConfig
import io.github.maxamiri.link.protocol.Outcome
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.SecureRandomSource
import io.github.maxamiri.link.protocol.SessionKeys
import io.github.maxamiri.link.protocol.Transport
import io.github.maxamiri.link.protocol.Verdict
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * the hold of a notification that arrives before the DATA write
 * result (`AckHold`).
 *
 * The pure tests are the five cases the bench asked for — normal order, swapped order (outcome
 * `OK`), failed write, disconnect while holding, nothing carried over to the next session — and the
 * last three drive the real `BatterySession` through the hold with the event order the Huawei
 * produced on the bench (`event notification octets=56` before `write status=0`).
 */
class AckHoldTest {
    private val registry: RegistryV2 = (RegistryV2.decode(hex(DemoTestData.REGISTRY)) as Decoded.Ok).value

    private val keys = RegistrySessionKeys(registry, ScalarOwnKey(hex(DemoTestData.BATTERY_SCALAR)))

    private val payload = "NTL-T181".toByteArray()

    private val record = LocationRecord(DemoTestData.WIRED_ID, 1797725600u, -458712, 1705043)

    private val ack = ByteArray(18) { (0xA0 + it).toByte() }

    // ------------------------------------------------------------- the pure class

    @Test
    fun aNotificationInTheNormalOrderIsPassedOnAndNothingIsHeld() {
        val hold = AckHold()
        hold.arm()
        assertEquals(listOf<BatteryEvent>(BatteryEvent.WriteResult(true)), hold.route(BatteryEvent.WriteResult(true)))
        assertEquals(false, hold.hasHeld())
        // The result disarmed the hold: the notification that follows goes straight through.
        assertEquals(
            listOf<BatteryEvent>(BatteryEvent.Notification(ack)),
            hold.route(BatteryEvent.Notification(ack)),
        )
    }

    @Test
    fun aNotificationBeforeTheWriteResultIsHeldAndDeliveredAfterIt() {
        val hold = AckHold()
        hold.arm()
        assertEquals(emptyList<BatteryEvent>(), hold.route(BatteryEvent.Notification(ack)))
        assertTrue(hold.hasHeld())
        assertEquals(
            listOf(BatteryEvent.WriteResult(true), BatteryEvent.Notification(ack)),
            hold.route(BatteryEvent.WriteResult(true)),
        )
        assertFalse(hold.hasHeld())
        // Once released, the hold is over: the next notification is not held again.
        assertEquals(
            listOf<BatteryEvent>(BatteryEvent.Notification(ack)),
            hold.route(BatteryEvent.Notification(ack)),
        )
    }

    @Test
    fun theFirstNotificationHeldIsTheOneDelivered() {
        val other = ByteArray(1) { 0x03 }
        val hold = AckHold()
        hold.arm()
        assertEquals(emptyList<BatteryEvent>(), hold.route(BatteryEvent.Notification(ack)))
        assertEquals(emptyList<BatteryEvent>(), hold.route(BatteryEvent.Notification(other)))
        val routed = hold.route(BatteryEvent.WriteResult(true))
        assertEquals(2, routed.size)
        assertArrayEquals(ack, (routed[1] as BatteryEvent.Notification).value)
    }

    @Test
    fun aFailedWriteDiscardsWhatIsHeld() {
        val hold = AckHold()
        hold.arm()
        assertEquals(emptyList<BatteryEvent>(), hold.route(BatteryEvent.Notification(ack)))
        assertEquals(listOf<BatteryEvent>(BatteryEvent.WriteResult(false)), hold.route(BatteryEvent.WriteResult(false)))
        assertFalse(hold.hasHeld())
    }

    @Test
    fun aDisconnectWhileHoldingDiscardsAndNothingIsReleasedAfterwards() {
        val hold = AckHold()
        hold.arm()
        assertEquals(emptyList<BatteryEvent>(), hold.route(BatteryEvent.Notification(ack)))
        assertEquals(listOf<BatteryEvent>(BatteryEvent.Disconnected), hold.route(BatteryEvent.Disconnected))
        assertFalse(hold.hasHeld())
        // A write result that arrives after the disconnect releases nothing.
        assertEquals(listOf<BatteryEvent>(BatteryEvent.WriteResult(true)), hold.route(BatteryEvent.WriteResult(true)))
    }

    @Test
    fun aClosedSessionDiscardsWhatIsHeld() {
        val hold = AckHold()
        hold.arm()
        assertEquals(emptyList<BatteryEvent>(), hold.route(BatteryEvent.Notification(ack)))
        assertEquals(listOf<BatteryEvent>(BatteryEvent.Closed), hold.route(BatteryEvent.Closed))
        assertFalse(hold.hasHeld())
        assertEquals(listOf<BatteryEvent>(BatteryEvent.WriteResult(true)), hold.route(BatteryEvent.WriteResult(true)))
    }

    @Test
    fun nothingCarriedOverIntoTheNextSession() {
        val hold = AckHold()
        hold.arm()
        assertEquals(emptyList<BatteryEvent>(), hold.route(BatteryEvent.Notification(ack)))
        // A new connection discards the hold of the old session ...
        assertEquals(listOf<BatteryEvent>(BatteryEvent.Connected), hold.route(BatteryEvent.Connected))
        assertFalse(hold.hasHeld())
        // ... and the DATA write of the new session releases nothing stale.
        hold.arm()
        assertEquals(listOf<BatteryEvent>(BatteryEvent.WriteResult(true)), hold.route(BatteryEvent.WriteResult(true)))
    }

    @Test
    fun onlyTheDataWriteIsArmedSoOtherNotificationsPassStraightThrough() {
        // Before any DATA write (the CCC write, the nonce writes) nothing is armed: a notification
        // is handed to the core as it arrives, and a write result of the nonce characteristic
        // releases nothing.
        val hold = AckHold()
        assertEquals(
            listOf<BatteryEvent>(BatteryEvent.Notification(ack)),
            hold.route(BatteryEvent.Notification(ack)),
        )
        assertEquals(listOf<BatteryEvent>(BatteryEvent.WriteResult(true)), hold.route(BatteryEvent.WriteResult(true)))
        assertFalse(hold.hasHeld())
    }

    // --------------------------------------------------- through the real core

    @Test
    fun theSwappedOrderEndsInOkThroughTheCoreAndLooksLikeTheNormalOrder() {
        val normal = runExchange(notificationFirst = false, hold = AckHold(), writeOk = true)
        val swapped = runExchange(notificationFirst = true, hold = AckHold(), writeOk = true)
        assertEquals(listOf(Outcome.OK), normal.outcomes)
        assertEquals(listOf(Outcome.OK), swapped.outcomes)
        assertEquals(0, swapped.ignoredAcks)
        assertEquals(normal.states, swapped.states)
    }

    @Test
    fun withoutTheHoldTheSwappedOrderIsIgnoredAndTheAckTimerTimesOut() {
        // Seen on a phone: the notification came 3 ms before the write result, the core was
        // still in SENDING and ignored it (REQ-M-37), then the ACK timer expired as TIMEOUT.
        // By the spec (REQ-S-4, SENDING row): the ACK or the refusal byte that arrives before the
        // ATT write response is the answer of the exchange; without the hold the swapped order
        // ends OK as well.
        val run = runExchange(notificationFirst = true, hold = null, writeOk = true)
        assertEquals(listOf(Outcome.OK), run.outcomes)
        assertEquals(0, run.ignoredAcks)
    }

    @Test
    fun aFailedWriteInTheSwappedOrderIsProtocolAndTheHeldNotificationIsDropped() {
        val run = runExchange(notificationFirst = true, hold = AckHold(), writeOk = false)
        assertEquals(listOf(Outcome.PROTOCOL), run.outcomes)
        assertEquals(0, run.ignoredAcks)
    }

    // ---------------------------------------------------------------- harness

    private class Run(
        val core: BatterySession,
        val outcomes: List<Outcome>,
        val states: List<BatteryState>,
        val ignoredAcks: Int,
    )

    /**
     * The exchange of `SessionAdapterTest.theWholeExchangeWalksTheStatesOfReqS4ThroughTheAdapter`
     * with the two orders of the DATA write callbacks. With [hold] the events go through
     * `AckHold.route` exactly as `BatteryService.dispatch` does; the hold is armed when the core's
     * `WriteData` command is carried out (`BatteryService.execute`).
     */
    private fun runExchange(
        notificationFirst: Boolean,
        hold: AckHold?,
        writeOk: Boolean,
    ): Run {
        val platform = Platform(keys, notificationFirst, writeOk, hold)
        val core = session(platform)
        assertNull(core.beginSubmit(payload))
        val outcomes = ArrayList<Outcome>()
        val states = ArrayList<BatteryState>()
        var event: BatteryEvent? = BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40)
        while (event != null) {
            for (routed in hold?.route(event) ?: listOf(event)) {
                val commands = core.handle(routed)
                states.add(core.state)
                for (command in commands) {
                    if (command is BatteryCommand.ReportOutcome) {
                        outcomes.add(command.outcome)
                    } else {
                        platform.execute(command)
                    }
                }
            }
            event = platform.events.removeFirstOrNull()
        }
        return Run(core, outcomes, states, core.ignoredAckCount)
    }

    /** The transport of the core and the events the adapter would post back after each command. */
    private inner class Platform(
        private val sessionKeys: SessionKeys,
        private val notificationFirst: Boolean,
        private val writeOk: Boolean,
        private val hold: AckHold?,
    ) : Transport {
        val events = ArrayDeque<BatteryEvent>()

        override fun execute(command: BatteryCommand) {
            val pair = sessionKeys.keysFor(DemoTestData.WIRED_ID)!!
            when (command) {
                is BatteryCommand.Connect -> events.add(BatteryEvent.Connected)
                is BatteryCommand.ExchangeMtu -> events.add(BatteryEvent.MtuNegotiated(247))
                BatteryCommand.DiscoverServices -> events.add(BatteryEvent.ServicesDiscovered(true))
                BatteryCommand.Subscribe -> Unit
                BatteryCommand.ReadNonce -> {
                    events.add(BatteryEvent.ReadResponse(DemoTestData.nonceMessage(hex(DemoTestData.W))))
                }
                is BatteryCommand.WriteDataPiece -> {
                    hold?.arm()
                    // REQ-M-47: the ACK is sealed with the B of the data message and W || SHA-256(payload).
                    val b = (DataMessage.decode(command.bytes) as Decoded.Ok).value.nonce
                    val sealed =
                        (
                            Aead.sealAck(
                                pair.kWB,
                                b,
                                DemoTestData.WIRED_ID,
                                hex(DemoTestData.W),
                                payload,
                                0,
                            ) as Decoded.Ok
                        ).value
                            .encode()
                    val ackValue = (sealed as Decoded.Ok).value
                    if (notificationFirst) {
                        events.add(BatteryEvent.Notification(ackValue))
                        events.add(BatteryEvent.WriteResult(writeOk))
                    } else {
                        events.add(BatteryEvent.WriteResult(writeOk))
                        events.add(BatteryEvent.Notification(ackValue))
                    }
                }
                BatteryCommand.Disconnect -> events.add(BatteryEvent.Closed)
                BatteryCommand.ReadFetched -> Unit
                is BatteryCommand.SendLastAck -> Unit
                is BatteryCommand.SendHeldAck -> Unit
                is BatteryCommand.StartTimer, is BatteryCommand.CancelTimer -> Unit
                is BatteryCommand.ReportOutcome -> Unit
                is BatteryCommand.FetchReport, is BatteryCommand.BroadcastReport -> Unit
            }
        }
    }

    private fun session(platform: Platform): BatterySession =
        BatterySession(
            BatteryConfig(
                DemoTestData.BATTERY_DEVICE_ID,
                keys,
                NtlConfig().toProtocol(),
                NtlBleConfig(10_000, 10_000, 247),
            ),
            platform,
            Clock { 0L },
            SecureRandomSource(),
        )

    private fun hex(text: String): ByteArray {
        val out = ByteArray(text.length / 2)
        for (index in out.indices) {
            out[index] = text.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    companion object {
        private const val ADDRESS = "AA:BB:CC:DD:EE:FF"
    }
}
