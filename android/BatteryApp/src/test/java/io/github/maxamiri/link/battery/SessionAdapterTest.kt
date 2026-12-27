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
import io.github.maxamiri.link.protocol.BatteryTimer
import io.github.maxamiri.link.protocol.Clock
import io.github.maxamiri.link.protocol.DataMessage
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.LocationRecord
import io.github.maxamiri.link.protocol.Outcome
import io.github.maxamiri.link.protocol.RandomSource
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.SessionKeys
import io.github.maxamiri.link.protocol.Transport
import io.github.maxamiri.link.protocol.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The mapping table exercised end to end on the JVM: the fake [Platform] stands
 * for the Android adapter and answers each command of the core with the event the adapter of
 * `BatteryService` / `NtlGattClient` feeds back for the same platform callback (§2 and §3 of the
 * report). The test therefore walks the REQ-S-4 path of the battery device through the adapter's
 * exact event sequence and command order, on the 1.0.0 core (the 21-octet nonce message with a
 * challenge `W` under `K_bc`, protocol version `0x01`, the data message in pieces, the 18-octet
 * ACK with its message number — spec 1.0.0 §3).
 *
 * The last tests: a refused write against an issued
 * write (REQ-S-6), and the parameters of the app's [NtlConfig] reaching the core (REQ-A-21).
 */
class SessionAdapterTest {
    private val registry: RegistryV2 = (RegistryV2.decode(hex(DemoTestData.REGISTRY)) as Decoded.Ok).value

    private val keys = RegistrySessionKeys(registry, ScalarOwnKey(hex(DemoTestData.BATTERY_SCALAR)))

    private val payload = "NTL-T181".toByteArray()

    private val record = LocationRecord(DemoTestData.WIRED_ID, DemoTestData.EPOCH, -458712, 1705043)

    /** The transport of the core and the events the adapter would post back after each command. */
    private inner class Platform(
        private val sessionKeys: SessionKeys,
    ) : Transport {
        val commands: MutableList<BatteryCommand> = ArrayList()
        val events = ArrayDeque<BatteryEvent>()
        val outcomes: MutableList<Outcome> = ArrayList()
        var mtu: Int = 247

        /** The wired device's challenge `W` of the exchange. */
        var challenge: ByteArray = hex(DemoTestData.W)

        /** When true the frame's code is altered: the battery refuses it `BAD_NONCE`. */
        var badCode: Boolean = false
        var statusOctet: Int? = null

        /** REQ-S-6: how many DATA writes the platform refuses at once (`WriteRefused`). */
        var refuseDataWrites: Int = 0

        /** REQ-S-6: the link drops right after the DATA write was issued (`Disconnected`). */
        var disconnectOnDataWrite: Boolean = false

        override fun execute(command: BatteryCommand) {
            commands.add(command)
            val pair = sessionKeys.keysFor(DemoTestData.WIRED_ID)!!
            when (command) {
                is BatteryCommand.Connect -> events.add(BatteryEvent.Connected)
                is BatteryCommand.ExchangeMtu -> events.add(BatteryEvent.MtuNegotiated(mtu))
                BatteryCommand.DiscoverServices -> events.add(BatteryEvent.ServicesDiscovered(true))
                BatteryCommand.Subscribe -> Unit
                BatteryCommand.ReadNonce -> {
                    val frame = DemoTestData.nonceMessage(challenge)
                    if (badCode) {
                        frame[frame.size - 1] = (frame[frame.size - 1].toInt() xor 0x01).toByte()
                    }
                    events.add(BatteryEvent.ReadResponse(frame))
                }
                is BatteryCommand.WriteDataPiece -> writeData(command, pair)
                BatteryCommand.Disconnect -> events.add(BatteryEvent.Closed)
                BatteryCommand.ReadFetched -> Unit
                is BatteryCommand.SendLastAck -> Unit
                is BatteryCommand.SendHeldAck -> Unit
                is BatteryCommand.StartTimer, is BatteryCommand.CancelTimer -> Unit
                is BatteryCommand.ReportOutcome -> Unit
                is BatteryCommand.FetchReport, is BatteryCommand.BroadcastReport -> Unit
            }
        }

        private fun writeData(
            command: BatteryCommand.WriteDataPiece,
            pair: io.github.maxamiri.link.protocol.DirectionalKeys,
        ) {
            val message = (DataMessage.decode(command.bytes) as Decoded.Ok).value
            if (refuseDataWrites > 0) {
                // REQ-S-6: the platform's write call returned failure, no ATT write request was
                // sent. The adapter reports `WriteRefused`, never WriteResult(false).
                refuseDataWrites -= 1
                events.add(BatteryEvent.WriteRefused)
                return
            }
            if (disconnectOnDataWrite) {
                // The DATA write was issued and the link drops: the outcome is final (REQ-S-6).
                events.add(BatteryEvent.Disconnected)
                return
            }
            // REQ-M-36: the ATT write response, then the notification of the ack characteristic
            // (18 octets, or the 1-octet refusal byte of REQ-M-38).
            events.add(BatteryEvent.WriteResult(true))
            val status = statusOctet
            if (status != null) {
                events.add(BatteryEvent.Notification(byteArrayOf(status.toByte())))
            } else {
                // REQ-M-47: the ACK is sealed with the B of the data message, W and SHA-256(payload)
                // and carries the message number (0 here, the payload has no number).
                val ack =
                    (
                        Aead.sealAck(
                            pair.kWB,
                            message.nonce,
                            DemoTestData.WIRED_ID,
                            challenge,
                            payload,
                            0,
                        ) as Decoded.Ok
                    ).value
                        .encode()
                events.add(BatteryEvent.Notification((ack as Decoded.Ok).value))
                assertEquals(DemoTestData.BATTERY_DEVICE_ID, message.senderId)
                assertEquals(payload.size, message.payloadLength)
            }
        }
    }

    private fun session(
        platform: Platform,
        config: NtlConfig = NtlConfig(),
    ): BatterySession =
        BatterySession(
            BatteryConfig(
                DemoTestData.BATTERY_DEVICE_ID,
                keys,
                config.toProtocol(),
                config.bleConfig(),
            ),
            platform,
            Clock { 0L },
            FixedRandom(hex(DemoTestData.B)),
        )

    /** A random source that always gives [value] (12 octets for B). */
    private class FixedRandom(
        private val value: ByteArray,
    ) : RandomSource {
        override fun fill(out: ByteArray): Boolean {
            System.arraycopy(value, 0, out, 0, out.size)
            return true
        }
    }

    /**
     * Feeds [first] to the core and then every event the platform raised, in order — the serial
     * handler thread of the adapter. Returns the state after each event (the state the adapter
     * logs) and collects the `ReportOutcome` commands the core returned.
     */
    private fun drive(
        core: BatterySession,
        platform: Platform,
        first: BatteryEvent,
    ): List<BatteryState> {
        val states = ArrayList<BatteryState>()
        var event: BatteryEvent? = first
        while (event != null) {
            val commands = core.onEvent(event)
            states.add(core.state)
            for (command in commands) {
                if (command is BatteryCommand.ReportOutcome) {
                    platform.outcomes.add(command.outcome)
                }
            }
            event = platform.events.removeFirstOrNull()
        }
        return states
    }

    private fun operations(platform: Platform): List<String> =
        platform.commands
            .filterNot { it is BatteryCommand.StartTimer || it is BatteryCommand.CancelTimer }
            .map { it::class.java.simpleName }

    @Test
    fun theWholeExchangeWalksTheStatesOfReqS4ThroughTheAdapter() {
        val platform = Platform(keys)
        val core = session(platform)
        assertNull(core.beginSubmit(payload))
        assertEquals(BatteryState.LISTENING, core.state)
        val states = drive(core, platform, BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40))
        assertEquals(
            listOf(
                BatteryState.CANDIDATE,
                BatteryState.CANDIDATE,
                BatteryState.CANDIDATE,
                BatteryState.CANDIDATE,
                BatteryState.READ_NONCE,
                BatteryState.SENDING,
                BatteryState.WAIT_ACK,
                BatteryState.END_EXCHANGE,
                BatteryState.COOLDOWN,
            ),
            states,
        )
        assertEquals(listOf(Outcome.OK), platform.outcomes)
        assertEquals(
            listOf(
                "BroadcastReport",
                "Disconnect",
                "Connect",
                "ExchangeMtu",
                "DiscoverServices",
                "Subscribe",
                "ReadNonce",
                "WriteDataPiece",
                "Disconnect",
            ),
            operations(platform),
        )
        // Spec 1.0.0: nothing is stored of an exchange.
        // REQ-S-5: the COOLDOWN timer is the one that brings the device back to LISTENING.
        core.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        assertEquals(BatteryState.LISTENING, core.state)
    }

    @Test
    fun anMtuBelowTheMinimumEndsTheSessionWithTooLargeBeforeAnyRead() {
        val platform = Platform(keys)
        platform.mtu = 23
        val core = session(platform)
        assertNull(core.beginSubmit(payload))
        drive(core, platform, BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40))
        assertEquals(listOf(Outcome.PROTOCOL), platform.outcomes)
        assertEquals(listOf("BroadcastReport", "Disconnect", "Connect", "ExchangeMtu", "Disconnect"), operations(platform))
    }

    @Test
    fun aFrameWithABadCodeIsBadNonceAndNoDataIsWritten() {
        val platform = Platform(keys)
        platform.badCode = true
        val core = session(platform)
        assertNull(core.beginSubmit(payload))
        drive(core, platform, BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40))
        assertEquals(listOf(Outcome.BAD_NONCE), platform.outcomes)
        assertTrue(operations(platform).none { it == "WriteDataPiece" })
    }

    @Test
    fun aStatusNotificationIsTheOutcomeOfTheSession() {
        val platform = Platform(keys)
        platform.statusOctet = 0x03
        val core = session(platform)
        assertNull(core.beginSubmit(payload))
        drive(core, platform, BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40))
        assertEquals(listOf(Outcome.BAD_STATE), platform.outcomes)
    }

    @Test
    fun aBroadcastOfAnUnknownDeviceStartsNoSession() {
        // REQ-M-7 step 2 / REQ-M-11: a broadcast of a device that is not in the registry is
        // UNKNOWN_DEVICE, is counted and starts no session (REQ-M-8).
        val platform = Platform(keys)
        val core = session(platform)
        assertNull(core.beginSubmit(payload))
        val stranger = LocationRecord(303u, DemoTestData.EPOCH, 0, 0)
        val states = drive(core, platform, BatteryEvent.Broadcast(stranger, Verdict.UNKNOWN_DEVICE, ADDRESS, -40))
        assertEquals(listOf(BatteryState.LISTENING), states)
        assertTrue(platform.outcomes.isEmpty())
        assertTrue(platform.commands.isEmpty())
    }

    // ------------------------------------------------------------ REQ-S-6: refused against issued

    @Test
    fun aRefusedDataWriteIsNotIssuedAndIsRetried() {
        // REQ-S-6: the platform refuses the DATA write at once (`WriteRefused`). No ATT write
        // request was sent and no DATA message was on the air, so the payload stays pending, the
        // retry is allowed and no outcome is reported yet.
        val platform = Platform(keys)
        platform.refuseDataWrites = 1
        val core = session(platform)
        assertNull(core.beginSubmit(payload))
        drive(core, platform, BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40))
        assertTrue("no outcome at the refusal, retryMax is 2", platform.outcomes.isEmpty())
        assertEquals(1, core.retryCount(DemoTestData.WIRED_ID))
        assertEquals("DISCONNECT, then COOLDOWN until the backoff of REQ-S-6", BatteryState.COOLDOWN, core.state)
        assertTrue(core.pending)
        assertTrue(platform.commands.any { it is BatteryCommand.Disconnect })
        // The retry: after the COOLDOWN of REQ-S-6 the device scans again and connects; the second
        // DATA write is issued and the exchange ends OK.
        core.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        assertEquals(BatteryState.LISTENING, core.state)
        drive(core, platform, BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40))
        assertEquals(listOf(Outcome.OK), platform.outcomes)
        assertEquals(
            "two WriteDataPiece commands, the refused one and the retried one",
            2,
            operations(platform).count {
                it ==
                    "WriteDataPiece"
            },
        )
    }

    @Test
    fun aDisconnectAfterTheIssuedDataWriteIsFinalAndDeliveryIsUnknown() {
        // REQ-S-6: the DATA write was issued and the link drops: the outcome is DISCONNECTED, final,
        // and there is no retry (the wired device may have the payload). That is "delivery unknown".
        val platform = Platform(keys)
        platform.disconnectOnDataWrite = true
        val core = session(platform)
        assertNull(core.beginSubmit(payload))
        val states = drive(core, platform, BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40))
        assertEquals(listOf(Outcome.DISCONNECTED), platform.outcomes)
        assertEquals("one WriteDataPiece and no second Connect after it", 1, operations(platform).count { it == "WriteDataPiece" })
        assertEquals(0, core.retryCount(DemoTestData.WIRED_ID))
        assertEquals("DISCONNECT then COOLDOWN", BatteryState.COOLDOWN, states.last())
        assertTrue("the payload is reported, not kept for a retry", !core.pending)
        assertEquals(
            Delivery.Case.UNKNOWN,
            Delivery.of(BatteryState.SENDING, BatteryEvent.Disconnected, Outcome.DISCONNECTED),
        )
        assertEquals(
            Delivery.Case.UNKNOWN,
            Delivery.of(BatteryState.WAIT_ACK, BatteryEvent.TimerFired(BatteryTimer.ACK), Outcome.TIMEOUT),
        )
    }

    @Test
    fun aRefusedDataWriteWithNoRetryLeftReportsDeliveryNotSent() {
        // retryMax = 0 (REQ-S-6): the refusal is reported at once as DISCONNECTED, and it is the
        // "not sent" case, not "delivery unknown": nothing was on the air.
        val platform = Platform(keys)
        platform.refuseDataWrites = 1
        val core = session(platform, config = NtlConfig(retryMax = 0, backoffMs = emptyList()))
        assertNull(core.beginSubmit(payload))
        drive(core, platform, BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40))
        assertEquals(listOf(Outcome.DISCONNECTED), platform.outcomes)
        assertEquals(1, operations(platform).count { it == "WriteDataPiece" })
        assertEquals(
            Delivery.Case.NOT_SENT,
            Delivery.of(BatteryState.SENDING, BatteryEvent.WriteRefused, Outcome.DISCONNECTED),
        )
        assertEquals("not sent", Delivery.label(Delivery.Case.NOT_SENT))
    }

    // ------------------------------------------------------------ REQ-A-21: the app's parameters

    @Test
    fun theParametersOfTheAppConfigReachTheCore() {
        // REQ-A-21: the values of NtlConfig are the ones the core uses — the
        // timers of REQ-S-9, the Client Rx MTU of REQ-G-8, the retries and the bound W. A changed
        // value is the one the core's commands carry.
        val config =
            NtlConfig(
                connectTimeoutMs = 1111,
                discoverTimeoutMs = 2222,
                readTimeoutMs = 3333,
                writeTimeoutMs = 4444,
                ackTimeoutMs = 5555,
                cooldownMs = 6666,
                retryMax = 1,
                backoffMs = listOf(777),
                preferredMtu = 100,
                notReadyMax = 3,
                notReadyWaitMs = 7777,
            )
        val platform = Platform(keys)
        val core = session(platform, config = config)
        assertNull(core.beginSubmit(payload))
        drive(core, platform, BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40))
        val mtu = platform.commands.filterIsInstance<BatteryCommand.ExchangeMtu>().single()
        assertEquals("the Client Rx MTU of the app", 100, mtu.mtu)
        val timers = platform.commands.filterIsInstance<BatteryCommand.StartTimer>().associate { it.timer to it.durationMs }
        assertEquals(1111L, timers[BatteryTimer.CONNECT])
        assertEquals(2222L, timers[BatteryTimer.DISCOVER])
        assertEquals(3333L, timers[BatteryTimer.READ])
        assertEquals(4444L, timers[BatteryTimer.WRITE])
        assertEquals(5555L, timers[BatteryTimer.ACK])
        assertEquals("the cooldown of the app is the COOLDOWN timer of REQ-S-5", 6666L, timers[BatteryTimer.COOLDOWN])
        assertEquals(3, config.toProtocol().notReadyMax)
        assertEquals(7777L, config.toProtocol().notReadyWaitMs)
    }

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
