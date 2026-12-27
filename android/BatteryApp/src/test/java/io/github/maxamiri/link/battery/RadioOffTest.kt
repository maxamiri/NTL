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
import io.github.maxamiri.link.protocol.BleState
import io.github.maxamiri.link.protocol.Clock
import io.github.maxamiri.link.protocol.DataMessage
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.LocationRecord
import io.github.maxamiri.link.protocol.NtlBleConfig
import io.github.maxamiri.link.protocol.Outcome
import io.github.maxamiri.link.protocol.RandomSource
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Transport
import io.github.maxamiri.link.protocol.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * the radio off (`BluetoothAdapter.ACTION_STATE_CHANGED`) in **every** state of the
 * battery role (DEF-S-2) — the core is driven to the state, `BatteryEvent.RadioUnavailable` is
 * given as the adapter does, and the session must end with the outcome RADIO (REQ-S-4 `any
 * state`), its timer cancelled, the GATT client closed (`Disconnect`), and `COOLDOWN` → `LISTENING`
 * again after the cooldown; nothing may stay behind that blocks the next session.
 */
class RadioOffTest {
    private val registry: RegistryV2 = (RegistryV2.decode(hex(DemoTestData.REGISTRY)) as Decoded.Ok).value

    private val keys = RegistrySessionKeys(registry, ScalarOwnKey(hex(DemoTestData.BATTERY_SCALAR)))

    private val payload = "NTL-T185".toByteArray()

    private val record = LocationRecord(DemoTestData.WIRED_ID, DemoTestData.EPOCH, -393176, 173840)

    private val nonce = DemoTestData.nonceMessage(hex(DemoTestData.W))

    /** The transport of the core: every command is only recorded (the adapter's calls are asserted). */
    private class Recorder : Transport {
        val commands = ArrayList<BatteryCommand>()

        override fun execute(command: BatteryCommand) {
            commands.add(command)
        }

        fun clear() {
            commands.clear()
        }
    }

    private fun session(transport: Transport): BatterySession =
        BatterySession(
            BatteryConfig(
                DemoTestData.BATTERY_DEVICE_ID,
                keys,
                NtlConfig().toProtocol(),
                NtlBleConfig(10_000, 10_000, 247),
            ),
            transport,
            Clock { 0L },
            FixedRandom(hex(DemoTestData.B)),
        )

    /** A random source that always gives [value] (12 octets for B). */
    private class FixedRandom(
        private val value: ByteArray,
    ) : RandomSource {
        override fun fill(out: ByteArray): Boolean {
            System.arraycopy(value, 0, out, 0, minOf(out.size, value.size))
            return true
        }
    }

    /** Drives a submitted session to [state] through the events of REQ-S-4; returns the core. */
    private fun toState(
        state: BatteryState,
        transport: Recorder,
        ble: BleState? = null,
    ): BatterySession {
        val core = session(transport)
        assertNull(core.beginSubmit(payload))
        if (state == BatteryState.LISTENING) {
            return core
        }
        core.onEvent(BatteryEvent.Broadcast(record, Verdict.ACCEPT, ADDRESS, -40))
        if (state == BatteryState.CANDIDATE) {
            core.onEvent(BatteryEvent.Connected)
            if (ble == BleState.DISCOVERING) {
                core.onEvent(BatteryEvent.MtuNegotiated(247))
            }
            return core
        }
        core.onEvent(BatteryEvent.Connected)
        core.onEvent(BatteryEvent.MtuNegotiated(247))
        core.onEvent(BatteryEvent.ServicesDiscovered(true))
        if (state == BatteryState.READ_NONCE) {
            return core
        }
        core.onEvent(BatteryEvent.ReadResponse(nonce))
        if (state == BatteryState.SENDING) {
            return core
        }
        core.onEvent(BatteryEvent.WriteResult(true))
        if (state == BatteryState.WAIT_ACK) {
            return core
        }
        val piece = transport.commands.filterIsInstance<BatteryCommand.WriteDataPiece>().first()
        val b = (DataMessage.decode(piece.bytes) as Decoded.Ok).value.nonce
        val ack =
            (
                Aead.sealAck(
                    keys.keysFor(DemoTestData.WIRED_ID)!!.kWB,
                    b,
                    DemoTestData.WIRED_ID,
                    hex(DemoTestData.W),
                    payload,
                    0,
                ) as Decoded.Ok
            ).value
                .encode() as Decoded.Ok
        core.onEvent(BatteryEvent.Notification(ack.value))
        if (state == BatteryState.COOLDOWN) {
            core.onEvent(BatteryEvent.Closed)
        }
        return core
    }

    private fun radioOffLeavesNoSession(state: BatteryState) {
        val transport = Recorder()
        val core = toState(state, transport)
        assertEquals(state, core.state)
        assertTrue(core.pending)
        transport.clear()
        // The adapter's dispatch reads the commands the core returns for the event (ReportOutcome
        // is not passed to the transport: the `submit` completes with it, `run` of the core skips it).
        val emitted = core.handle(BatteryEvent.RadioUnavailable)
        assertEquals(
            listOf(Outcome.RADIO),
            emitted.filterIsInstance<BatteryCommand.ReportOutcome>().map { it.outcome },
        )
        assertEquals(BatteryState.END_EXCHANGE, core.state)
        if (state != BatteryState.LISTENING) {
            // LISTENING has no timer of REQ-S-9; the scan window is the adapter's (stopped on radio off).
            assertTrue(
                "a timer must be cancelled in $state",
                emitted.any { it is BatteryCommand.CancelTimer },
            )
        }
        assertTrue("the GATT client must be closed in $state", emitted.any { it is BatteryCommand.Disconnect })
        assertFalse(core.pending)
        // REQ-S-7: END_EXCHANGE -> COOLDOWN -> LISTENING; nothing blocks the next session.
        core.onEvent(BatteryEvent.Closed)
        assertEquals(BatteryState.COOLDOWN, core.state)
        core.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        assertEquals(BatteryState.LISTENING, core.state)
        // The next submission is accepted at once.
        assertNull(core.beginSubmit(payload))
    }

    @Test
    fun radioOffInScanningEndsTheSessionWithRadio() = radioOffLeavesNoSession(BatteryState.LISTENING)

    @Test
    fun radioOffInConnectingEndsTheSessionWithRadio() = radioOffLeavesNoSession(BatteryState.CANDIDATE)

    @Test
    fun radioOffInDiscoveringEndsTheSessionWithRadio() = radioOffLeavesNoSession(BatteryState.CANDIDATE)

    @Test
    fun radioOffInReadInfoEndsTheSessionWithRadio() = radioOffLeavesNoSession(BatteryState.READ_NONCE)

    @Test
    fun radioOffInReadNonceEndsTheSessionWithRadio() = radioOffLeavesNoSession(BatteryState.READ_NONCE)

    @Test
    fun radioOffInSendingEndsTheSessionWithRadio() = radioOffLeavesNoSession(BatteryState.SENDING)

    @Test
    fun radioOffInWaitAckEndsTheSessionWithRadio() = radioOffLeavesNoSession(BatteryState.WAIT_ACK)

    @Test
    fun radioOffInCooldownChangesNothingAndTheCooldownTimerStillReturnsToScanning() {
        // No submission is pending in COOLDOWN: the `any state` row changes nothing (REQ-S-4).
        val transport = Recorder()
        val core = toState(BatteryState.COOLDOWN, transport)
        assertEquals(BatteryState.COOLDOWN, core.state)
        transport.clear()
        val emitted = core.handle(BatteryEvent.RadioUnavailable)
        assertEquals(BatteryState.COOLDOWN, core.state)
        assertTrue(emitted.none { it is BatteryCommand.ReportOutcome })
        assertTrue(emitted.none { it is BatteryCommand.Disconnect })
        core.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        assertEquals(BatteryState.LISTENING, core.state)
    }

    @Test
    fun radioOffDiscardsAHeldAckSoItNeverCrossesIntoTheNextSession() {
        // The service's onRadioChanged calls hold.discard(): the notification that arrived before
        // the DATA write result (AckHold) is dropped and a later write result passes alone.
        val hold = AckHold()
        hold.arm()
        val ack = ByteArray(18) { 0x7F }
        assertTrue(hold.route(BatteryEvent.Notification(ack)).isEmpty())
        assertTrue(hold.hasHeld())
        hold.discard()
        assertFalse(hold.hasHeld())
        assertEquals(listOf(BatteryEvent.WriteResult(true)), hold.route(BatteryEvent.WriteResult(true)))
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
