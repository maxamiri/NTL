// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The battery device's nonce `B` at spec 1.0.0 (REQ-N-15, TC-97): `B` is drawn anew for every
 * data message; it is never `B + 1` of the last one. A generator failure or an all-zero value
 * writes no data message (outcome `PROTOCOL`).
 */
class BatteryNonceTest {
    private val v1 = Vectors.vector("V1")
    private val v2 = Vectors.vector("V2")
    private val payload = v2.pushPayload

    /** Drives a battery session to a SENDING data message and returns the decoded message. */
    private fun toSending(fixture: BatteryFixture): DataMessage {
        val session = fixture.session
        if (!session.pending) {
            session.beginSubmit(payload)
        }
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.transport.commands.clear()
        session.onEvent(BatteryEvent.ReadResponse(v2.nonceMessage))
        assertEquals(BatteryState.SENDING, session.state)
        val piece =
            fixture.transport.commands
                .filterIsInstance<BatteryCommand.WriteDataPiece>()
                .single()
        return DataMessage.decode(piece.bytes).ok()
    }

    private fun ackOf(b: ByteArray): ByteArray =
        (Aead.sealAck(Vectors.kWb, b, Vectors.wiredId, v2.w, payload, 0) as Decoded.Ok).value.encode().let {
            (it as Decoded.Ok).value
        }

    private fun finishOk(
        fixture: BatteryFixture,
        b: ByteArray,
    ) {
        val session = fixture.session
        session.onEvent(BatteryEvent.WriteResult(true))
        session.onEvent(BatteryEvent.Notification(ackOf(b)))
        assertEquals(Outcome.OK, session.outcome)
        session.onEvent(BatteryEvent.Closed)
        session.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        assertEquals(BatteryState.LISTENING, session.state)
    }

    @Test
    fun theFirstDataMessageCarriesTheVectorB() {
        val fixture = BatteryFixture(random = FakeRandom.of(v2.b))
        val message = toSending(fixture)
        assertArrayEquals(v2.b, message.nonce)
        assertArrayEquals(v2.data, message.encode().ok())
        assertEquals(1, fixture.random.draws)
    }

    @Test
    fun bIsDrawnAnewForEveryFurtherDataMessage() {
        // 1.0.0 (REQ-N-15): two exchanges, each ending OK: the second data message carries the
        // second draw of the generator, not B + 1 of the first.
        val fixture = BatteryFixture(random = FakeRandom.of(v2.b, v1.b))
        val session = fixture.session
        val first = toSending(fixture)
        assertArrayEquals(v2.b, first.nonce)
        finishOk(fixture, v2.b)

        val second = toSending(fixture)
        assertArrayEquals(v1.b, second.nonce)
        assertNotEquals(v2.b.toList(), second.nonce.toList())
        assertFalse(second.nonce.contentEquals(increment(v2.b)))
        assertEquals(2, fixture.random.draws)
        assertEquals(BatteryState.SENDING, session.state)
    }

    @Test
    fun bIsDrawnAnewAfterALostMessageAndAnExchangeWithoutAnAck() {
        // The data message is sealed, the write times out, no ACK ever comes: the next message
        // draws a new B (not B + 1).
        val fixture = BatteryFixture(random = FakeRandom.of(v2.b))
        val session = fixture.session
        val first = toSending(fixture)
        session.onEvent(BatteryEvent.WriteResult(true))
        val timedOut = session.handle(BatteryEvent.TimerFired(BatteryTimer.ACK))
        assertEquals(Outcome.TIMEOUT, timedOut.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        session.onEvent(BatteryEvent.Closed)
        session.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))

        val second = toSending(fixture)
        assertFalse(first.nonce.contentEquals(second.nonce))
        assertFalse(second.nonce.contentEquals(increment(first.nonce)))
        assertEquals(2, fixture.random.draws)
    }

    @Test
    fun bIsDrawnAgainForAnotherWiredDevice() {
        // The message to another wired device (103) carries a new draw, as for every message.
        val entries =
            listOf(
                RegistryEntry(101u, Role.WIRED, Vectors.wiredPublicKey, hex("00112233445566778899aabbccddeeff"), Vectors.kBc),
                RegistryEntry(103u, Role.WIRED, Vectors.wiredPublicKey, hex("00112233445566778899aabbccddef00"), Vectors.kBc),
                RegistryEntry(202u, Role.BATTERY, Vectors.batteryPublicKey, ByteArray(16)),
            )
        val keys = DemoKeys(ownPrivate = Vectors.batteryPrivate)
        keys.replace(RegistryV2(5, entries))
        val fixture = BatteryFixture(random = FakeRandom.of(v2.b, v1.b), keys = keys)
        val session = fixture.session
        val first = toSending(fixture)
        assertArrayEquals(v2.b, first.nonce)
        finishOk(fixture, v2.b)

        val w2 = hex("131415161718191a")
        val message = NonceMessage(0x01, 103u, w2, NonceMessage.code(Vectors.kBc, 103u, w2).ok()).encode()
        session.beginSubmit(payload)
        session.onEvent(
            BatteryEvent.Broadcast(
                LocationRecord(103u, Vectors.time, Vectors.latitudeE4, Vectors.longitudeE4),
                Verdict.ACCEPT,
                "AA:BB:CC:DD:EE:FF",
                -40,
            ),
        )
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.transport.commands.clear()
        session.onEvent(BatteryEvent.ReadResponse(message))
        val second =
            DataMessage
                .decode(
                    fixture.transport.commands
                        .filterIsInstance<BatteryCommand.WriteDataPiece>()
                        .single()
                        .bytes,
                ).ok()
        assertNotEquals(v2.b.toList(), second.nonce.toList())
        assertFalse(second.nonce.contentEquals(increment(v2.b)))
        assertEquals(2, fixture.random.draws)
        assertEquals(Vectors.batteryId, second.senderId)
        assertEquals(BatteryState.SENDING, session.state)
    }

    @Test
    fun aFailingGeneratorWritesNoDataMessage() {
        val fixture = BatteryFixture(random = FakeRandom.of(v2.b))
        fixture.random.fail = true
        val session = fixture.session
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        val commands = session.handle(BatteryEvent.ReadResponse(v2.nonceMessage))
        assertEquals(Outcome.PROTOCOL, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertTrue(commands.none { it is BatteryCommand.WriteDataPiece })
        assertEquals(BatteryState.END_EXCHANGE, session.state)
        assertFalse(session.pending)
        assertEquals(0, fixture.random.draws)
    }

    @Test
    fun anAllZeroBFromTheGeneratorIsAFailureToo() {
        val fixture = BatteryFixture(random = FakeRandom(listOf(ByteArray(12))))
        val session = fixture.session
        session.beginSubmit(payload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        val commands = session.handle(BatteryEvent.ReadResponse(v2.nonceMessage))
        assertEquals(Outcome.PROTOCOL, commands.filterIsInstance<BatteryCommand.ReportOutcome>().single().outcome)
        assertTrue(commands.none { it is BatteryCommand.WriteDataPiece })
        assertEquals(BatteryState.END_EXCHANGE, session.state)
    }

    @Test
    fun aRecordedNonceMessageIsAcceptedAgainUnderANewB() {
        // 1.0.0: nothing of an exchange is stored: the nonce message of the first
        // exchange is accepted again in a later one, with a new B.
        val fixture = BatteryFixture(random = FakeRandom.of(v2.b, v1.b))
        val session = fixture.session
        val first = toSending(fixture)
        assertArrayEquals(v2.b, first.nonce)
        finishOk(fixture, v2.b)

        val second = toSending(fixture)
        assertArrayEquals(v1.b, second.nonce)
        assertNotEquals(0, second.payloadLength)
        assertEquals(BatteryState.SENDING, session.state)
        assertEquals(2, fixture.random.draws)
    }

    /** The increment `B + 1` mod 2^96 (for the "not B + 1" checks only). */
    private fun increment(b: ByteArray): ByteArray {
        val out = b.copyOf()
        for (index in out.indices.reversed()) {
            out[index] = (out[index].toInt() + 1).toByte()
            if (out[index].toInt() != 0) {
                return out
            }
        }
        return out
    }
}
