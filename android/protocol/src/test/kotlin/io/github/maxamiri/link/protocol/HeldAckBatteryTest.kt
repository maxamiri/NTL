// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-109 and the battery device's share of TC-111, REQ-A-25, REQ-M-65, REQ-N-17: a number the
 * application received last is not fetched — no read is sent, the ACK without a download
 * (DEF-M-10) goes out once and the outcome of the push stays `OK`.
 */
class HeldAckBatteryTest {
    private val v1 = Vectors.vector("V1")

    private val v4 = Vectors.vector("V4")

    private fun h4(): ByteArray = v4.h ?: throw AssertionError("V4 has no H")

    /** The application's decision: the numbers in [received] were received already. */
    private class ReceivedDecision(
        private val received: Set<Int>,
    ) : NtlFetchDecision {
        val asked: MutableList<Int> = ArrayList()

        /** REQ-A-25, REQ-A-26: the number of the payload a fetch reported `OK` for. */
        var receivedNumber: Int? = null

        override fun wants(messageNumber: Int): Boolean {
            asked.add(messageNumber)
            return messageNumber !in received && messageNumber != receivedNumber
        }
    }

    /** Runs [fixture] with the nonce message and the data message of [vector] up to `WAIT_ACK`. */
    private fun toWaitAck(
        fixture: BatteryFixture,
        vector: Vectors.Vector,
    ) {
        fixture.nonceMessage = vector.nonceMessage
        fixture.session.beginSubmit(vector.pushPayload)
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.session.onEvent(BatteryEvent.ReadResponse(vector.nonceMessage))
        fixture.session.onEvent(BatteryEvent.WriteResult(true))
        assertEquals(BatteryState.WAIT_ACK, fixture.session.state)
    }

    private fun ackOf(
        b: ByteArray,
        number: Int,
    ): ByteArray =
        Aead
            .sealAck(Vectors.kWb, b, Vectors.wiredId, v4.w, v4.pushPayload, number)
            .ok()
            .encode()
            .ok()

    private fun backToListening(fixture: BatteryFixture) {
        fixture.session.onEvent(BatteryEvent.Closed)
        fixture.session.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        assertEquals(BatteryState.LISTENING, fixture.session.state)
    }

    @Test
    fun tc109_theNumberReceivedLastIsAnsweredWithTheHeldAckOfV4AndNoRead() {
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b, h4()))
        val decision = ReceivedDecision(setOf(7))
        fixture.session.setFetchDecision(decision)
        val reports = ArrayList<BatteryCommand.FetchReport>()
        fixture.session.setFetchHandler { outcome, number, payload ->
            reports.add(BatteryCommand.FetchReport(outcome, number, payload))
        }
        toWaitAck(fixture, v4)
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(v4.ack))
        assertEquals(Outcome.OK, fixture.session.outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertEquals(listOf(7), decision.asked)
        assertTrue("no read is sent", fixture.transport.commands.none { it is BatteryCommand.ReadFetched })
        assertTrue("nothing is fetched", reports.isEmpty())
        val held =
            fixture.transport.commands
                .filterIsInstance<BatteryCommand.SendHeldAck>()
                .single()
        assertArrayEquals(v4.held, held.bytes)
        assertEquals(28, held.bytes.size)
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.SendLastAck })
        assertTrue(fixture.transport.commands.any { it is BatteryCommand.Disconnect })
    }

    @Test
    fun tc109_theNumber0AndTheRegistryUpdateAreNeverAnsweredWithTheHeldAck() {
        val zero = BatteryFixture(random = FakeRandom.of(v1.b))
        zero.session.setFetchDecision(ReceivedDecision(setOf(0, 65_535, 7)))
        toWaitAck(zero, v1)
        zero.transport.clear()
        zero.session.onEvent(BatteryEvent.Notification(v1.ack))
        assertEquals(Outcome.OK, zero.session.outcome)
        assertTrue(zero.transport.commands.none { it is BatteryCommand.SendHeldAck })
        assertTrue(zero.transport.commands.none { it is BatteryCommand.ReadFetched })

        val v6 = Vectors.vector("V6")
        val update = BatteryFixture(random = FakeRandom.of(v6.b, hex("919191919191919191919191")))
        val decision = ReceivedDecision(setOf(65_535))
        update.session.setFetchDecision(decision)
        toWaitAck(update, v6)
        update.transport.clear()
        update.session.onEvent(BatteryEvent.Notification(v6.ack))
        assertEquals(BatteryState.READ_FETCH, update.session.state)
        assertTrue("65 535 is always fetched: the application is not asked", decision.asked.isEmpty())
        assertTrue(update.transport.commands.none { it is BatteryCommand.SendHeldAck })
        assertTrue(update.transport.has<BatteryCommand.ReadFetched>())
    }

    @Test
    fun tc109_aSecondRepeatedNumberGetsANewH() {
        val secondB = hex("929292929292929292929292")
        val secondH = hex("112233445566778899aabbcc")
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b, h4(), secondB, secondH))
        fixture.session.setFetchDecision(ReceivedDecision(setOf(7)))
        toWaitAck(fixture, v4)
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(v4.ack))
        val first =
            fixture.transport.commands
                .filterIsInstance<BatteryCommand.SendHeldAck>()
                .single()
                .bytes
        assertArrayEquals(v4.held, first)
        backToListening(fixture)
        fixture.transport.clear()
        toWaitAck(fixture, v4)
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(ackOf(secondB, 7)))
        val second =
            fixture.transport.commands
                .filterIsInstance<BatteryCommand.SendHeldAck>()
                .single()
                .bytes
        assertEquals(28, second.size)
        assertArrayEquals(secondH, second.copyOfRange(0, 12))
        assertNotEquals(h4().toList(), second.copyOfRange(0, 12).toList())
        assertNotEquals(first.toList(), second.toList())
        assertTrue(HeldAck.verify(Vectors.kBw, Vectors.batteryId, secondB, 7, second))
    }

    @Test
    fun tc109_aFailedGeneratorSendsNothingAndThePushStaysOk() {
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b, h4()))
        fixture.session.setFetchDecision(ReceivedDecision(setOf(7)))
        toWaitAck(fixture, v4)
        fixture.random.fail = true
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(v4.ack))
        assertEquals(Outcome.OK, fixture.session.outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.SendHeldAck })
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.SendLastAck })
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.ReadFetched })
        assertTrue(fixture.transport.commands.any { it is BatteryCommand.Disconnect })
    }

    @Test
    fun tc109_anAllZeroHIsAFailureToo() {
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b, ByteArray(12)))
        fixture.session.setFetchDecision(ReceivedDecision(setOf(7)))
        toWaitAck(fixture, v4)
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(v4.ack))
        assertEquals(Outcome.OK, fixture.session.outcome)
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.SendHeldAck })
    }

    @Test
    fun tc111_afterAFetchOf7TheNextExchangeWith7SendsTheHeldAckAndNoRead() {
        val secondB = hex("939393939393939393939393")
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b, secondB, h4()))
        val decision = ReceivedDecision(setOf())
        fixture.session.setFetchDecision(decision)
        fixture.session.setFetchHandler { outcome, _, _ ->
            if (outcome == Outcome.OK) {
                decision.receivedNumber = 7
            }
        }
        // exchange 1: the fetch of number 7 ends OK and the last ACK of V4 is sent
        toWaitAck(fixture, v4)
        fixture.session.onEvent(BatteryEvent.Notification(v4.ack))
        assertEquals(BatteryState.READ_FETCH, fixture.session.state)
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.ReadResponse(v4.fetchedMessage))
        val lastAck =
            fixture.transport.commands
                .filterIsInstance<BatteryCommand.SendLastAck>()
                .single()
        assertArrayEquals(v4.ack8, lastAck.bytes)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        backToListening(fixture)
        // exchange 2: the ACK carries 7 again; no read, the held ACK of 28 octets, once
        fixture.transport.clear()
        toWaitAck(fixture, v4)
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(ackOf(secondB, 7)))
        assertEquals(Outcome.OK, fixture.session.outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.ReadFetched })
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.SendLastAck })
        val held =
            fixture.transport.commands
                .filterIsInstance<BatteryCommand.SendHeldAck>()
                .single()
                .bytes
        assertEquals(28, held.size)
        assertArrayEquals(h4(), held.copyOfRange(0, 12))
        assertTrue(HeldAck.verify(Vectors.kBw, Vectors.batteryId, secondB, 7, held))
    }

    @Test
    fun tc109_aNumberNotReceivedIsFetchedAndGetsNoHeldAck() {
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b, h4()))
        val decision = ReceivedDecision(setOf(7))
        fixture.session.setFetchDecision(decision)
        toWaitAck(fixture, v4)
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(ackOf(v4.b, 3)))
        assertEquals(BatteryState.READ_FETCH, fixture.session.state)
        assertEquals(listOf(3), decision.asked)
        assertTrue(fixture.transport.has<BatteryCommand.ReadFetched>())
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.SendHeldAck })
    }
}
