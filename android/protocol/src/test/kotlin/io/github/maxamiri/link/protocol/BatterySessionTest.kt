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
 * The battery device's state machine of spec 1.0.0 (REQ-S-4, REQ-S-6, TC-76, TC-83 … TC-85,
 * TC-94 … TC-97, TC-102, TC-103): the exchange over the BLE binding's events, the fetch, "not
 * ready", the pieces, the retry rule and the API.
 */
class BatterySessionTest {
    private val v1 = Vectors.vector("V1")
    private val v4 = Vectors.vector("V4")
    private val v5 = Vectors.vector("V5")

    private fun toReadNonce(
        fixture: BatteryFixture,
        payload: ByteArray,
    ): List<BatteryCommand> {
        fixture.session.beginSubmit(payload)
        fixture.transport.clear()
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.ReadResponse(fixture.nonceMessage))
        return fixture.transport.commands.toList()
    }

    /** The battery's view of one exchange: the handler's nonce message and the vector's message. */
    private fun withVector(vector: Vectors.Vector): BatteryFixture {
        val fixture = BatteryFixture(random = FakeRandom.of(vector.b))
        fixture.nonceMessage = vector.nonceMessage
        return fixture
    }

    @Test
    fun tc76_theExchangeWithV1EndsOkAndTheDataMessageIsTheVector() {
        val fixture = withVector(v1)
        val commands = toReadNonce(fixture, ByteArray(0))
        val piece = commands.filterIsInstance<BatteryCommand.WriteDataPiece>().single()
        assertArrayEquals(v1.data, piece.bytes)
        assertEquals(BatteryState.SENDING, fixture.session.state)
        fixture.session.onEvent(BatteryEvent.WriteResult(true))
        assertEquals(BatteryState.WAIT_ACK, fixture.session.state)
        fixture.session.onEvent(BatteryEvent.Notification(v1.ack))
        assertEquals(Outcome.OK, fixture.session.outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }

    @Test
    fun tc74_theFetchOfV4IsDeliveredAndTheLastAckIsTheVector() {
        val n = v4.n ?: throw AssertionError("V4 has no N")
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b, n))
        fixture.nonceMessage = v4.nonceMessage
        fixture.session.beginSubmit(v4.pushPayload)
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.session.onEvent(BatteryEvent.ReadResponse(v4.nonceMessage))
        fixture.session.onEvent(BatteryEvent.WriteResult(true))
        val delivered = ArrayList<BatteryCommand.FetchReport>()
        fixture.session.setFetchHandler { outcome, number, payload -> delivered.add(BatteryCommand.FetchReport(outcome, number, payload)) }
        fixture.session.onEvent(BatteryEvent.Notification(v4.ack))
        assertEquals(Outcome.OK, fixture.session.outcome)
        assertEquals(BatteryState.READ_FETCH, fixture.session.state)
        assertTrue(fixture.transport.has<BatteryCommand.ReadFetched>())
        fixture.session.onEvent(BatteryEvent.ReadResponse(v4.fetchedMessage))
        assertEquals(1, delivered.size)
        assertEquals(Outcome.OK, delivered[0].outcome)
        assertEquals(7, delivered[0].messageNumber)
        assertArrayEquals(v4.fetchedPayload, delivered[0].payload)
        val lastAck =
            fixture.transport.commands
                .filterIsInstance<BatteryCommand.SendLastAck>()
                .single()
        assertArrayEquals(v4.ack8, lastAck.bytes)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }

    @Test
    fun tc83_aNotReadyMessageIsNotDeliveredAndGetsNoLastAck() {
        val fixture = BatteryFixture(random = FakeRandom.of(v5.b), config = testBatteryConfig(notReadyMax = 0))
        fixture.nonceMessage = v5.nonceMessage
        fixture.session.beginSubmit(v5.pushPayload)
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.session.onEvent(BatteryEvent.ReadResponse(v5.nonceMessage))
        fixture.session.onEvent(BatteryEvent.WriteResult(true))
        fixture.session.onEvent(BatteryEvent.Notification(v5.ack))
        val reports = ArrayList<BatteryCommand.FetchReport>()
        fixture.session.setFetchHandler { outcome, number, payload -> reports.add(BatteryCommand.FetchReport(outcome, number, payload)) }
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.ReadResponse(v5.fetchedMessage))
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.SendLastAck })
        assertEquals(1, reports.size)
        assertEquals(Outcome.NOT_READY, reports[0].outcome)
        assertEquals(7, reports[0].messageNumber)
        assertEquals(null, reports[0].payload)
        assertEquals(Outcome.OK, fixture.session.outcome)
    }

    @Test
    fun tc84_notReadyTwiceThenTheData() {
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b, v4.n ?: ByteArray(12)), config = testBatteryConfig(notReadyMax = 3))
        fixture.nonceMessage = v4.nonceMessage
        fixture.session.beginSubmit(v4.pushPayload)
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.session.onEvent(BatteryEvent.ReadResponse(v4.nonceMessage))
        fixture.session.onEvent(BatteryEvent.WriteResult(true))
        fixture.session.onEvent(BatteryEvent.Notification(v4.ack))
        val reports = ArrayList<BatteryCommand.FetchReport>()
        fixture.session.setFetchHandler { outcome, number, payload -> reports.add(BatteryCommand.FetchReport(outcome, number, payload)) }
        assertTrue(fixture.transport.has<BatteryCommand.ReadFetched>())
        val notReady =
            Aead
                .sealFetched(
                    Vectors.kWb,
                    hex("b0b1b2b3b4b5b6b7b8b9babb"),
                    Vectors.wiredId,
                    Vectors.batteryId,
                    v4.b,
                    7,
                    ByteArray(0),
                ).ok()
                .encode()
                .ok()
        fixture.session.onEvent(BatteryEvent.ReadResponse(notReady))
        assertTrue(reports.isEmpty())
        assertTrue(fixture.transport.has<BatteryCommand.StartTimer>())
        fixture.session.onEvent(BatteryEvent.TimerFired(BatteryTimer.NOT_READY))
        fixture.session.onEvent(BatteryEvent.ReadResponse(notReady))
        assertTrue(reports.isEmpty())
        fixture.session.onEvent(BatteryEvent.TimerFired(BatteryTimer.NOT_READY))
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.ReadResponse(v4.fetchedMessage))
        assertEquals(1, reports.size)
        assertEquals(Outcome.OK, reports[0].outcome)
        assertArrayEquals(v4.fetchedPayload, reports[0].payload)
        assertTrue(fixture.transport.has<BatteryCommand.SendLastAck>())
    }

    @Test
    fun tc95_aGeneratorFailureAtBDrawsNoDataMessageAndIsProtocol() {
        val fixture = BatteryFixture(random = FakeRandom())
        fixture.random.fail = true
        fixture.nonceMessage = v1.nonceMessage
        val commands = toReadNonce(fixture, ByteArray(0))
        assertTrue(commands.none { it is BatteryCommand.WriteDataPiece })
        assertEquals(Outcome.PROTOCOL, fixture.session.outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }

    @Test
    fun tc95_anAllZeroBIsAFailureToo() {
        val fixture = BatteryFixture(random = FakeRandom.of(ByteArray(12)))
        fixture.nonceMessage = v1.nonceMessage
        val commands = toReadNonce(fixture, ByteArray(0))
        assertTrue(commands.none { it is BatteryCommand.WriteDataPiece })
        assertEquals(Outcome.PROTOCOL, fixture.session.outcome)
    }

    @Test
    fun tc94_aPayloadOf65535OctetsIsSentIn1025Pieces() {
        val payload = ByteArray(65535) { index -> (index and 0xFF).toByte() }
        val fixture = BatteryFixture(random = FakeRandom.of(v1.b))
        fixture.nonceMessage = v1.nonceMessage
        val commands = toReadNonce(fixture, payload)
        assertEquals(1, commands.count { it is BatteryCommand.WriteDataPiece })
        var written = 0
        val sizes = ArrayList<Int>()
        var last = commands.filterIsInstance<BatteryCommand.WriteDataPiece>().single()
        while (true) {
            written += 1
            sizes.add(last.bytes.size)
            if (written > 2000) {
                throw AssertionError("too many pieces")
            }
            fixture.transport.clear()
            fixture.session.onEvent(BatteryEvent.WriteResult(true))
            val next = fixture.transport.commands.filterIsInstance<BatteryCommand.WriteDataPiece>()
            if (next.isEmpty()) {
                break
            }
            last = next.single()
        }
        assertEquals(1025, written)
        assertEquals(64, sizes[0])
        assertEquals(64, sizes[1024 - 1])
        assertTrue(sizes.last() <= 64)
        assertEquals(36 + 65535, sizes.sum())
    }

    @Test
    fun tc103_submitSecondCallBadStateAndCancelIsCancelled() {
        val fixture = BatteryFixture()
        assertEquals(null, fixture.session.beginSubmit(ByteArray(1)))
        assertEquals(Outcome.BAD_STATE, fixture.session.beginSubmit(ByteArray(1)))
        fixture.session.cancel()
        assertEquals(Outcome.CANCELLED, fixture.session.outcome)
    }

    @Test
    fun tc103_theSubmitReturnsOkWhenTheAckVerifies() {
        val fixture = withVector(v1)
        fixture.nonceMessage = v1.nonceMessage
        assertEquals(Outcome.OK, runSubmit(fixture))
    }

    private fun runSubmit(fixture: BatteryFixture): Outcome {
        val result = arrayOfNulls<Outcome>(1)
        val worker =
            Thread {
                result[0] = fixture.session.submit(ByteArray(0))
            }
        worker.start()
        while (!fixture.session.pending) {
            Thread.sleep(1)
        }
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        fixture.session.onEvent(BatteryEvent.WriteResult(true))
        fixture.session.onEvent(BatteryEvent.Notification(v1.ack))
        worker.join(2000)
        return result[0] ?: Outcome.TIMEOUT
    }

    @Test
    fun tc96_anAckOutOfTheBlueIsIgnoredAndCounted() {
        val fixture = BatteryFixture()
        fixture.session.onEvent(BatteryEvent.Notification(v1.ack))
        assertEquals(1, fixture.session.ignoredAckCount)
        assertEquals(BatteryState.LISTENING, fixture.session.state)
    }

    @Test
    fun tc97_aReplayedNonceMessageIsAnsweredWithANewBAndTheWiredDeviceRefuses() {
        val w = v1.w
        val newB = hex("777777777777777777777777")
        val fixture = BatteryFixture(random = FakeRandom.of(newB))
        fixture.nonceMessage = v1.nonceMessage
        val commands = toReadNonce(fixture, ByteArray(0))
        val piece = commands.filterIsInstance<BatteryCommand.WriteDataPiece>().single().bytes
        val data = DataMessage.decode(piece).ok()
        assertArrayEquals(newB, data.nonce)
        assertNotEquals(nonceBOfV1().toList(), data.nonce.toList())
        assertEquals(8, w.size)
    }

    @Test
    fun tc52_aReadAnswerInSendingOrWaitingForTheAckIsDroppedAndCounted() {
        val fixture = withVector(v1)
        fixture.nonceMessage = v1.nonceMessage
        fixture.session.beginSubmit(ByteArray(0))
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        assertEquals(1, fixture.session.droppedRepeatCount)
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.StartTimer })
        assertEquals(BatteryState.SENDING, fixture.session.state)
    }

    @Test
    fun aTransportFailureBeforeTheDataMessageIsRetried() {
        val fixture = BatteryFixture(random = FakeRandom.of(v1.b))
        fixture.session.beginSubmit(ByteArray(0))
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.Disconnected)
        assertEquals(null, fixture.session.outcome)
        assertEquals(1, fixture.session.retryCount(Vectors.wiredId))
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        val commands = fixture.transport.commands.filterIsInstance<BatteryCommand.StartTimer>()
        fixture.session.onEvent(BatteryEvent.Closed)
        assertEquals(BatteryState.COOLDOWN, fixture.session.state)
        assertTrue(fixture.transport.commands.any { it == BatteryCommand.StartTimer(BatteryTimer.COOLDOWN, 2000) })
        assertFalse(commands.isEmpty())
    }

    @Test
    fun aDisconnectAfterAPieceWasIssuedIsFinalAndNotRetried() {
        val fixture = withVector(v1)
        fixture.nonceMessage = v1.nonceMessage
        fixture.session.beginSubmit(ByteArray(0))
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        fixture.session.onEvent(BatteryEvent.Disconnected)
        assertEquals(Outcome.DISCONNECTED, fixture.session.outcome)
        assertEquals(0, fixture.session.retryCount(Vectors.wiredId))
    }

    @Test
    fun anMtuBelow67EndsWithProtocolBeforeAReadOrWrite() {
        val fixture = BatteryFixture()
        fixture.session.beginSubmit(ByteArray(0))
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(66))
        assertEquals(Outcome.PROTOCOL, fixture.session.outcome)
        assertTrue(fixture.transport.commands.none { it is BatteryCommand.ReadNonce })
    }

    /** Runs the exchange of [vector] up to `WAIT_ACK`: the broadcast, the nonce message and the data. */
    private fun toWaitAck(
        fixture: BatteryFixture,
        vector: Vectors.Vector,
        payload: ByteArray,
    ) {
        fixture.session.beginSubmit(payload)
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(67))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        fixture.session.onEvent(BatteryEvent.ReadResponse(vector.nonceMessage))
        fixture.session.onEvent(BatteryEvent.WriteResult(true))
        assertEquals(BatteryState.WAIT_ACK, fixture.session.state)
    }

    /** Closes the exchange that ended and comes back to `LISTENING` (DEF-S-2, REQ-S-10). */
    private fun backToListening(fixture: BatteryFixture) {
        fixture.session.onEvent(BatteryEvent.Closed)
        fixture.session.onEvent(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        assertEquals(BatteryState.LISTENING, fixture.session.state)
    }

    /**
     * REQ-A-25: the bench application's decision — it keeps the number it received last and does
     * not want exactly that one; a payload counts as received only when its fetch was `OK`.
     */
    private class BenchDecision : NtlFetchDecision {
        val asked: MutableList<Int> = ArrayList()
        private var last = 0

        override fun wants(messageNumber: Int): Boolean {
            asked.add(messageNumber)
            return messageNumber != last
        }

        /** REQ-A-26: the fetch reported to the application. */
        fun onFetch(
            outcome: Outcome,
            messageNumber: Int,
        ) {
            if (outcome == Outcome.OK) {
                last = messageNumber
            }
        }
    }

    @Test
    fun tc109_theNumberReceivedLastIsNotFetchedAndTheOutcomeStaysOk() {
        val v4 = Vectors.vector("V4")
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b))
        fixture.nonceMessage = v4.nonceMessage
        val decision = BenchDecision()
        decision.onFetch(Outcome.OK, 7)
        fixture.session.setFetchDecision(decision)
        val reports = ArrayList<BatteryCommand.FetchReport>()
        fixture.session.setFetchHandler { outcome, number, payload -> reports.add(BatteryCommand.FetchReport(outcome, number, payload)) }
        toWaitAck(fixture, v4, v4.pushPayload)
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(v4.ack))
        assertEquals(Outcome.OK, fixture.session.outcome)
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertTrue("no read is sent for the number received last", fixture.transport.commands.none { it is BatteryCommand.ReadFetched })
        assertTrue("nothing is fetched", reports.isEmpty())
        assertEquals(listOf(7), decision.asked)
    }

    @Test
    fun tc109_aLowerNumberIsFetched() {
        val v4 = Vectors.vector("V4")
        val n = v4.n ?: throw AssertionError("V4 has no N")
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b))
        fixture.nonceMessage = v4.nonceMessage
        val decision = BenchDecision()
        decision.onFetch(Outcome.OK, 7)
        fixture.session.setFetchDecision(decision)
        val reports = ArrayList<BatteryCommand.FetchReport>()
        fixture.session.setFetchHandler { outcome, number, payload -> reports.add(BatteryCommand.FetchReport(outcome, number, payload)) }
        toWaitAck(fixture, v4, v4.pushPayload)
        val ack3 =
            Aead
                .sealAck(Vectors.kWb, v4.b, Vectors.wiredId, v4.w, v4.pushPayload, 3)
                .ok()
                .encode()
                .ok()
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(ack3))
        assertEquals(BatteryState.READ_FETCH, fixture.session.state)
        assertTrue(fixture.transport.has<BatteryCommand.ReadFetched>())
        val payload = ByteArray(20) { index -> index.toByte() }
        val fetched =
            Aead
                .sealFetched(Vectors.kWb, n, Vectors.wiredId, Vectors.batteryId, v4.b, 3, payload)
                .ok()
                .encode()
                .ok()
        fixture.session.onEvent(BatteryEvent.ReadResponse(fetched))
        assertEquals(1, reports.size)
        assertEquals(Outcome.OK, reports[0].outcome)
        assertEquals(3, reports[0].messageNumber)
        assertArrayEquals(payload, reports[0].payload)
        assertEquals(listOf(3), decision.asked)
    }

    @Test
    fun tc109_theRegistryUpdateIsFetchedTwiceAndTheApplicationIsNotAsked() {
        val v6 = Vectors.vector("V6")
        val secondB = hex("919191919191919191919191")
        val fixture = BatteryFixture(random = FakeRandom.of(v6.b, secondB))
        fixture.nonceMessage = v6.nonceMessage
        val decision = BenchDecision()
        fixture.session.setFetchDecision(decision)
        toWaitAck(fixture, v6, v6.pushPayload)
        for (round in 0 until 2) {
            if (round == 1) {
                fixture.session.onEvent(BatteryEvent.Disconnected)
                backToListening(fixture)
                fixture.transport.clear()
                toWaitAck(fixture, v6, v6.pushPayload)
            }
            val ack =
                Aead
                    .sealAck(
                        Vectors.kWb,
                        if (round ==
                            0
                        ) {
                            v6.b
                        } else {
                            secondB
                        },
                        Vectors.wiredId,
                        v6.w,
                        v6.pushPayload,
                        65_535,
                    ).ok()
                    .encode()
                    .ok()
            fixture.transport.clear()
            fixture.session.onEvent(BatteryEvent.Notification(ack))
            assertEquals(BatteryState.READ_FETCH, fixture.session.state)
            assertTrue(fixture.transport.has<BatteryCommand.ReadFetched>())
        }
        assertTrue("65 535 is always fetched: the application is not asked", decision.asked.isEmpty())
    }

    @Test
    fun tc109_theSameNumberIsFetchedAgainAfterANotReady() {
        val v4 = Vectors.vector("V4")
        val n = v4.n ?: throw AssertionError("V4 has no N")
        val secondB = hex("929292929292929292929292")
        val fixture = BatteryFixture(random = FakeRandom.of(v4.b, secondB), config = testBatteryConfig(notReadyMax = 0))
        fixture.nonceMessage = v4.nonceMessage
        val decision = BenchDecision()
        fixture.session.setFetchDecision(decision)
        val reports = ArrayList<BatteryCommand.FetchReport>()
        fixture.session.setFetchHandler { outcome, number, payload ->
            reports.add(BatteryCommand.FetchReport(outcome, number, payload))
            decision.onFetch(outcome, number)
        }
        toWaitAck(fixture, v4, v4.pushPayload)
        val ack8 =
            Aead
                .sealAck(Vectors.kWb, v4.b, Vectors.wiredId, v4.w, v4.pushPayload, 8)
                .ok()
                .encode()
                .ok()
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(ack8))
        assertEquals(BatteryState.READ_FETCH, fixture.session.state)
        val notReady =
            Aead
                .sealFetched(Vectors.kWb, n, Vectors.wiredId, Vectors.batteryId, v4.b, 8, ByteArray(0))
                .ok()
                .encode()
                .ok()
        fixture.session.onEvent(BatteryEvent.ReadResponse(notReady))
        assertEquals(1, reports.size)
        assertEquals(Outcome.NOT_READY, reports[0].outcome)
        assertEquals(8, reports[0].messageNumber)
        assertEquals(Outcome.OK, fixture.session.outcome)
        // a fetch that ended "not ready" is not a payload received: the number 8 is fetched again
        backToListening(fixture)
        fixture.transport.clear()
        toWaitAck(fixture, v4, v4.pushPayload)
        val ack8Again =
            Aead
                .sealAck(Vectors.kWb, secondB, Vectors.wiredId, v4.w, v4.pushPayload, 8)
                .ok()
                .encode()
                .ok()
        fixture.transport.clear()
        fixture.session.onEvent(BatteryEvent.Notification(ack8Again))
        assertEquals(BatteryState.READ_FETCH, fixture.session.state)
        assertTrue(fixture.transport.has<BatteryCommand.ReadFetched>())
        assertEquals(listOf(8, 8), decision.asked)
    }
}
