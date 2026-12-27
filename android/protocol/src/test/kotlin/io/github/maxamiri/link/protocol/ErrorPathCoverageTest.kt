// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The manual enumeration table of the error paths (in the place of a coverage tool) at spec 1.0.0: every state of the battery and the wired machine
 * against the events that are an error or a refusal in that state, with the expected outcome, next
 * state and commands. The tables are the error rows of REQ-S-4 and REQ-S-1 of the 1.0.0 state
 * tables; the non-error transitions are tested in the session tests.
 *
 * The battery device stores nothing of an exchange, so there is no store case.
 */
class ErrorPathCoverageTest {
    private val address = "AA:BB:CC:DD:EE:FF"
    private val other = "11:22:33:44:55:66"

    // ---------------------------------------------------------------- battery

    private class BatteryOutcomeCase(
        val name: String,
        val state: BatteryState,
        val event: () -> BatteryEvent,
        val expected: Outcome,
    )

    private fun batteryOutcomeCases(): List<BatteryOutcomeCase> =
        listOf(
            BatteryOutcomeCase("CANDIDATE: cancel", BatteryState.CANDIDATE, { BatteryEvent.Cancel }, Outcome.CANCELLED),
            BatteryOutcomeCase("CANDIDATE: radio", BatteryState.CANDIDATE, { BatteryEvent.RadioUnavailable }, Outcome.RADIO),
            BatteryOutcomeCase("READ_NONCE: read failed", BatteryState.READ_NONCE, {
                BatteryEvent.ReadResponse(null)
            }, Outcome.PROTOCOL),
            BatteryOutcomeCase("READ_NONCE: cancel", BatteryState.READ_NONCE, { BatteryEvent.Cancel }, Outcome.CANCELLED),
            BatteryOutcomeCase("READ_NONCE: radio", BatteryState.READ_NONCE, { BatteryEvent.RadioUnavailable }, Outcome.RADIO),
            BatteryOutcomeCase("SENDING: write refused", BatteryState.SENDING, {
                BatteryEvent.WriteResult(false)
            }, Outcome.PROTOCOL),
            BatteryOutcomeCase("SENDING: cancel", BatteryState.SENDING, { BatteryEvent.Cancel }, Outcome.CANCELLED),
            BatteryOutcomeCase("SENDING: radio", BatteryState.SENDING, { BatteryEvent.RadioUnavailable }, Outcome.RADIO),
            BatteryOutcomeCase("WAIT_ACK: notification length 17", BatteryState.WAIT_ACK, {
                BatteryEvent.Notification(ByteArray(17))
            }, Outcome.PROTOCOL),
            BatteryOutcomeCase("WAIT_ACK: refusal 0x01", BatteryState.WAIT_ACK, {
                BatteryEvent.Notification(byteArrayOf(0x01))
            }, Outcome.BAD_TAG),
            BatteryOutcomeCase("WAIT_ACK: refusal 0x02", BatteryState.WAIT_ACK, {
                BatteryEvent.Notification(byteArrayOf(0x02))
            }, Outcome.UNKNOWN_DEVICE),
            BatteryOutcomeCase("WAIT_ACK: refusal 0x03", BatteryState.WAIT_ACK, {
                BatteryEvent.Notification(byteArrayOf(0x03))
            }, Outcome.BAD_STATE),
            BatteryOutcomeCase("WAIT_ACK: ACK timeout", BatteryState.WAIT_ACK, {
                BatteryEvent.TimerFired(BatteryTimer.ACK)
            }, Outcome.TIMEOUT),
            BatteryOutcomeCase("WAIT_ACK: disconnected", BatteryState.WAIT_ACK, {
                BatteryEvent.Disconnected
            }, Outcome.DISCONNECTED),
            BatteryOutcomeCase("WAIT_ACK: cancel", BatteryState.WAIT_ACK, { BatteryEvent.Cancel }, Outcome.CANCELLED),
            BatteryOutcomeCase("WAIT_ACK: radio", BatteryState.WAIT_ACK, { BatteryEvent.RadioUnavailable }, Outcome.RADIO),
            BatteryOutcomeCase("LISTENING: cancel", BatteryState.LISTENING, { BatteryEvent.Cancel }, Outcome.CANCELLED),
            BatteryOutcomeCase("LISTENING: radio", BatteryState.LISTENING, { BatteryEvent.RadioUnavailable }, Outcome.RADIO),
        )

    /** A submitted battery session driven to [state] through the events of REQ-S-4. */
    private fun batteryIn(state: BatteryState): BatteryFixture {
        val fixture = BatteryFixture()
        fixture.nonceMessage = nonceMessageOfV1()
        assertNull(fixture.session.beginSubmit(ByteArray(4)))
        fixture.transport.clear()
        if (state == BatteryState.LISTENING) {
            return fixture
        }
        fixture.session.onEvent(acceptedBroadcast())
        if (state == BatteryState.CANDIDATE) {
            return fixture
        }
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(247))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        if (state == BatteryState.READ_NONCE) {
            return fixture
        }
        fixture.session.onEvent(BatteryEvent.ReadResponse(fixture.nonceMessage))
        if (state == BatteryState.SENDING) {
            return fixture
        }
        fixture.session.onEvent(BatteryEvent.WriteResult(true))
        if (state == BatteryState.WAIT_ACK) {
            return fixture
        }
        fixture.session.onEvent(BatteryEvent.Notification(ackOf(fixture)))
        if (state == BatteryState.COOLDOWN) {
            fixture.session.onEvent(BatteryEvent.Closed)
        }
        assertEquals("the fixture is in $state", state, fixture.session.state)
        return fixture
    }

    /** The ACK of the exchange of [fixture], under `K_WB` with `B`, `W` and message number 0. */
    private fun ackOf(fixture: BatteryFixture): ByteArray {
        val piece =
            fixture.transport.commands
                .filterIsInstance<BatteryCommand.WriteDataPiece>()
                .first()
        val b = (DataMessage.decode(piece.bytes) as Decoded.Ok).value.nonce
        val w = challengeOfV1()
        val ack = (Aead.sealAck(Vectors.kWb, b, Vectors.wiredId, w, ByteArray(4), 0) as Decoded.Ok).value
        return (ack.encode() as Decoded.Ok).value
    }

    @Test
    fun batteryEveryErrorOutcomeOfTheTableIsReportedOnceAndDisconnects() {
        // CANDIDATE, binding state DISCOVERING (after Connected and the MTU exchange): the service
        // is not found -> PROTOCOL.
        val discovering = BatteryFixture()
        discovering.nonceMessage = nonceMessageOfV1()
        assertNull(discovering.session.beginSubmit(ByteArray(4)))
        discovering.session.onEvent(acceptedBroadcast())
        discovering.session.onEvent(BatteryEvent.Connected)
        discovering.session.onEvent(BatteryEvent.MtuNegotiated(247))
        val discoverCommands = discovering.session.handle(BatteryEvent.ServicesDiscovered(false))
        val discoverOutcomes = discoverCommands.filterIsInstance<BatteryCommand.ReportOutcome>()
        assertEquals(1, discoverOutcomes.size)
        assertEquals(Outcome.PROTOCOL, discoverOutcomes.single().outcome)
        assertEquals(BatteryState.END_EXCHANGE, discovering.session.state)
        assertTrue(discoverCommands.any { it is BatteryCommand.Disconnect })
        assertFalse(discovering.session.pending)
        for (case in batteryOutcomeCases()) {
            val fixture = batteryIn(case.state)
            val commands = fixture.session.handle(case.event())
            val outcomes = commands.filterIsInstance<BatteryCommand.ReportOutcome>()
            assertEquals(case.name, 1, outcomes.size)
            assertEquals(case.name, case.expected, outcomes.single().outcome)
            assertEquals(case.name, BatteryState.END_EXCHANGE, fixture.session.state)
            assertEquals(case.name, case.expected, fixture.session.outcome)
            assertTrue(case.name, commands.any { it is BatteryCommand.Disconnect })
            assertFalse(case.name, fixture.session.pending)
            assertEquals(case.name, 0, fixture.session.retryCount(Vectors.wiredId))
            assertTrue(case.name, commands.none { it is BatteryCommand.WriteDataPiece })
        }
    }

    private class BatteryRetryCase(
        val name: String,
        val state: BatteryState,
        val event: () -> BatteryEvent,
        val expected: Outcome,
    )

    private fun batteryRetryCases(): List<BatteryRetryCase> =
        listOf(
            BatteryRetryCase("CANDIDATE: connect timeout", BatteryState.CANDIDATE, {
                BatteryEvent.TimerFired(BatteryTimer.CONNECT)
            }, Outcome.TIMEOUT),
            BatteryRetryCase("CANDIDATE: disconnected", BatteryState.CANDIDATE, { BatteryEvent.Disconnected }, Outcome.DISCONNECTED),
            BatteryRetryCase("READ_NONCE: read timeout", BatteryState.READ_NONCE, {
                BatteryEvent.TimerFired(BatteryTimer.READ)
            }, Outcome.TIMEOUT),
            BatteryRetryCase("READ_NONCE: disconnected", BatteryState.READ_NONCE, { BatteryEvent.Disconnected }, Outcome.DISCONNECTED),
        )

    @Test
    fun batteryEveryTransportFailureIsRetriedFirstWithoutAnOutcome() {
        for (case in batteryRetryCases()) {
            val fixture = batteryIn(case.state)
            val commands = fixture.session.handle(case.event())
            assertTrue(case.name, commands.none { it is BatteryCommand.ReportOutcome })
            assertEquals(case.name, BatteryState.END_EXCHANGE, fixture.session.state)
            assertEquals(case.name, 1, fixture.session.retryCount(Vectors.wiredId))
            assertTrue(case.name, commands.any { it is BatteryCommand.Disconnect })
            assertTrue(case.name, fixture.session.pending)
            val closed = fixture.session.handle(BatteryEvent.Closed)
            assertTrue(case.name, closed.any { it == BatteryCommand.StartTimer(BatteryTimer.COOLDOWN, 2000) })
            assertEquals(case.name, BatteryState.COOLDOWN, fixture.session.state)
            assertTrue(case.name, fixture.session.pending)
        }
    }

    @Test
    fun batteryTheThirdTransportFailureReportsTheOutcomeAndResetsTheRetryCounter() {
        val fixture = BatteryFixture()
        fixture.nonceMessage = nonceMessageOfV1()
        val session = fixture.session
        assertNull(session.beginSubmit(ByteArray(4)))
        fixture.session.onEvent(acceptedBroadcast())
        session.handle(BatteryEvent.TimerFired(BatteryTimer.CONNECT))
        assertEquals(1, session.retryCount(Vectors.wiredId))
        session.handle(BatteryEvent.Closed)
        session.handle(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        assertEquals(BatteryState.LISTENING, session.state)
        assertTrue(session.pending)
        session.handle(acceptedBroadcast())
        session.handle(BatteryEvent.TimerFired(BatteryTimer.CONNECT))
        assertEquals(2, session.retryCount(Vectors.wiredId))
        session.handle(BatteryEvent.Closed)
        assertEquals(BatteryState.COOLDOWN, session.state)
        assertTrue(session.handle(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN)).isEmpty())
        session.handle(acceptedBroadcast())
        val commands = session.handle(BatteryEvent.TimerFired(BatteryTimer.CONNECT))
        assertEquals(
            listOf(Outcome.TIMEOUT),
            commands.filterIsInstance<BatteryCommand.ReportOutcome>().map { it.outcome },
        )
        assertEquals(BatteryState.END_EXCHANGE, session.state)
        assertEquals(0, session.retryCount(Vectors.wiredId))
        assertFalse(session.pending)
    }

    @Test
    fun batteryAMissingWiredEntryIsUnknownDevice() {
        // A registry without the wired device 101: the nonce message cannot be validated.
        val registry = RegistryV2(5, emptyList())
        val keys =
            object : SessionKeys {
                override fun registry(): RegistryV2 = registry

                override fun replace(registry: RegistryV2): Boolean = true

                override fun roleOf(deviceId: UInt): Role? = null

                override fun keysFor(deviceId: UInt): DirectionalKeys? = null

                override fun broadcastKeyOf(deviceId: UInt): ByteArray? = null

                override fun registryVersion(): Int = registry.version
            }
        val transport = RecordingTransport()
        val session =
            BatterySession(
                BatteryConfig(Vectors.batteryId, keys, testBatteryConfig(), NtlBleConfig(10_000, 10_000, 247)),
                transport,
                FakeClock(),
                FakeRandom(),
            )
        session.beginSubmit(ByteArray(1))
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        val commands = session.handle(BatteryEvent.ReadResponse(nonceMessageOfV1()))
        assertEquals(
            listOf(Outcome.UNKNOWN_DEVICE),
            commands.filterIsInstance<BatteryCommand.ReportOutcome>().map { it.outcome },
        )
        assertEquals(BatteryState.END_EXCHANGE, session.state)
    }

    @Test
    fun batteryUnexpectedEventsChangeNothingInEveryState() {
        val ignored =
            mapOf(
                BatteryState.CANDIDATE to listOf(BatteryEvent.WriteResult(true)),
                BatteryState.READ_NONCE to listOf(BatteryEvent.WriteResult(true)),
                BatteryState.WAIT_ACK to listOf(BatteryEvent.WriteResult(true)),
                BatteryState.COOLDOWN to listOf(acceptedBroadcast()),
            )
        for ((state, events) in ignored) {
            for (event in events) {
                val fixture = batteryIn(state)
                val before = fixture.session.state
                val commands = fixture.session.handle(event)
                assertEquals("$state $event", before, fixture.session.state)
                assertTrue("$state $event: no outcome", commands.none { it is BatteryCommand.ReportOutcome })
            }
        }
    }

    @Test
    fun batteryDisconnectAndCooldownFollowTheTable() {
        val fixture = BatteryFixture()
        fixture.session.beginSubmit(ByteArray(4))
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(23))
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        assertEquals(Outcome.PROTOCOL, fixture.session.outcome)
        val closed = fixture.session.handle(BatteryEvent.Closed)
        assertEquals(listOf<BatteryCommand>(BatteryCommand.StartTimer(BatteryTimer.COOLDOWN, 8000)), closed)
        assertEquals(BatteryState.COOLDOWN, fixture.session.state)
        val listening = fixture.session.handle(BatteryEvent.TimerFired(BatteryTimer.COOLDOWN))
        assertTrue(listening.isEmpty())
        assertEquals(BatteryState.LISTENING, fixture.session.state)
        assertTrue(fixture.session.handle(BatteryEvent.Closed).isEmpty())
        assertTrue(fixture.session.handle(BatteryEvent.TimerFired(BatteryTimer.ACK)).isEmpty())
    }

    @Test
    fun batteryCancelWithNoSubmissionPendingDoesNothing() {
        val fixture = BatteryFixture()
        val commands = fixture.session.handle(BatteryEvent.Cancel)
        assertTrue(commands.isEmpty())
        assertEquals(BatteryState.LISTENING, fixture.session.state)
        assertTrue(fixture.session.handle(BatteryEvent.RadioUnavailable).isEmpty())
    }

    // ---------------------------------------------------------------- wired

    /** A wired session driven to [state] through the events of REQ-S-1. */
    private fun wiredIn(state: WiredState): WiredFixture {
        val fixture = WiredFixture(random = FakeRandom.of(challengeOfV1(), hex("00112233445566778899aabbccddeeff")))
        val wired = fixture.session
        if (state == WiredState.BROADCASTING) {
            return fixture
        }
        wired.handle(WiredEvent.ExchangeOpened(address))
        if (state == WiredState.EXCHANGE_OPEN) {
            return fixture
        }
        wired.handle(WiredEvent.Requested(address))
        if (state == WiredState.NONCE_ISSUED) {
            return fixture
        }
        val challenge = if (state == WiredState.REJECTED) hex("1112131415161718") else challengeOfV1()
        val sealed = Aead.sealData(Vectors.kBw, nonceBOfV1(), Vectors.batteryId, 5, Vectors.wiredId, challenge, ByteArray(2))
        fixture.session.handle(WiredEvent.MessageReceived(address, MessageKind.DATA, sealed.ok().encode().ok()))
        assertEquals("the fixture is in $state", state, fixture.session.state)
        return fixture
    }

    @Test
    fun wiredEveryErrorPathOfTheTableIsAnsweredWithTheExpectedAttOrStatusReply() {
        // REQ-G-12 rows that the core answers: a read in NONCE_ISSUED, a data message with another
        // W, an unknown sender, a last ACK outside FETCHING, a read in ACK_SENT without an offer.
        val nonceIssued = wiredIn(WiredState.NONCE_ISSUED)
        assertEquals(
            listOf<WiredCommand>(WiredCommand.AttErrorResponse(address, 0x80)),
            nonceIssued.session.handle(WiredEvent.Requested(address)).filterNot {
                it is WiredCommand.StartTimer ||
                    it is WiredCommand.CancelTimer
            },
        )
        val badTag = wiredIn(WiredState.NONCE_ISSUED)
        val otherW =
            Aead.sealData(
                Vectors.kBw,
                nonceBOfV1(),
                Vectors.batteryId,
                5,
                Vectors.wiredId,
                hex("1112131415161718"),
                ByteArray(2),
            )
        val refused = badTag.session.handle(WiredEvent.MessageReceived(address, MessageKind.DATA, otherW.ok().encode().ok()))
        assertArrayEquals(byteArrayOf(1), refused.filterIsInstance<WiredCommand.SendNotification>().single().value)
        val unknown = wiredIn(WiredState.NONCE_ISSUED)
        val stranger = Aead.sealData(Vectors.kBw, nonceBOfV1(), 999u, 5, Vectors.wiredId, challengeOfV1(), ByteArray(2))
        val unknownCommands = unknown.session.handle(WiredEvent.MessageReceived(address, MessageKind.DATA, stranger.ok().encode().ok()))
        assertArrayEquals(byteArrayOf(2), unknownCommands.filterIsInstance<WiredCommand.SendNotification>().single().value)
        val ackSent = wiredIn(WiredState.ACK_SENT)
        assertEquals(
            listOf<WiredCommand>(WiredCommand.AttErrorResponse(address, 0x80)),
            ackSent.session.handle(WiredEvent.Requested(address)).filterNot {
                it is WiredCommand.StartTimer ||
                    it is WiredCommand.CancelTimer
            },
        )
        assertEquals(
            listOf<WiredCommand>(WiredCommand.AttErrorResponse(address, 0x80)),
            ackSent.session.handle(WiredEvent.MessageReceived(address, MessageKind.ACK8, ByteArray(16))),
        )
    }

    @Test
    fun wiredEveryConnectedStateRefusesARequestOnTheNonceCharacteristicAfterTheEnd() {
        // After the exchange has ended (ACK_SENT with no offer, REJECTED) or with no exchange
        // (BROADCASTING) a read is 0x80.
        for (state in listOf(WiredState.BROADCASTING, WiredState.ACK_SENT, WiredState.REJECTED)) {
            val fixture = wiredIn(state)
            assertEquals(
                "read in $state",
                listOf<WiredCommand>(WiredCommand.AttErrorResponse(address, 0x80)),
                fixture.session.handle(WiredEvent.Requested(address)).filterNot {
                    it is WiredCommand.StartTimer ||
                        it is WiredCommand.CancelTimer
                },
            )
        }
    }

    @Test
    fun wiredABadTagIsRejectedInNonceIssuedAndInvalidatesTheNonce() {
        val fixture = wiredIn(WiredState.NONCE_ISSUED)
        val otherW =
            Aead.sealData(
                Vectors.kBw,
                nonceBOfV1(),
                Vectors.batteryId,
                5,
                Vectors.wiredId,
                hex("1112131415161718"),
                ByteArray(2),
            )
        fixture.session.handle(WiredEvent.MessageReceived(address, MessageKind.DATA, otherW.ok().encode().ok()))
        assertEquals(WiredState.REJECTED, fixture.session.state)
        assertNull(fixture.session.record(address)?.outstandingW)
    }

    @Test
    fun wiredTheIdleTimeoutDisconnectsInEveryConnectedState() {
        for (state in listOf(WiredState.EXCHANGE_OPEN, WiredState.NONCE_ISSUED, WiredState.ACK_SENT, WiredState.REJECTED)) {
            val fixture = wiredIn(state)
            val commands = fixture.session.handle(WiredEvent.TimerFired(address, WiredTimer.IDLE))
            assertTrue("disconnect in $state", commands.any { it == WiredCommand.Disconnect(address) })
            assertTrue("restart after in $state", commands.any { it is WiredCommand.RestartBroadcastAfter })
            assertEquals("state after the timeout in $state", WiredState.BROADCASTING, fixture.session.state)
        }
    }

    @Test
    fun wiredAReadNonceWithMtuBelow67IsRefusedInEveryConnectedState() {
        for (state in listOf(WiredState.EXCHANGE_OPEN, WiredState.NONCE_ISSUED, WiredState.ACK_SENT, WiredState.REJECTED)) {
            val fixture = wiredIn(state)
            fixture.session.setMtu(23)
            assertEquals(
                "read in $state with MTU 23",
                listOf<WiredCommand>(WiredCommand.AttErrorResponse(address, 0x80)),
                fixture.session.handle(WiredEvent.Requested(address)).filterNot {
                    it is WiredCommand.StartTimer ||
                        it is WiredCommand.CancelTimer
                },
            )
            assertEquals("state unchanged in $state", state, fixture.session.state)
        }
    }

    @Test
    fun wiredEventsOfAnUnknownAddressAreIgnoredInEveryState() {
        for (state in listOf(WiredState.BROADCASTING, WiredState.EXCHANGE_OPEN, WiredState.NONCE_ISSUED, WiredState.ACK_SENT)) {
            val fixture = wiredIn(state)
            val before = fixture.session.state
            val requests = fixture.session.handle(WiredEvent.Requested(other))
            assertTrue(
                "no answer but 0x80 in $state",
                requests.all { it is WiredCommand.AttErrorResponse && it.code == 0x80 },
            )
            assertTrue(fixture.session.handle(WiredEvent.MessageReceived(other, MessageKind.DATA, ByteArray(40))).isEmpty())
            assertTrue(fixture.session.handle(WiredEvent.TimerFired(other, WiredTimer.IDLE)).isEmpty())
            assertEquals("state unchanged in $state", before, fixture.session.state)
        }
    }

    @Test
    fun wiredAnInfoRequestOfFiveOctetsWithTheMtuBelow67IsAttError80() {
        // with the MTU below 67 any request is 0x80 (REQ-G-12 last row).
        val fixture = wiredIn(WiredState.EXCHANGE_OPEN)
        fixture.session.setMtu(23)
        val commands = fixture.session.handle(WiredEvent.Requested(address))
        assertEquals(
            listOf<WiredCommand>(WiredCommand.AttErrorResponse(address, 0x80)),
            commands.filterNot {
                it is WiredCommand.StartTimer ||
                    it is WiredCommand.CancelTimer
            },
        )
    }
}
