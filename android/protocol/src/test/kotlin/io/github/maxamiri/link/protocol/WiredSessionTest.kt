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
 * The wired device's state machine of spec 1.0.0 (REQ-S-1, REQ-S-2, REQ-S-3, TC-78 … TC-82,
 * TC-93, TC-101, TC-104): the exchange over the BLE binding's events, pieces, the fetch, refusals
 * and the two time limits.
 */
class WiredSessionTest {
    private val peer = "peer"
    private val v1 = Vectors.vector("V1")
    private val v2 = Vectors.vector("V2")
    private val v4 = Vectors.vector("V4")
    private val v3 = Vectors.vector("V3")

    private fun opened(fixture: WiredFixture): List<WiredCommand> = fixture.session.handle(WiredEvent.ExchangeOpened(peer))

    private fun noncePhase(fixture: WiredFixture): ByteArray {
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        val commands = fixture.session.handle(WiredEvent.Requested(peer))
        return commands.filterIsInstance<WiredCommand.RespondRead>().single().value
    }

    @Test
    fun aCompleteExchangeWithV1EndsWithTheAckOfTheVector() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        val delivered = ArrayList<WiredCommand.DeliverData>()
        fixture.session.setDataHandler {
            sender,
            payload,
            version,
            ->
            delivered.add(WiredCommand.DeliverData(sender.toUInt(), payload, version))
        }
        val openedCommands = opened(fixture)
        assertTrue(openedCommands.contains(WiredCommand.StopBroadcast))
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
        val nonce =
            fixture.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        assertArrayEquals(v1.nonceMessage, nonce)
        assertEquals(WiredState.NONCE_ISSUED, fixture.session.state)
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, v1.data))
        val write = commands.indexOfFirst { it is WiredCommand.AttWriteResponse }
        val notify = commands.indexOfFirst { it is WiredCommand.SendNotification }
        assertTrue(write in 0 until notify)
        assertEquals(
            v1.ack.toList(),
            commands
                .filterIsInstance<WiredCommand.SendNotification>()
                .single()
                .value
                .toList(),
        )
        assertEquals(1, delivered.size)
        assertEquals(202u, delivered[0].senderId)
        assertEquals(0, delivered[0].payload.size)
        assertEquals(5, delivered[0].registryVersion)
        assertEquals(WiredState.ACK_SENT, fixture.session.state)
        assertNull(fixture.session.record(peer)?.outstandingW)
    }

    @Test
    fun theAckCarriesTheMessageNumberAndTheFetchReturnsThePayloadOfV4() {
        val n = v4.n ?: throw AssertionError("V4 has no N")
        val fixture = WiredFixture(random = FakeRandom.of(v4.w, n))
        fixture.session.setMtu(247)
        fixture.session.offer(202, 7, v4.fetchedPayload)
        noncePhase(fixture)
        val ack = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, v4.data))
        val ackBytes = ack.filterIsInstance<WiredCommand.SendNotification>().single().value
        assertArrayEquals(v4.ack, ackBytes)
        assertEquals(7, AckMessage.decode(ackBytes).ok().messageNumber)
        val fetches = fixture.session.record(peer)?.fetchedPayload
        assertArrayEquals(v4.fetchedPayload, fetches)
        val read = fixture.session.handle(WiredEvent.Requested(peer))
        val piece = read.filterIsInstance<WiredCommand.RespondRead>().single().value
        assertArrayEquals(v4.fetchedMessage, piece)
        assertEquals(WiredState.FETCHING, fixture.session.state)
        val delivery = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, v4.ack8 ?: ByteArray(0)))
        assertTrue("REQ-G-12: the write of the last ACK is answered success", delivery.any { it is WiredCommand.AttWriteResponse })
        assertEquals(WiredCommand.ReportDelivery(202u, 7, true), delivery.filterIsInstance<WiredCommand.ReportDelivery>().single())
        // REQ-M-57: after the last piece no further read is answered.
        val refused = fixture.session.handle(WiredEvent.Requested(peer))
        assertEquals(WiredCommand.AttErrorResponse(peer, 0x80), refused.filterIsInstance<WiredCommand.AttErrorResponse>().single())
    }

    @Test
    fun theFetchedDataOfSeveralPiecesIsSentOnePiecePerRead() {
        val fetchedPayload = ByteArray(150) { index -> (index and 0xFF).toByte() }
        val fixture = WiredFixture(random = FakeRandom.of(v1.w, hex("a1a2a3a4a5a6a7a8a9aaabac")))
        fixture.session.setMtu(67)
        fixture.session.offer(202, 7, fetchedPayload)
        noncePhase(fixture)
        val data =
            Aead
                .sealData(
                    Vectors.kBw,
                    nonceBOfV1(),
                    Vectors.batteryId,
                    5,
                    Vectors.wiredId,
                    v1.w,
                    v2.pushPayload,
                ).ok()
                .encode()
                .ok()
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, data))
        val pieces = ArrayList<ByteArray>()
        for (index in 0 until 3) {
            val read = fixture.session.handle(WiredEvent.Requested(peer))
            pieces.add(read.filterIsInstance<WiredCommand.RespondRead>().single().value)
        }
        assertEquals(64, pieces[0].size)
        assertEquals(64, pieces[1].size)
        assertEquals(52, pieces[2].size)
        val whole = FetchedData.decode(Pieces.join(pieces)).ok()
        assertEquals(150, whole.payloadLength)
        val opened = Aead.openFetched(Vectors.kWb, whole, Vectors.wiredId, Vectors.batteryId, nonceBOfV1(), 7).ok()
        assertArrayEquals(fetchedPayload, opened)
        val refused = fixture.session.handle(WiredEvent.Requested(peer))
        assertTrue(refused.any { it is WiredCommand.AttErrorResponse })
    }

    /** The exchange of V4 with offer 7 up to its last ACK, then the number in the ACK of the next exchange. */
    private fun nextAckNumberAfter(lastAck: ByteArray): Int {
        val n = v4.n ?: throw AssertionError("V4 has no N")
        val fixture = WiredFixture(random = FakeRandom.of(v4.w, n, v1.w, n))
        fixture.session.offer(202, 7, v4.fetchedPayload)
        noncePhase(fixture)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, v4.data))
        fixture.session.handle(WiredEvent.Requested(peer))
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, lastAck))
        fixture.session.handle(WiredEvent.ExchangeClosed(peer))
        noncePhase(fixture)
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealedWithW(v1.w)))
        val ack = commands.filterIsInstance<WiredCommand.SendNotification>().single().value
        return AckMessage.decode(ack).ok().messageNumber
    }

    @Test
    fun aDeliveredPayloadIsNotOfferedAgain() {
        // REQ-A-27: the last ACK verified, so the next ACK carries 0
        assertEquals(0, nextAckNumberAfter(v4.ack8 ?: ByteArray(0)))
    }

    @Test
    fun aPayloadWhoseLastAckDoesNotVerifyIsOfferedAgain() {
        val tampered = (v4.ack8 ?: ByteArray(0)).copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertEquals(7, nextAckNumberAfter(tampered))
    }

    @Test
    fun aWrongLastAckIsReportedAsNotDelivered() {
        val n = v4.n ?: throw AssertionError("V4 has no N")
        val fixture = WiredFixture(random = FakeRandom.of(v4.w, n))
        fixture.session.setMtu(247)
        fixture.session.offer(202, 7, v4.fetchedPayload)
        noncePhase(fixture)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, v4.data))
        fixture.session.handle(WiredEvent.Requested(peer))
        val tampered = (v4.ack8 ?: ByteArray(0)).copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, tampered))
        assertTrue("REQ-G-12: also when the check fails", commands.any { it is WiredCommand.AttWriteResponse })
        assertEquals(WiredCommand.ReportDelivery(202u, 7, false), commands.filterIsInstance<WiredCommand.ReportDelivery>().single())
    }

    @Test
    fun tc71_aDataMessageWithAnotherWIsRefusedWithTheRefusalByte1() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        noncePhase(fixture)
        val otherChallenge = hex("1112131415161718")
        val sealed = Aead.sealData(Vectors.kBw, v2.b, Vectors.batteryId, 5, Vectors.wiredId, otherChallenge, v2.pushPayload).ok()
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealed.encode().ok()))
        assertTrue(
            commands
                .filterIsInstance<WiredCommand.SendNotification>()
                .single()
                .value
                .contentEquals(byteArrayOf(1)),
        )
        assertEquals(WiredState.REJECTED, fixture.session.state)
    }

    @Test
    fun tc71_aDataMessageOfAnUnknownBatteryIsRefusedWithTheRefusalByte2() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        noncePhase(fixture)
        val sealed = Aead.sealData(Vectors.kBw, v2.b, 999u, 5, Vectors.wiredId, v1.w, v2.pushPayload).ok()
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealed.encode().ok()))
        assertTrue(
            commands
                .filterIsInstance<WiredCommand.SendNotification>()
                .single()
                .value
                .contentEquals(byteArrayOf(2)),
        )
        assertEquals(WiredState.REJECTED, fixture.session.state)
    }

    @Test
    fun aLastAckOutsideFetchingIsRefusedWith0x80() {
        // REQ-G-12: a 16-octet write of the ack characteristic in a state other than FETCHING is
        // ATT_ERROR_RSP 0x80 and changes nothing (here: ACK_SENT, no fetch of a payload).
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        noncePhase(fixture)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, v1.data))
        assertEquals(WiredState.ACK_SENT, fixture.session.state)
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, ByteArray(16)))
        assertEquals(WiredCommand.AttErrorResponse(peer, 0x80), commands.filterIsInstance<WiredCommand.AttErrorResponse>().single())
        assertEquals(WiredState.ACK_SENT, fixture.session.state)
    }

    @Test
    fun tc82_aDataMessageWithNoWOutstandingIsRefusedWithTheRefusalByte3() {
        val fixture = WiredFixture()
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, v1.data))
        assertTrue(
            commands
                .filterIsInstance<WiredCommand.SendNotification>()
                .single()
                .value
                .contentEquals(byteArrayOf(3)),
        )
    }

    @Test
    fun tc101_aSecondReadForTheNonceMessageIsRefusedAndWIsUnchanged() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        noncePhase(fixture)
        val w =
            fixture.session
                .record(peer)
                ?.outstandingW
                ?.copyOf()
        val commands = fixture.session.handle(WiredEvent.Requested(peer))
        assertEquals(WiredCommand.AttErrorResponse(peer, 0x80), commands.filterIsInstance<WiredCommand.AttErrorResponse>().single())
        assertArrayEquals(w, fixture.session.record(peer)?.outstandingW)
        assertEquals(WiredState.NONCE_ISSUED, fixture.session.state)
        assertEquals(1, fixture.random.draws)
    }

    @Test
    fun aReadBeforeAnyDataMessageIsRefused() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        fixture.session.handle(WiredEvent.Requested(peer))
        val commands = fixture.session.handle(WiredEvent.Requested(peer))
        assertTrue(commands.any { it is WiredCommand.AttErrorResponse })
    }

    @Test
    fun aSecondConnectionIsDisconnectedAtOnceAndTheExchangeIsUntouched() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        val commands = fixture.session.handle(WiredEvent.ExchangeOpened("other"))
        assertEquals(listOf<WiredCommand>(WiredCommand.Disconnect("other")), commands)
        assertEquals(1, fixture.session.sessionCount)
        assertEquals(peer, fixture.session.activePeer)
    }

    @Test
    fun tc79_tooFewOctetIsNotAcceptedAndNothingIsDelivered() {
        val fixture = WiredFixture(random = FakeRandom.of(v3.w))
        fixture.session.setMtu(247)
        var delivered = 0
        fixture.session.setDataHandler { _, _, _ -> delivered += 1 }
        noncePhase(fixture)
        val pieces = Pieces.cut(v3.data, 64)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, pieces[0]))
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, pieces[1]))
        assertEquals(0, delivered)
        assertEquals(
            pieces[0].size + pieces[1].size,
            fixture.session
                .record(peer)
                ?.buffer
                ?.size,
        )
        // The exchange closes (idle timer, disconnect): no ACK, no refusal byte, nothing delivered.
        val closing = fixture.session.handle(WiredEvent.ExchangeClosed(peer))
        assertTrue(closing.none { it is WiredCommand.SendNotification })
        assertEquals(0, delivered)
        assertEquals(WiredState.BROADCASTING, fixture.session.state)
    }

    @Test
    fun tc80_tooManyOctetsIsRefusedWithTheRefusalByte1() {
        val fixture = WiredFixture(random = FakeRandom.of(v3.w))
        fixture.session.setMtu(247)
        noncePhase(fixture)
        val pieces = Pieces.cut(v3.data, 64)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, pieces[0]))
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, pieces[1]))
        val tooMany = pieces[2] + byteArrayOf(0)
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, tooMany))
        assertTrue(
            commands
                .filterIsInstance<WiredCommand.SendNotification>()
                .single()
                .value
                .contentEquals(byteArrayOf(1)),
        )
        assertEquals(WiredState.REJECTED, fixture.session.state)
        assertNull(fixture.session.record(peer)?.outstandingW)
    }

    @Test
    fun tc81_theHandlerIsCalledOnceAfterTheLastPieceAndNeverWithACorruptedTag() {
        val fixture = WiredFixture(random = FakeRandom.of(v3.w))
        fixture.session.setMtu(247)
        var delivered = 0
        fixture.session.setDataHandler { _, _, _ -> delivered += 1 }
        noncePhase(fixture)
        val pieces = Pieces.cut(v3.data, 64)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, pieces[0]))
        assertEquals(0, delivered)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, pieces[1]))
        assertEquals(0, delivered)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, pieces[2]))
        assertEquals(1, delivered)

        val corrupted = WiredFixture(random = FakeRandom.of(v3.w))
        corrupted.session.setMtu(247)
        var corruptedDelivered = 0
        corrupted.session.setDataHandler { _, _, _ -> corruptedDelivered += 1 }
        noncePhase(corrupted)
        val data = v3.data.copyOf().also { it[60] = (it[60].toInt() xor 0x01).toByte() }
        for (piece in Pieces.cut(data, 64)) {
            corrupted.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, piece))
        }
        assertEquals(0, corruptedDelivered)
        assertEquals(WiredState.REJECTED, corrupted.session.state)
    }

    @Test
    fun aDataMessageAfterTheAckIsRefusedWith3() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        noncePhase(fixture)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, v1.data))
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, v1.data))
        assertTrue(
            commands
                .filterIsInstance<WiredCommand.SendNotification>()
                .single()
                .value
                .contentEquals(byteArrayOf(3)),
        )
        assertEquals(WiredState.REJECTED, fixture.session.state)
    }

    @Test
    fun tc104_theTwoTimeLimitsAndTheirDefaults() {
        val defaults = WiredFixture()
        val opened = defaults.session.handle(WiredEvent.ExchangeOpened(peer))
        assertEquals(
            WiredCommand.StartTimer(peer, WiredTimer.SETUP, 30_000),
            opened.filterIsInstance<WiredCommand.StartTimer>().single(),
        )
        defaults.session.handle(WiredEvent.Requested(peer))
        val idle = defaults.session.handle(WiredEvent.ExchangeOpened("x"))
        assertTrue(idle.any { it == WiredCommand.Disconnect("x") })
        val custom =
            WiredFixture(
                config =
                    NtlWiredConfig(
                        broadcastPeriodMs = 1000,
                        broadcastRestartAfterExchangeMs = 2000,
                        setupTimeoutMs = 1000,
                        idleTimeoutMs = 500,
                    ),
                random = FakeRandom.of(v1.w),
            )
        val first = custom.session.handle(WiredEvent.ExchangeOpened(peer))
        assertEquals(WiredCommand.StartTimer(peer, WiredTimer.SETUP, 1000), first.filterIsInstance<WiredCommand.StartTimer>().single())
        val read = custom.session.handle(WiredEvent.Requested(peer))
        assertTrue(read.contains(WiredCommand.CancelTimer(peer, WiredTimer.SETUP)))
        assertEquals(WiredCommand.StartTimer(peer, WiredTimer.IDLE, 500), read.filterIsInstance<WiredCommand.StartTimer>().last())
    }

    @Test
    fun tc104_theIdleTimerExpiryClosesTheExchangeAndBroadcastsAgainAfterTheDelay() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        noncePhase(fixture)
        val commands = fixture.session.handle(WiredEvent.TimerFired(peer, WiredTimer.IDLE))
        assertTrue(commands.contains(WiredCommand.Disconnect(peer)))
        assertTrue(commands.contains(WiredCommand.RestartBroadcastAfter(2000)))
        assertEquals(WiredState.BROADCASTING, fixture.session.state)
        assertEquals(0, fixture.session.sessionCount)
    }

    @Test
    fun tc95_aGeneratorFailureAtWIssuesNoNonceMessageAndTheNextReadIsServed() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        fixture.random.fail = true
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        val refused = fixture.session.handle(WiredEvent.Requested(peer))
        assertEquals(WiredCommand.AttErrorResponse(peer, 0x80), refused.filterIsInstance<WiredCommand.AttErrorResponse>().single())
        assertNull(fixture.session.record(peer)?.outstandingW)
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
        fixture.random.fail = false
        val second = fixture.session.handle(WiredEvent.Requested(peer))
        assertArrayEquals(v1.nonceMessage, second.filterIsInstance<WiredCommand.RespondRead>().single().value)
    }

    @Test
    fun tc93_theRegistryUpdateGoesFirstWhenBothAreWaiting() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        assertEquals(Outcome.OK, fixture.session.giveRegistryChanges(Vectors.vector("V6").fetchedPayload))
        fixture.session.offer(202, 12, v2.pushPayload)
        fixture.session.setMtu(247)
        noncePhase(fixture)
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealedWithW(v1.w)))
        val ack = commands.filterIsInstance<WiredCommand.SendNotification>().single().value
        assertEquals(65535, AckMessage.decode(ack).ok().messageNumber)
    }

    private fun sealedWithW(w: ByteArray): ByteArray {
        val payload = Vectors.vector("V2").pushPayload
        return Aead
            .sealData(Vectors.kBw, nonceBOfV1(), Vectors.batteryId, 5, Vectors.wiredId, w, payload)
            .ok()
            .encode()
            .ok()
    }

    @Test
    fun anOfferOutsideTheMessageNumbersIsRefusedAndAnEmptyOfferAnnounces() {
        // REQ-A-23: 65535 and 0 are not offered (the ACK would carry 0 for that battery device); a
        // payload of 0 octets is the announcement of the number, not a refusal.
        val refused = WiredFixture(random = FakeRandom.of(v1.w))
        refused.session.offer(202, 65535, v2.pushPayload)
        refused.session.offer(202, 0, v2.pushPayload)
        noncePhase(refused)
        val ack = refused.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealedWithW(v1.w)))
        assertEquals(0, AckMessage.decode(ack.filterIsInstance<WiredCommand.SendNotification>().single().value).ok().messageNumber)

        val announced = WiredFixture(random = FakeRandom.of(v1.w, hex("a1a2a3a4a5a6a7a8a9aaabac")))
        announced.session.setMtu(247)
        announced.session.offer(202, 7, ByteArray(0))
        noncePhase(announced)
        val ack2 = announced.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealedWithW(v1.w)))
        assertEquals(7, AckMessage.decode(ack2.filterIsInstance<WiredCommand.SendNotification>().single().value).ok().messageNumber)
        val read = announced.session.handle(WiredEvent.Requested(peer))
        val notReady = read.filterIsInstance<WiredCommand.RespondRead>().single().value
        assertEquals(30, notReady.size)
        assertTrue(FetchedData.decode(notReady).ok().notReady)
    }

    @Test
    fun tc106_theNotReadyThenThePayloadWithANewNAndTheLastAck() {
        // conformance.md TC-106: offer(202, 7, 0 octets); one read gives "not ready"; offer(202, 7,
        // the payload of V4); a second read gives the payload with a new N; the last ACK verifies.
        val n1 = hex("b1b2b3b4b5b6b7b8b9babbbc")
        val n2 = hex("c1c2c3c4c5c6c7c8c9cacbcc")
        val fixture = WiredFixture(random = FakeRandom.of(v1.w, n1, n2))
        fixture.session.setMtu(247)
        fixture.session.offer(202, 7, ByteArray(0))
        noncePhase(fixture)
        val ack = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealedWithW(v1.w)))
        assertEquals(7, AckMessage.decode(ack.filterIsInstance<WiredCommand.SendNotification>().single().value).ok().messageNumber)
        val first =
            fixture.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        val notReady = FetchedData.decode(first).ok()
        assertTrue(notReady.notReady)
        assertArrayEquals(n1, notReady.nonce)
        assertArrayEquals(
            ByteArray(0),
            Aead.openFetched(Vectors.kWb, notReady, Vectors.wiredId, Vectors.batteryId, nonceBOfV1(), 7).ok(),
        )
        // REQ-A-23: a later offer with the same number supplies the payload while the exchange is open.
        fixture.session.offer(202, 7, v4.fetchedPayload)
        val second =
            fixture.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        val payloadMessage = FetchedData.decode(second).ok()
        assertFalse(payloadMessage.notReady)
        assertArrayEquals(n2, payloadMessage.nonce)
        assertArrayEquals(
            v4.fetchedPayload,
            Aead.openFetched(Vectors.kWb, payloadMessage, Vectors.wiredId, Vectors.batteryId, nonceBOfV1(), 7).ok(),
        )
        val lastAck = LastAck.seal(Vectors.kBw, n2, Vectors.batteryId, nonceBOfV1(), v4.fetchedPayload).ok()
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, lastAck))
        assertEquals(WiredCommand.ReportDelivery(202u, 7, true), commands.filterIsInstance<WiredCommand.ReportDelivery>().single())
        // REQ-M-57: after the last piece of the payload no further read is answered.
        val refused = fixture.session.handle(WiredEvent.Requested(peer))
        assertTrue(refused.any { it is WiredCommand.AttErrorResponse })
    }

    @Test
    fun tc106_aWithdrawnOrReplacedOfferIsNotReadyForTheNumberTheAckCarried() {
        // REQ-A-23: withdrawn (or replaced by another number) while the exchange is open → the
        // reads are answered "not ready" for the number the ACK carried.
        val fixture = WiredFixture(random = FakeRandom.of(v1.w, hex("d1d2d3d4d5d6d7d8d9dadbdc")))
        fixture.session.setMtu(247)
        fixture.session.offer(202, 7, v4.fetchedPayload)
        noncePhase(fixture)
        val ack = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealedWithW(v1.w)))
        assertEquals(7, AckMessage.decode(ack.filterIsInstance<WiredCommand.SendNotification>().single().value).ok().messageNumber)
        fixture.session.withdrawOffer(202)
        val read =
            fixture.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        val notReady = FetchedData.decode(read).ok()
        assertTrue(notReady.notReady)
        assertArrayEquals(
            ByteArray(0),
            Aead.openFetched(Vectors.kWb, notReady, Vectors.wiredId, Vectors.batteryId, nonceBOfV1(), 7).ok(),
        )
    }

    @Test
    fun aLastAckAfterTheFirstOfSeveralPiecesIsRefusedWith0x80() {
        // REQ-G-12: ATT_WRITE_RSP only when all pieces of a message of n >= 1 are sent; before
        // that a 16-octet write of the ack characteristic is 0x80, with no report and no timer.
        val fetchedPayload = ByteArray(150) { index -> (index and 0xFF).toByte() }
        val fixture = WiredFixture(random = FakeRandom.of(v1.w, hex("a1a2a3a4a5a6a7a8a9aaabac")))
        fixture.session.setMtu(67)
        fixture.session.offer(202, 7, fetchedPayload)
        noncePhase(fixture)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealedWithW(v1.w)))
        val piece =
            fixture.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        assertEquals(64, piece.size)
        assertEquals(WiredState.FETCHING, fixture.session.state)
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, ByteArray(16)))
        assertEquals(WiredCommand.AttErrorResponse(peer, 0x80), commands.filterIsInstance<WiredCommand.AttErrorResponse>().single())
        assertTrue(commands.none { it is WiredCommand.ReportDelivery })
        assertTrue(commands.none { it is WiredCommand.StartTimer })
        assertEquals(WiredState.FETCHING, fixture.session.state)
    }

    @Test
    fun aLastAckAfterTheNotReadyMessageIsRefusedWith0x80() {
        // REQ-G-12: after a "not ready" (n = 0) a 16-octet write of the ack characteristic is
        // 0x80 — the last ACK belongs to a message of n >= 1.
        val fixture = WiredFixture(random = FakeRandom.of(v1.w, hex("e1e2e3e4e5e6e7e8e9eaebec"), hex("f1f2f3f4f5f6f7f8f9fafbfc")))
        fixture.session.setMtu(247)
        fixture.session.offer(202, 7, ByteArray(0))
        noncePhase(fixture)
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, sealedWithW(v1.w)))
        val read =
            fixture.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        assertTrue(FetchedData.decode(read).ok().notReady)
        val lastAck = LastAck.seal(Vectors.kBw, hex("e1e2e3e4e5e6e7e8e9eaebec"), Vectors.batteryId, nonceBOfV1(), ByteArray(0)).ok()
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, lastAck))
        assertEquals(WiredCommand.AttErrorResponse(peer, 0x80), commands.filterIsInstance<WiredCommand.AttErrorResponse>().single())
        assertTrue(commands.none { it is WiredCommand.ReportDelivery })
        assertEquals(WiredState.FETCHING, fixture.session.state)
    }

    @Test
    fun connectStopsAdvertisingAndStartsTheSetupTimer() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        val commands = opened(fixture)
        assertTrue(commands.contains(WiredCommand.StopBroadcast))
        assertTrue(commands.contains(WiredCommand.StartTimer(peer, WiredTimer.SETUP, 30_000)))
        assertTrue(commands.none { it is WiredCommand.StartTimer && it.timer == WiredTimer.IDLE })
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
    }

    @Test
    fun theFirstNtlOperationCancelsTheSetupTimerAndStartsTheIdleTimer() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        opened(fixture)
        val commands = fixture.session.handle(WiredEvent.Requested(peer))
        assertTrue(commands.contains(WiredCommand.CancelTimer(peer, WiredTimer.SETUP)))
        assertTrue(commands.any { it is WiredCommand.StartTimer && it.timer == WiredTimer.IDLE && it.durationMs == 10_000L })
    }

    @Test
    fun everyRequestRestartsTheIdleTimerAndRecordsTheActivityTime() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        opened(fixture)
        fixture.session.handle(WiredEvent.Requested(peer))
        val again = fixture.session.handle(WiredEvent.Requested(peer))
        assertTrue(again.any { it is WiredCommand.StartTimer && it.timer == WiredTimer.IDLE && it.durationMs == 10_000L })
        assertTrue(again.none { it is WiredCommand.CancelTimer })
        assertEquals(WiredState.NONCE_ISSUED, fixture.session.state)
    }

    @Test
    fun aClientDisconnectRemovesTheSessionAndRestartsAdvertisingAfterTheDelay() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        opened(fixture)
        fixture.session.handle(WiredEvent.Requested(peer))
        val commands = fixture.session.handle(WiredEvent.ExchangeClosed(peer))
        assertTrue(commands.contains(WiredCommand.CancelTimer(peer, WiredTimer.IDLE)))
        assertTrue(commands.contains(WiredCommand.RestartBroadcastAfter(2000)))
        assertEquals(WiredState.BROADCASTING, fixture.session.state)
        assertNull(fixture.session.record(peer))
    }

    @Test
    fun aClientDisconnectAfterAnNtlOperationCancelsTheIdleTimer() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        opened(fixture)
        fixture.session.handle(WiredEvent.Requested(peer))
        val commands = fixture.session.handle(WiredEvent.ExchangeClosed(peer))
        assertTrue(commands.none { it is WiredCommand.StartTimer })
        assertTrue(commands.contains(WiredCommand.CancelTimer(peer, WiredTimer.IDLE)))
        assertEquals(WiredState.BROADCASTING, fixture.session.state)
    }

    @Test
    fun theReadDrawsTheChallengeFromTheRandomGenerator() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        opened(fixture)
        val message =
            fixture.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        assertArrayEquals(v1.w, NonceMessage.decode(message).ok().challenge)
        assertArrayEquals(v1.nonceMessage, message)
        assertEquals(1, fixture.random.draws)
    }

    @Test
    fun aFailedGeneratorAnswersAttError80AndLeavesNoChallengeOutstanding() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        fixture.random.fail = true
        opened(fixture)
        val commands = fixture.session.handle(WiredEvent.Requested(peer))
        assertEquals(WiredCommand.AttErrorResponse(peer, 0x80), commands.filterIsInstance<WiredCommand.AttErrorResponse>().single())
        assertTrue(commands.none { it is WiredCommand.RespondRead })
        assertNull(fixture.session.record(peer)?.outstandingW)
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
    }

    @Test
    fun aFailedDrawIsRetriedOnTheNextRead() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        fixture.random.fail = true
        opened(fixture)
        fixture.session.handle(WiredEvent.Requested(peer))
        assertEquals(0, fixture.random.draws)
        fixture.random.fail = false
        val next = fixture.session.handle(WiredEvent.Requested(peer))
        assertArrayEquals(v1.nonceMessage, next.filterIsInstance<WiredCommand.RespondRead>().single().value)
        assertEquals(1, fixture.random.draws)
    }

    @Test
    fun aDataWriteWithABadTagIsBadTagAndSpendsTheChallenge() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        opened(fixture)
        fixture.session.handle(WiredEvent.Requested(peer))
        val altered = v1.data.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, altered))
        assertEquals(
            listOf<Byte>(1),
            commands
                .filterIsInstance<WiredCommand.SendNotification>()
                .single()
                .value
                .toList(),
        )
        assertTrue(commands.none { it is WiredCommand.DeliverData })
        assertEquals(WiredState.REJECTED, fixture.session.state)
        assertNull(fixture.session.record(peer)?.outstandingW)
    }

    @Test
    fun aDataWriteWithAnotherWIsBadTag() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        opened(fixture)
        fixture.session.handle(WiredEvent.Requested(peer))
        val otherW = v1.w.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val sealed =
            (
                Aead.sealData(
                    Vectors.kBw,
                    v1.b,
                    Vectors.batteryId,
                    v1.registryVersion,
                    Vectors.wiredId,
                    otherW,
                    v1.pushPayload,
                ) as Decoded.Ok
            ).value
                .encode()
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, (sealed as Decoded.Ok).value))
        assertEquals(
            listOf<Byte>(1),
            commands
                .filterIsInstance<WiredCommand.SendNotification>()
                .single()
                .value
                .toList(),
        )
        assertTrue(commands.none { it is WiredCommand.DeliverData })
        assertEquals(WiredState.REJECTED, fixture.session.state)
    }

    @Test
    fun aDataWriteAcknowledgedWithTheBAndWOfTheExchangeThenDelivers() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        val delivered = ArrayList<WiredCommand.DeliverData>()
        fixture.session.setDataHandler {
            sender,
            payload,
            version,
            ->
            delivered.add(WiredCommand.DeliverData(sender.toUInt(), payload, version))
        }
        opened(fixture)
        noncePhase(fixture)
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, v1.data))
        val ack = commands.filterIsInstance<WiredCommand.SendNotification>().single().value
        assertArrayEquals(v1.ack, ack)
        val decoded = AckMessage.decode(ack).ok()
        assertTrue(Aead.verifyAck(Vectors.kWb, v1.b, Vectors.wiredId, v1.w, v1.pushPayload, decoded))
        assertEquals(1, delivered.size)
        assertEquals(Vectors.batteryId, delivered[0].senderId)
        assertEquals(WiredState.ACK_SENT, fixture.session.state)
    }

    @Test
    fun theMtuResponseRestartsNeitherTimer() {
        // doc/implementing.md §2.3a: the ATT MTU response is not an NTL operation — the SETUP timer
        // stays the armed one (no CancelTimer, no second StartTimer); setMtu emits no command.
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        val openedCommands = opened(fixture)
        assertEquals(
            listOf(WiredCommand.StartTimer(peer, WiredTimer.SETUP, 30_000)),
            openedCommands.filterIsInstance<WiredCommand.StartTimer>(),
        )
        fixture.session.setMtu(247)
        assertEquals(247, fixture.session.mtu)
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
        val read = fixture.session.handle(WiredEvent.Requested(peer))
        assertTrue(read.contains(WiredCommand.CancelTimer(peer, WiredTimer.SETUP)))
        assertTrue(read.any { it is WiredCommand.StartTimer && it.timer == WiredTimer.IDLE && it.durationMs == 10_000L })
    }

    @Test
    fun aReadNonceWithMtuBelow67IsRefusedAndIssuesNothing() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        fixture.session.setMtu(23)
        opened(fixture)
        val commands = fixture.session.handle(WiredEvent.Requested(peer))
        assertEquals(
            listOf<WiredCommand>(WiredCommand.AttErrorResponse(peer, 0x80)),
            commands.filterNot {
                it is WiredCommand.StartTimer ||
                    it is WiredCommand.CancelTimer
            },
        )
        assertTrue(commands.none { it is WiredCommand.RespondRead })
        assertEquals(0, fixture.random.draws)
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
    }

    @Test
    fun requestsOnTheNonceCharacteristicInAckSentAreAttError80() {
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        opened(fixture)
        fixture.session.handle(WiredEvent.Requested(peer))
        fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, v1.data))
        assertEquals(WiredState.ACK_SENT, fixture.session.state)
        val commands = fixture.session.handle(WiredEvent.Requested(peer))
        assertEquals(
            listOf<WiredCommand>(WiredCommand.AttErrorResponse(peer, 0x80)),
            commands.filterNot {
                it is WiredCommand.StartTimer ||
                    it is WiredCommand.CancelTimer
            },
        )
        assertTrue(commands.none { it is WiredCommand.RespondRead })
        assertEquals(WiredState.ACK_SENT, fixture.session.state)
    }

    @Test
    fun eventsForAnotherAddressAreIgnored() {
        // 1.0.0 (REQ-G-12): a request from an address with no exchange of its own is 0x80 and
        // issues nothing; a data message and a close from another address are ignored.
        val fixture = WiredFixture(random = FakeRandom.of(v1.w))
        opened(fixture)
        val other = "another"
        val requested = fixture.session.handle(WiredEvent.Requested(other))
        assertEquals(listOf<WiredCommand>(WiredCommand.AttErrorResponse(other, 0x80)), requested)
        assertTrue(fixture.session.handle(WiredEvent.MessageReceived(other, MessageKind.DATA, v1.data)).isEmpty())
        assertTrue(fixture.session.handle(WiredEvent.ExchangeClosed(other)).isEmpty())
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
        assertEquals(0, fixture.random.draws)
        assertNull(fixture.session.record(other))
    }
}
