// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-110 and TC-111, REQ-M-66, REQ-A-27: the wired device's check of the ACK without a download
 * (DEF-M-10) — accepted in `ACK_SENT` after a number of `1` to `65 534`, reported once, the
 * payload not offered again, no read answered; refused in every other state and on a wrong tag.
 */
class HeldAckWiredTest {
    private val peer = "peer"
    private val v4 = Vectors.vector("V4")
    private val v2 = Vectors.vector("V2")

    private fun h4(): ByteArray = v4.h ?: throw AssertionError("V4 has no H")

    private fun heldV4(number: Int = 7): ByteArray = HeldAck.seal(Vectors.kBw, h4(), Vectors.batteryId, v4.b, number).ok()

    private fun dataFor(
        w: ByteArray,
        b: ByteArray = v4.b,
        number: Int = 7,
    ): ByteArray =
        Aead
            .sealData(Vectors.kBw, b, Vectors.batteryId, 5, Vectors.wiredId, w, v4.pushPayload)
            .ok()
            .encode()
            .ok()

    /** Opens an exchange, asks for the nonce message and writes the data message of [w]. */
    private fun toAckSent(
        fixture: WiredFixture,
        w: ByteArray,
        b: ByteArray = v4.b,
    ): List<WiredCommand> {
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        fixture.session.handle(WiredEvent.Requested(peer))
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, dataFor(w, b)))
        assertEquals(WiredState.ACK_SENT, fixture.session.state)
        return commands
    }

    /** The number the ACK carries in a fresh exchange, after the exchange of [w]. */
    private fun ackNumberInNextExchange(
        fixture: WiredFixture,
        w: ByteArray,
    ): Int {
        fixture.session.handle(WiredEvent.ExchangeClosed(peer))
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        fixture.session.handle(WiredEvent.Requested(peer))
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, dataFor(w)))
        val ack = commands.filterIsInstance<WiredCommand.SendNotification>().single().value
        return AckMessage.decode(ack).ok().messageNumber
    }

    @Test
    fun tc110_theWiredDeviceAcceptsTheHeldAckOfV4AndReportsDeliveredOnce() {
        val fixture = WiredFixture(random = FakeRandom.of(v4.w))
        fixture.session.offer(202, 7, v4.fetchedPayload)
        toAckSent(fixture, v4.w)
        val reported = ArrayList<Triple<UInt, Int, Boolean>>()
        fixture.session.setDeliveryHandler { batteryId, number, delivered ->
            reported.add(Triple(batteryId.toUInt(), number, delivered))
        }
        val held = heldV4()
        assertArrayEquals(v4.held, held)
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, held))
        assertEquals(listOf(Triple(202u, 7, true)), reported)
        assertEquals(
            listOf(WiredCommand.ReportDelivery(202u, 7, true)),
            commands.filterIsInstance<WiredCommand.ReportDelivery>(),
        )
        assertTrue("ATT_WRITE_RSP: the write is answered success", commands.any { it is WiredCommand.AttWriteResponse })
        assertTrue("no notification follows", commands.none { it is WiredCommand.SendNotification })
        assertEquals(WiredState.FETCHING, fixture.session.state)
        // no read is answered in this exchange: no fetched data is offered
        val read = fixture.session.handle(WiredEvent.Requested(peer))
        assertEquals(
            listOf(WiredCommand.AttErrorResponse(peer, 0x80)),
            read.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
        assertTrue(read.none { it is WiredCommand.RespondRead })
        // sent once: a second copy is refused and changes nothing
        val again = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, held))
        assertEquals(
            listOf(WiredCommand.AttErrorResponse(peer, 0x80)),
            again.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
        assertTrue(again.none { it is WiredCommand.ReportDelivery })
        assertEquals(1, reported.size)
        // a last ACK after it is refused too
        val lastAck = LastAck.seal(Vectors.kBw, v4.n ?: ByteArray(12), Vectors.batteryId, v4.b, v4.fetchedPayload).ok()
        val late = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, lastAck))
        assertTrue(late.none { it is WiredCommand.ReportDelivery })
        assertEquals(1, reported.size)
    }

    @Test
    fun tc110_thePayloadOfTheHeldAckIsNotOfferedAgain() {
        val fixture = WiredFixture(random = FakeRandom.of(v4.w, v4.w))
        fixture.session.offer(202, 7, v4.fetchedPayload)
        toAckSent(fixture, v4.w)
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, heldV4()))
        assertTrue(commands.any { it is WiredCommand.ReportDelivery })
        assertEquals(0, ackNumberInNextExchange(fixture, v4.w))
    }

    @Test
    fun tc110_aWrongHOrTagOrAnotherBOrAnotherNumberIsRefusedAndChangesNothing() {
        val fixture = WiredFixture(random = FakeRandom.of(v4.w))
        fixture.session.offer(202, 7, v4.fetchedPayload)
        toAckSent(fixture, v4.w)
        val held = heldV4()
        val badH = held.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val badTag = held.copyOf().also { it[12] = (it[12].toInt() xor 0x01).toByte() }
        val otherB = HeldAck.seal(Vectors.kBw, h4(), Vectors.batteryId, Vectors.vector("V1").b, 7).ok()
        val otherNumber = HeldAck.seal(Vectors.kBw, h4(), Vectors.batteryId, v4.b, 8).ok()
        val tooShort = held.copyOfRange(0, 27)
        val tooLong = held + byteArrayOf(0)
        for ((name, message) in listOf(
            "one bit of H" to badH,
            "one bit of the tag" to badTag,
            "the B of another exchange" to otherB,
            "another number" to otherNumber,
        )) {
            val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, message))
            assertEquals(
                name,
                listOf(WiredCommand.ReportDelivery(202u, 7, false)),
                commands.filterIsInstance<WiredCommand.ReportDelivery>(),
            )
            assertEquals("$name: the state is unchanged", WiredState.ACK_SENT, fixture.session.state)
        }
        for ((name, message) in listOf("27 octets" to tooShort, "29 octets" to tooLong)) {
            val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, message))
            assertEquals(
                name,
                listOf(WiredCommand.AttErrorResponse(peer, 0x80)),
                commands.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
            )
            assertEquals("$name: the state is unchanged", WiredState.ACK_SENT, fixture.session.state)
        }
        // nothing changed: the message of V4 still verifies and delivers
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, held))
        assertEquals(
            listOf(WiredCommand.ReportDelivery(202u, 7, true)),
            commands.filterIsInstance<WiredCommand.ReportDelivery>(),
        )
    }

    @Test
    fun tc111_theHeldAckInEveryOtherStateIsRefusedAndChangesNothing() {
        // after an ACK with 0 (nothing offered)
        val zero = WiredFixture(random = FakeRandom.of(v4.w))
        toAckSent(zero, v4.w)
        val zeroCommands = zero.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, heldV4()))
        assertEquals(
            listOf(WiredCommand.AttErrorResponse(peer, 0x80)),
            zeroCommands.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
        assertEquals(WiredState.ACK_SENT, zero.session.state)

        // after an ACK with 65 535 (a registry update)
        val update = WiredFixture(random = FakeRandom.of(v4.w))
        assertEquals(Outcome.OK, update.session.giveRegistryChanges(Vectors.vector("V6").fetchedPayload))
        assertEquals(65535, ackNumberOf(toAckSent(update, v4.w)))
        val updateCommands = update.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, heldV4()))
        assertEquals(
            listOf(WiredCommand.AttErrorResponse(peer, 0x80)),
            updateCommands.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
        assertEquals(WiredState.ACK_SENT, update.session.state)

        // after "not ready"
        val notReady = WiredFixture(random = FakeRandom.of(v4.w, hex("b0b1b2b3b4b5b6b7b8b9babb")))
        notReady.session.setMtu(247)
        notReady.session.offer(202, 7, ByteArray(0))
        toAckSent(notReady, v4.w)
        val read =
            notReady.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        assertTrue(FetchedData.decode(read).ok().notReady)
        assertEquals(WiredState.FETCHING, notReady.session.state)
        val notReadyCommands = notReady.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, heldV4()))
        assertEquals(
            listOf(WiredCommand.AttErrorResponse(peer, 0x80)),
            notReadyCommands.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
        assertEquals(WiredState.FETCHING, notReady.session.state)

        // after the fetched data were sent
        val fetched = WiredFixture(random = FakeRandom.of(v4.w, v4.n ?: ByteArray(12)))
        fetched.session.setMtu(247)
        fetched.session.offer(202, 7, v4.fetchedPayload)
        toAckSent(fetched, v4.w)
        val piece =
            fetched.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        assertArrayEquals(v4.fetchedMessage, piece)
        assertEquals(WiredState.FETCHING, fetched.session.state)
        val fetchedCommands = fetched.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, heldV4()))
        assertEquals(
            listOf(WiredCommand.AttErrorResponse(peer, 0x80)),
            fetchedCommands.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
        assertEquals(WiredState.FETCHING, fetched.session.state)
        assertTrue(fetchedCommands.none { it is WiredCommand.ReportDelivery })

        // before any data message was accepted
        val open = WiredFixture(random = FakeRandom.of(v4.w))
        open.session.handle(WiredEvent.ExchangeOpened(peer))
        open.session.handle(WiredEvent.Requested(peer))
        val openCommands = open.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, heldV4()))
        assertEquals(
            listOf(WiredCommand.AttErrorResponse(peer, 0x80)),
            openCommands.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
        assertEquals(WiredState.NONCE_ISSUED, open.session.state)
        assertTrue(openCommands.none { it is WiredCommand.ReportDelivery })
    }

    private fun ackNumberOf(commands: List<WiredCommand>): Int =
        AckMessage.decode(commands.filterIsInstance<WiredCommand.SendNotification>().single().value).ok().messageNumber

    @Test
    fun tc111_aLostLastAckThenTheHeldAckThenAReplayWithAnotherNumber() {
        val w1 = v4.w
        val w2 = hex("1112131415161718")
        val w3 = hex("2122232425262728")
        val b3 = v2.b
        val fixture = WiredFixture(random = FakeRandom.of(w1, hex("a1a2a3a4a5a6a7a8a9aaabac"), w2, w3, hex("b1b2b3b4b5b6b7b8b9babbbc")))
        fixture.session.setMtu(247)
        val reported = ArrayList<Triple<UInt, Int, Boolean>>()
        fixture.session.setDeliveryHandler { batteryId, number, delivered ->
            reported.add(Triple(batteryId.toUInt(), number, delivered))
        }
        fixture.session.offer(202, 7, v4.fetchedPayload)

        // exchange 1: the battery fetches number 7 and its last ACK is lost
        toAckSent(fixture, w1)
        val fetched =
            fixture.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        assertArrayEquals(v4.fetchedMessage, fetched)
        fixture.session.handle(WiredEvent.ExchangeClosed(peer))
        assertTrue("exchange 1: nothing is reported as delivered", reported.isEmpty())

        // exchange 2: the ACK carries 7 again; the battery answers with the ACK without a download
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        fixture.session.handle(WiredEvent.Requested(peer))
        val ack2 = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, dataFor(w2)))
        assertEquals(7, ackNumberOf(ack2))
        val held = heldV4()
        val second = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, held))
        assertEquals(listOf(Triple(202u, 7, true)), reported)
        assertEquals(
            listOf(WiredCommand.ReportDelivery(202u, 7, true)),
            second.filterIsInstance<WiredCommand.ReportDelivery>(),
        )
        assertEquals(WiredState.FETCHING, fixture.session.state)
        val read = fixture.session.handle(WiredEvent.Requested(peer))
        assertTrue("no read is answered after the message", read.none { it is WiredCommand.RespondRead })
        assertTrue(read.any { it is WiredCommand.AttErrorResponse })
        // the payload is not offered again
        fixture.session.handle(WiredEvent.ExchangeClosed(peer))
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        fixture.session.handle(WiredEvent.Requested(peer))
        fixture.session.offer(202, 8, v2.pushPayload)
        val ack3 = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, dataFor(w3, b3)))
        assertEquals(8, ackNumberOf(ack3))
        // exchange 3: the recorded message of exchange 2 is replayed — refused, nothing delivered
        val replay = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.ACK8, held))
        assertEquals(
            listOf(WiredCommand.ReportDelivery(202u, 8, false)),
            replay.filterIsInstance<WiredCommand.ReportDelivery>(),
        )
        assertEquals(WiredState.ACK_SENT, fixture.session.state)
        assertEquals(1, reported.count { it.third })
        // the exchange goes on: the read serves the fetched data of number 8
        val served =
            fixture.session
                .handle(WiredEvent.Requested(peer))
                .filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        val opened = FetchedData.decode(served).ok()
        assertArrayEquals(
            v2.pushPayload,
            Aead.openFetched(Vectors.kWb, opened, Vectors.wiredId, Vectors.batteryId, b3, 8).ok(),
        )
    }
}
