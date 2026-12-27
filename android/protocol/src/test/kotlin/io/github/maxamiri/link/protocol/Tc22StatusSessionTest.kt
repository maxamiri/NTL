// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-22 at spec 1.0.0, the session part: the status notification / refusal byte of `WAIT_ACK`
 * (REQ-M-39: 1 octet, `0x01` BAD_TAG, `0x02` UNKNOWN_DEVICE, `0x03` BAD_STATE; any other value or
 * length is `PROTOCOL`), the `0x80` of a request in `REJECTED` or with an MTU below 67
 * (REQ-G-12), and a piece shorter than the data message: it is kept for the next piece and no
 * notification is sent.
 *
 * The nonce characteristic is read-only (`0x03`, `WiredApp` test `Tc22StatusCodeTest.tc22_aNonceWriteIsAttError03AndChangesNoState`).
 */
class Tc22StatusSessionTest {
    private val peer = "AA:BB:CC:DD:EE:FF"
    private val v1 = Vectors.vector("V2")

    private fun inWaitAck(): BatteryFixture {
        val fixture = BatteryFixture(random = FakeRandom.of(v1.b))
        val session = fixture.session
        session.beginSubmit(v1.pushPayload)
        session.onEvent(acceptedBroadcast())
        session.onEvent(BatteryEvent.Connected)
        session.onEvent(BatteryEvent.MtuNegotiated(247))
        session.onEvent(BatteryEvent.ServicesDiscovered(true))
        session.onEvent(BatteryEvent.ReadResponse(v1.nonceMessage))
        session.onEvent(BatteryEvent.WriteResult(true))
        assertEquals(BatteryState.WAIT_ACK, session.state)
        return fixture
    }

    private fun outcomeOf(commands: List<BatteryCommand>): Outcome? =
        commands.filterIsInstance<BatteryCommand.ReportOutcome>().singleOrNull()?.outcome

    @Test
    fun tc22_aStatusNotificationIsTheOutcomeOfWaitAck() {
        for (octet in 0x01..0x03) {
            val fixture = inWaitAck()
            val commands = fixture.session.handle(BatteryEvent.Notification(byteArrayOf(octet.toByte())))
            assertEquals(
                "octet 0x%02x".format(octet),
                Outcome.fromRefusalOctet(octet),
                outcomeOf(commands),
            )
            assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
        }
        assertEquals(Outcome.BAD_TAG, Outcome.fromRefusalOctet(0x01))
        assertEquals(Outcome.UNKNOWN_DEVICE, Outcome.fromRefusalOctet(0x02))
        assertEquals(Outcome.BAD_STATE, Outcome.fromRefusalOctet(0x03))
    }

    @Test
    fun tc22_aOneOctetNotificationOf00IsProtocol() {
        val fixture = inWaitAck()
        val commands = fixture.session.handle(BatteryEvent.Notification(byteArrayOf(0x00)))
        assertEquals(Outcome.PROTOCOL, outcomeOf(commands))
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }

    @Test
    fun tc22_aOneOctetNotificationOutsideTheOutcomeSetIsProtocol() {
        val fixture = inWaitAck()
        val commands = fixture.session.handle(BatteryEvent.Notification(byteArrayOf(0x7F)))
        assertEquals(Outcome.PROTOCOL, outcomeOf(commands))
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }

    @Test
    fun tc22_aNotificationOfAnotherLengthIsProtocol() {
        val fixture = inWaitAck()
        val commands = fixture.session.handle(BatteryEvent.Notification(ByteArray(55)))
        assertEquals(Outcome.PROTOCOL, outcomeOf(commands))
        assertEquals(BatteryState.END_EXCHANGE, fixture.session.state)
    }

    @Test
    fun tc22_aReadNonceWithMtuBelow67IsAttError80() {
        val fixture = WiredFixture(random = FakeRandom.of(Vectors.vector("V1").w))
        fixture.session.setMtu(23)
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        val commands = fixture.session.handle(WiredEvent.Requested(peer))
        assertEquals(
            listOf<WiredCommand>(WiredCommand.AttErrorResponse(peer, 0x80)),
            commands.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
        assertEquals(0, fixture.random.draws)
        assertEquals(WiredState.EXCHANGE_OPEN, fixture.session.state)
    }

    @Test
    fun tc22_anyRequestOnTheNonceCharacteristicInRejectedIsAttError80() {
        val fixture = WiredFixture(random = FakeRandom.of(Vectors.vector("V1").w))
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        fixture.session.handle(WiredEvent.Requested(peer))
        val wrong =
            Aead.sealData(
                Vectors.kBw,
                Vectors.vector("V1").b,
                Vectors.batteryId,
                5,
                Vectors.wiredId,
                hex("1112131415161718"),
                ByteArray(2),
            )
        fixture.session.handle(
            WiredEvent.MessageReceived(
                peer,
                MessageKind.DATA,
                (wrong as Decoded.Ok).value.encode().let {
                    (it as Decoded.Ok).value
                },
            ),
        )
        assertEquals(WiredState.REJECTED, fixture.session.state)
        val commands = fixture.session.handle(WiredEvent.Requested(peer))
        assertEquals(
            listOf<WiredCommand>(WiredCommand.AttErrorResponse(peer, 0x80)),
            commands.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
    }

    @Test
    fun tc22_aDataWriteUnder36OctetsIsNotAcceptedAndGivesNoNotification() {
        // A piece may be shorter than the data message: it is kept for the next piece, no
        // notification is sent and the exchange stays on the same challenge.
        val fixture = WiredFixture(random = FakeRandom.of(Vectors.vector("V1").w))
        fixture.session.handle(WiredEvent.ExchangeOpened(peer))
        fixture.session.handle(WiredEvent.Requested(peer))
        val commands = fixture.session.handle(WiredEvent.MessageReceived(peer, MessageKind.DATA, ByteArray(20)))
        assertTrue(commands.none { it is WiredCommand.SendNotification })
        assertTrue(commands.none { it is WiredCommand.DeliverData })
        assertEquals(WiredState.RECEIVING, fixture.session.state)
    }
}
