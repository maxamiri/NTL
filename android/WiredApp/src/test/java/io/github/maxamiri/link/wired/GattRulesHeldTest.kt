// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.protocol.MessageKind
import io.github.maxamiri.link.protocol.WiredEvent
import io.github.maxamiri.link.protocol.WiredState
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TC-110, TC-111, REQ-M-66 and the two new rows of `gatt.md` §5.4 (REQ-G-12): a write of 28
 * octets to the ack characteristic is the ACK without a download (DEF-M-10), accepted in
 * `ACK_SENT` only, after a number of `1` to `65 534`; in any other state it is `0x80`, and any
 * other length than 16 or 28 is `0x0D`.
 */
class GattRulesHeldTest {
    private val address = "AA:BB:CC:DD:EE:FF"

    private fun write(
        value: ByteArray,
        state: WiredState?,
        messageNumber: Int,
    ): RequestAction =
        GattRules.classify(
            GattRequest(1, address, AttRequestKind.WRITE, NtlAttribute.ACK, 0, value),
            247,
            state,
            messageNumber,
        )

    @Test
    fun a28OctetWriteInAckSentAfterANumberOf1To65534IsTheHeldAck() {
        val value = ByteArray(28) { 3 }
        for (number in listOf(1, 7, 65_534)) {
            assertEquals(
                "number $number",
                RequestAction.Feed(WiredEvent.MessageReceived(address, MessageKind.ACK8, value)),
                write(value, WiredState.ACK_SENT, number),
            )
        }
    }

    @Test
    fun a28OctetWriteInAnyOtherStateIsApplicationError() {
        val value = ByteArray(28) { 3 }
        for (state in listOf(
            null,
            WiredState.BROADCASTING,
            WiredState.EXCHANGE_OPEN,
            WiredState.NONCE_ISSUED,
            WiredState.RECEIVING,
            WiredState.VALIDATED,
            WiredState.FETCHING,
            WiredState.REJECTED,
        )) {
            assertEquals(
                "state $state",
                RequestAction.Answer(AttError.APPLICATION_ERROR),
                write(value, state, 7),
            )
        }
    }

    @Test
    fun a28OctetWriteInAckSentAfter0Or65535IsApplicationError() {
        val value = ByteArray(28) { 3 }
        assertEquals(
            RequestAction.Answer(AttError.APPLICATION_ERROR),
            write(value, WiredState.ACK_SENT, 0),
        )
        assertEquals(
            RequestAction.Answer(AttError.APPLICATION_ERROR),
            write(value, WiredState.ACK_SENT, 65_535),
        )
    }

    @Test
    fun anotherLengthThan16Or28IsInvalidAttributeValueLength() {
        for (size in listOf(0, 1, 15, 17, 27, 29, 64)) {
            assertEquals(
                "length $size",
                RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH),
                write(ByteArray(size), WiredState.ACK_SENT, 7),
            )
        }
    }

    @Test
    fun a16OctetWriteIsStillTheLastAckInEveryState() {
        val value = ByteArray(16) { 4 }
        for (state in listOf(WiredState.FETCHING, WiredState.ACK_SENT)) {
            assertEquals(
                "state $state",
                RequestAction.Feed(WiredEvent.MessageReceived(address, MessageKind.ACK8, value)),
                write(value, state, 0),
            )
        }
    }

    @Test
    fun a28OctetWriteWithAnMtuBelow67IsApplicationError() {
        val request = GattRequest(1, address, AttRequestKind.WRITE, NtlAttribute.ACK, 0, ByteArray(28))
        assertEquals(
            RequestAction.Answer(AttError.APPLICATION_ERROR),
            GattRules.classify(request, 66, WiredState.ACK_SENT, 7),
        )
    }

    @Test
    fun aReadOfTheAckCharacteristicIsStillReadNotPermitted() {
        val request = GattRequest(1, address, AttRequestKind.READ, NtlAttribute.ACK, 0, ByteArray(0))
        assertEquals(
            RequestAction.Answer(AttError.READ_NOT_PERMITTED),
            GattRules.classify(request, 247, WiredState.ACK_SENT, 7),
        )
    }
}
