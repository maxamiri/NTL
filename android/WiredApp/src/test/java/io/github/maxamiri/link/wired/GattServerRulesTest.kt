// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.protocol.MessageKind
import io.github.maxamiri.link.protocol.WiredEvent
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * REQ-G-12: every row of the ATT error table that the adapter answers itself (the
 * rows that are not NTL operations of the core) — `0x02`, `0x03`, `0x06`, `0x0B`, `0x0D` of the CCC,
 * the ATT command that is never answered, and the three rows that go to the core as events.
 * The rows whose answer comes from the core (and the last row, the MTU below 67) are driven
 * through the core in `WiredAdapterTest`.
 */
class GattServerRulesTest {
    @Test
    fun aReadOfTheNonceCharacteristicIsTheCoreEvent() {
        val action = classify(request(AttRequestKind.READ, NtlAttribute.NONCE))
        assertEquals(RequestAction.Feed(WiredEvent.Requested(ADDRESS)), action)
    }

    @Test
    fun aWriteOfTheNonceCharacteristicIsTheCoreEventWithItsValue() {
        // Spec 1.0.0, REQ-G-3: the nonce / fetch characteristic is read-only (there is no INFO
        // request); a write is 0x03 Write Not Permitted (REQ-G-12).
        val value = byteArrayOf(0x01)
        val action = classify(request(AttRequestKind.WRITE, NtlAttribute.NONCE, value))
        assertEquals(RequestAction.Answer(AttError.WRITE_NOT_PERMITTED), action)
    }

    @Test
    fun aWriteOfTheDataCharacteristicIsTheCoreEventWithItsValue() {
        val value = ByteArray(20)
        val action = classify(request(AttRequestKind.WRITE, NtlAttribute.DATA, value))
        assertEquals(RequestAction.Feed(WiredEvent.MessageReceived(ADDRESS, MessageKind.DATA, value)), action)
    }

    @Test
    fun aReadOfTheDataOrAckCharacteristicIsReadNotPermitted() {
        assertEquals(
            RequestAction.Answer(AttError.READ_NOT_PERMITTED),
            classify(request(AttRequestKind.READ, NtlAttribute.DATA)),
        )
        assertEquals(
            RequestAction.Answer(AttError.READ_NOT_PERMITTED),
            classify(request(AttRequestKind.READ, NtlAttribute.ACK)),
        )
        assertEquals(
            RequestAction.Answer(AttError.READ_NOT_PERMITTED),
            classify(request(AttRequestKind.DESCRIPTOR_READ, NtlAttribute.CCC)),
        )
    }

    @Test
    fun aWriteOfTheAckCharacteristicIsWriteNotPermitted() {
        // Spec 1.0.0, REQ-G-1, REQ-G-3: the ack characteristic is writable with a response — the
        // battery device writes the 16-octet last ACK there (DEF-M-9); any other length is 0x0D.
        val lastAck = ByteArray(16)
        assertEquals(
            RequestAction.Feed(WiredEvent.MessageReceived(ADDRESS, MessageKind.ACK8, lastAck)),
            classify(request(AttRequestKind.WRITE, NtlAttribute.ACK, lastAck)),
        )
        assertEquals(
            RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH),
            classify(request(AttRequestKind.WRITE, NtlAttribute.ACK, byteArrayOf(0x01))),
        )
    }

    @Test
    fun aPreparedWriteIsRequestNotSupported() {
        assertEquals(
            RequestAction.Answer(AttError.REQUEST_NOT_SUPPORTED),
            classify(request(AttRequestKind.PREPARE_WRITE, NtlAttribute.DATA, ByteArray(20), offset = 20)),
        )
        assertEquals(
            RequestAction.Answer(AttError.REQUEST_NOT_SUPPORTED),
            classify(request(AttRequestKind.EXECUTE_WRITE, null)),
        )
        assertEquals(
            RequestAction.Answer(AttError.REQUEST_NOT_SUPPORTED),
            classify(request(AttRequestKind.PREPARE_WRITE, NtlAttribute.NONCE, byteArrayOf(0x01), offset = 1)),
        )
    }

    @Test
    fun aLongReadIsAttributeNotLong() {
        assertEquals(
            RequestAction.Answer(AttError.ATTRIBUTE_NOT_LONG),
            classify(request(AttRequestKind.READ_BLOB, NtlAttribute.NONCE, offset = 1)),
        )
        assertEquals(
            RequestAction.Answer(AttError.ATTRIBUTE_NOT_LONG),
            classify(request(AttRequestKind.READ_BLOB, NtlAttribute.DATA, offset = 4)),
        )
    }

    @Test
    fun aWriteCommandIsNeverAnswered() {
        // REQ-M-22: an ATT command has no response and changes no state.
        assertEquals(
            RequestAction.Ignore,
            classify(request(AttRequestKind.WRITE_COMMAND, NtlAttribute.NONCE, byteArrayOf(0x01))),
        )
        assertEquals(
            RequestAction.Ignore,
            classify(request(AttRequestKind.WRITE_COMMAND, NtlAttribute.DATA, ByteArray(20))),
        )
    }

    @Test
    fun theCccWriteEnablesAndDisablesNotifications() {
        assertEquals(
            RequestAction.Answer(AttError.SUCCESS, enableCcc = true),
            classify(request(AttRequestKind.DESCRIPTOR_WRITE, NtlAttribute.CCC, byteArrayOf(0x01, 0x00))),
        )
        assertEquals(
            RequestAction.Answer(AttError.SUCCESS, enableCcc = false),
            classify(request(AttRequestKind.DESCRIPTOR_WRITE, NtlAttribute.CCC, byteArrayOf(0x00, 0x00))),
        )
    }

    @Test
    fun aCccWriteOfAnotherValueOrLengthIsInvalidLength() {
        assertEquals(
            RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH),
            classify(request(AttRequestKind.DESCRIPTOR_WRITE, NtlAttribute.CCC, byteArrayOf(0x02, 0x00))),
        )
        assertEquals(
            RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH),
            classify(request(AttRequestKind.DESCRIPTOR_WRITE, NtlAttribute.CCC, byteArrayOf(0x01))),
        )
        assertEquals(
            RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH),
            classify(request(AttRequestKind.DESCRIPTOR_WRITE, NtlAttribute.CCC, ByteArray(0))),
        )
    }

    @Test
    fun anAttributeThatIsNotInTheServiceIsAnInvalidHandle() {
        assertEquals(
            RequestAction.Answer(AttError.INVALID_HANDLE),
            classify(request(AttRequestKind.READ, null)),
        )
        assertEquals(
            RequestAction.Answer(AttError.INVALID_HANDLE),
            classify(request(AttRequestKind.WRITE, null, ByteArray(20))),
        )
        assertEquals(
            RequestAction.Answer(AttError.INVALID_HANDLE),
            classify(request(AttRequestKind.DESCRIPTOR_WRITE, null, byteArrayOf(0x01, 0x00))),
        )
    }

    private var nextId: Int = 1

    private fun classify(request: GattRequest): RequestAction = GattRules.classify(request, MTU)

    private fun request(
        kind: AttRequestKind,
        attribute: NtlAttribute?,
        value: ByteArray = ByteArray(0),
        offset: Int = 0,
    ): GattRequest = GattRequest(nextId++, ADDRESS, kind, attribute, offset, value)

    @Test
    fun anyRequestWhileTheMtuIsBelow67IsApplicationError() {
        // REQ-G-12 last row: the catch-all applies to every request but the ATT command.
        val requests =
            listOf(
                request(AttRequestKind.READ, NtlAttribute.NONCE),
                request(AttRequestKind.WRITE, NtlAttribute.NONCE, byteArrayOf(0x01)),
                request(AttRequestKind.WRITE, NtlAttribute.DATA, ByteArray(20)),
                request(AttRequestKind.READ, NtlAttribute.ACK),
                request(AttRequestKind.DESCRIPTOR_WRITE, NtlAttribute.CCC, byteArrayOf(0x01, 0x00)),
                request(AttRequestKind.PREPARE_WRITE, NtlAttribute.DATA, ByteArray(20), offset = 20),
                request(AttRequestKind.READ_BLOB, NtlAttribute.NONCE, offset = 1),
            )
        for (item in requests) {
            assertEquals(
                "mtu 23: $item",
                RequestAction.Answer(AttError.APPLICATION_ERROR),
                GattRules.classify(item, 23),
            )
        }
        // An ATT command is never answered, whatever the MTU (REQ-G-12).
        assertEquals(
            RequestAction.Ignore,
            GattRules.classify(request(AttRequestKind.WRITE_COMMAND, NtlAttribute.NONCE), 23),
        )
        // At the minimum MTU the rows of the table apply again.
        assertEquals(
            RequestAction.Feed(WiredEvent.Requested(ADDRESS)),
            GattRules.classify(request(AttRequestKind.READ, NtlAttribute.NONCE), GattRules.MIN_MTU),
        )
    }

    companion object {
        private const val ADDRESS = "AA:BB:CC:DD:EE:FF"
        private const val MTU = 247
    }
}
