// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.protocol.MessageKind
import io.github.maxamiri.link.protocol.WiredEvent
import io.github.maxamiri.link.protocol.WiredTimer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * REQ-G-1, REQ-G-12, REQ-G-18, REQ-G-22 (spec 1.0.0): the requests of the wired device's GATT
 * server — a read of the nonce / fetch characteristic is one `Requested`, a write of the data
 * characteristic is one piece of the data message, a 16-octet write of the ack characteristic is
 * the last ACK, the nonce characteristic is read-only, and an ATT command is never answered.
 */
class GattRulesTest {
    private fun request(
        kind: AttRequestKind,
        attribute: NtlAttribute?,
        value: ByteArray = ByteArray(0),
    ) = GattRequest(1, "AA:BB:CC:DD:EE:FF", kind, attribute, 0, value)

    @Test
    fun aReadOfTheNonceOrFetchCharacteristicRequestsTheNextValue() {
        val action = GattRules.classify(request(AttRequestKind.READ, NtlAttribute.NONCE), 247)
        assertEquals(RequestAction.Feed(WiredEvent.Requested("AA:BB:CC:DD:EE:FF")), action)
    }

    @Test
    fun aWriteOfTheDataCharacteristicIsAPieceOfTheDataMessage() {
        val value = ByteArray(64) { 1 }
        val action = GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.DATA, value), 67)
        assertEquals(RequestAction.Feed(WiredEvent.MessageReceived("AA:BB:CC:DD:EE:FF", MessageKind.DATA, value)), action)
    }

    @Test
    fun aPieceLongerThanMaxPieceIsInvalidAttributeValueLength() {
        val big = ByteArray(65) { 1 }
        assertEquals(
            RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH),
            GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.DATA, big), 67),
        )
        val empty = ByteArray(0)
        assertEquals(
            RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH),
            GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.DATA, empty), 67),
        )
    }

    @Test
    fun aSixteenOctetWriteOfTheAckCharacteristicIsTheLastAck() {
        val value = ByteArray(16) { 2 }
        val action = GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.ACK, value), 247)
        assertEquals(RequestAction.Feed(WiredEvent.MessageReceived("AA:BB:CC:DD:EE:FF", MessageKind.ACK8, value)), action)
        assertEquals(
            RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH),
            GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.ACK, ByteArray(17)), 247),
        )
    }

    @Test
    fun theNonceCharacteristicIsReadOnly() {
        assertEquals(
            RequestAction.Answer(AttError.WRITE_NOT_PERMITTED),
            GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.NONCE, ByteArray(1)), 247),
        )
        assertEquals(
            RequestAction.Answer(AttError.READ_NOT_PERMITTED),
            GattRules.classify(request(AttRequestKind.READ, NtlAttribute.DATA), 247),
        )
        assertEquals(
            RequestAction.Answer(AttError.READ_NOT_PERMITTED),
            GattRules.classify(request(AttRequestKind.READ, NtlAttribute.ACK), 247),
        )
    }

    @Test
    fun anAttCommandIsNeverAnswered() {
        assertEquals(
            RequestAction.Ignore,
            GattRules.classify(request(AttRequestKind.WRITE_COMMAND, NtlAttribute.DATA, ByteArray(4)), 247),
        )
        assertEquals(
            RequestAction.Ignore,
            GattRules.classify(request(AttRequestKind.WRITE_COMMAND, NtlAttribute.ACK, ByteArray(16)), 247),
        )
    }

    @Test
    fun aRequestBelowTheMinimumMtuIsAnApplicationError() {
        assertEquals(
            RequestAction.Answer(AttError.APPLICATION_ERROR),
            GattRules.classify(request(AttRequestKind.READ, NtlAttribute.NONCE), 66),
        )
    }

    @Test
    fun theCccDescriptorIsWrittenThroughTheDescriptorPath() {
        val action = GattRules.classify(request(AttRequestKind.DESCRIPTOR_WRITE, NtlAttribute.CCC, byteArrayOf(1, 0)), 247)
        assertEquals(RequestAction.Answer(AttError.SUCCESS, enableCcc = true), action)
    }

    @Test
    fun theAdvertisingRetryDelaysAreThoseOfImplementingSection218() {
        assertEquals(1000L, WiredAdapter.retryDelayMs(1))
        assertEquals(2000L, WiredAdapter.retryDelayMs(2))
        assertEquals(4000L, WiredAdapter.retryDelayMs(3))
        assertEquals(8000L, WiredAdapter.retryDelayMs(4))
        assertEquals(8000L, WiredAdapter.retryDelayMs(9))
    }

    @Test
    fun theTimersOfTheWiredSessionAreTheTwoOfReqS3() {
        assertTrue(WiredTimer.entries.map { it.name }.containsAll(listOf("SETUP", "IDLE")))
    }
}
