// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.protocol.MessageKind
import io.github.maxamiri.link.protocol.WiredEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-22 at spec 1.0.0, the adapter part (`gatt.md` REQ-G-12, REQ-G-3): the status codes the wired
 * device's GATT server answers, taken from `GattRules`:
 * (a) a write of the nonce / fetch characteristic is `0x03` (read-only in 1.0.0);
 * (b) a write of the data characteristic of 0 octets is `0x0D` (a piece is 1 to maxPiece(MTU));
 * (c) a write of the data characteristic longer than maxPiece(MTU) is `0x0D` (513 octets at
 *     MTU 515, where maxPiece is 512);
 * (d) any request on a connection with MTU below 67 is `0x80` (REQ-G-12 last row).
 */
class Tc22StatusCodeTest {
    private fun request(
        kind: AttRequestKind,
        attribute: NtlAttribute?,
        value: ByteArray = ByteArray(0),
    ) = GattRequest(1, "AA:BB:CC:DD:EE:FF", kind, attribute, 0, value)

    @Test
    fun tc22_aNonceWriteIsAttError03AndChangesNoState() {
        assertEquals(
            RequestAction.Answer(AttError.WRITE_NOT_PERMITTED),
            GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.NONCE, byteArrayOf(1)), 247),
        )
        assertEquals(0x03, AttError.WRITE_NOT_PERMITTED)
    }

    @Test
    fun tc22_aDataWriteOfNoOctetsIsAttError0D() {
        assertEquals(
            RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH),
            GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.DATA, ByteArray(0)), 247),
        )
        assertEquals(0x0D, AttError.INVALID_ATTRIBUTE_VALUE_LENGTH)
    }

    @Test
    fun tc22_aDataWriteOver512OctetsIsAttError0D() {
        // MTU 515: maxPiece = min(515 - 3, 512) = 512; 513 octets is one octet too many.
        assertEquals(
            RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH),
            GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.DATA, ByteArray(513)), 515),
        )
        assertEquals(
            RequestAction.Feed(
                WiredEvent.MessageReceived("AA:BB:CC:DD:EE:FF", MessageKind.DATA, ByteArray(512)),
            ),
            GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.DATA, ByteArray(512)), 515),
        )
    }

    @Test
    fun tc22_aDataWriteOnAConnectionWithMtuBelow67IsAttError80() {
        assertEquals(
            RequestAction.Answer(AttError.APPLICATION_ERROR),
            GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.DATA, ByteArray(20)), 23),
        )
        assertEquals(0x80, AttError.APPLICATION_ERROR)
    }

    @Test
    fun anInvalidNonceWriteIsAttError03AndChangesNothing() {
        // The nonce / fetch characteristic is read-only in 1.0.0 (REQ-G-3): a write of 8 octets
        // is 0x03 (WRITE_NOT_PERMITTED) and feeds no event to the core, so nothing changes.
        for (length in intArrayOf(1, 8, 16, 21)) {
            val action = GattRules.classify(request(AttRequestKind.WRITE, NtlAttribute.NONCE, ByteArray(length)), 247)
            assertEquals("write of $length octets", RequestAction.Answer(AttError.WRITE_NOT_PERMITTED), action)
            assertTrue("write of $length octets feeds nothing", action !is RequestAction.Feed)
        }
        assertEquals(0x03, AttError.WRITE_NOT_PERMITTED)
    }
}
