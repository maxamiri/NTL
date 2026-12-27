// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TC-10 (T8): the 16-octet location record decode, and the length rule of the v2 broadcast
 * payload (REQ-M-3).
 */
class Tc10AdvertCodecTest {
    private val recordHex = "6500000000b955692800faff10a70200"
    private val payload24Hex = "6500000000b955692800faff10a70200d2f054be9b525df0"
    private val record = LocationRecord(101u, 1767225600u, -393176, 173840)

    @Test
    fun tc10_decodeRecord_readsTheFourFields() {
        assertEquals(record, Advert.decodeRecord(hex(recordHex)).ok())
        val decoded = Advert.decodeRecord(hex(recordHex)).ok()
        assertEquals(101u, decoded.deviceId)
        assertEquals(1767225600u, decoded.time)
        assertEquals(-393176, decoded.latitude)
        assertEquals(173840, decoded.longitude)
    }

    @Test
    fun tc10_encodeRecord_givesTheVector() {
        assertArrayEquals(hex(recordHex), Advert.encodeRecord(record))
    }

    @Test
    fun tc10_decodeRecord_rejectsEveryOtherLength() {
        for (length in intArrayOf(0, 4, 15, 17)) {
            assertEquals("length $length", DecodeError.BAD_LENGTH, Advert.decodeRecord(ByteArray(length)).err())
        }
    }

    @Test
    fun tc10_a16OctetPayload_isRejected() {
        // A 16-octet payload is not a broadcast (REQ-M-3).
        val payload = hex(recordHex)
        assertEquals(DecodeError.BAD_LENGTH, Advert.decode(payload).err())
        assertEquals(Verdict.BAD_LENGTH, Advert.lengthVerdict(payload))
    }

    @Test
    fun tc10_a17OctetPayload_isRejectedByTheV2Decoder() {
        val payload = hex(recordHex) + byteArrayOf(0x00)
        assertEquals(DecodeError.BAD_LENGTH, Advert.decode(payload).err())
        assertEquals(Verdict.BAD_LENGTH, Advert.lengthVerdict(payload))
    }

    @Test
    fun tc10_the24OctetPayload_decodesToRecordAndCode() {
        val payload = hex(payload24Hex)
        val broadcast = Advert.decode(payload).ok()
        assertEquals(record, broadcast.record)
        assertArrayEquals(hex("d2f054be9b525df0"), broadcast.code)
        assertEquals(Verdict.ACCEPT, Advert.lengthVerdict(payload))
        assertArrayEquals(payload, Advert.encode(broadcast.record, broadcast.code).ok())
    }

    @Test
    fun tc10_encode_rejectsACodeOfAnotherLength() {
        assertEquals(DecodeError.BAD_LENGTH, Advert.encode(record, ByteArray(7)).err())
        assertEquals(DecodeError.BAD_LENGTH, Advert.encode(record, ByteArray(9)).err())
    }
}
