// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Random

/**
 * TC-17 (T15): the codec round-trip property on a seeded pseudo-random record, at spec
 * 1.0.0 (16-octet record: deviceId, time, latitude, longitude; the 8-octet code of REQ-M-1).
 */
class Tc17RoundTripTest {
    @Test
    fun tc17_recordRoundTrip_isTheIdentity() {
        val random = Random(20261220L)
        repeat(2000) {
            val original =
                LocationRecord(
                    deviceId = random.nextInt().toUInt(),
                    time = random.nextInt().toUInt(),
                    latitude = random.nextInt(-900_000, 900_001),
                    longitude = random.nextInt(-1_800_000, 1_800_001),
                )
            val encoded = Advert.encodeRecord(original)
            assertEquals(Advert.RECORD_LENGTH, encoded.size)
            val decoded = Advert.decodeRecord(encoded).ok()
            assertEquals(original, decoded)
            assertArrayEquals(encoded, Advert.encodeRecord(decoded))
        }
    }

    @Test
    fun tc17_payloadRoundTrip_isTheIdentity() {
        val random = Random(20261221L)
        repeat(500) {
            val original =
                LocationRecord(
                    deviceId = random.nextInt().toUInt(),
                    time = random.nextInt().toUInt(),
                    latitude = random.nextInt(-900_000, 900_001),
                    longitude = random.nextInt(-1_800_000, 1_800_001),
                )
            val code = ByteArray(Advert.CODE_LENGTH).also { random.nextBytes(it) }
            val encoded = Advert.encode(original, code).ok()
            assertEquals(Advert.LENGTH, encoded.size)
            val decoded = Advert.decode(encoded).ok()
            assertEquals(original, decoded.record)
            assertArrayEquals(code, decoded.code)
            assertArrayEquals(encoded, Advert.encode(decoded.record, decoded.code).ok())
        }
    }

    @Test
    fun tc17_boundaryValues_roundTrip() {
        val boundaries =
            listOf(
                LocationRecord(1u, 0u, -900_000, -1_800_000),
                LocationRecord(UInt.MAX_VALUE, UInt.MAX_VALUE, 900_000, 1_800_000),
                LocationRecord(101u, 0x7FFF_FFFFu, 0, 0),
                LocationRecord(101u, 0x8000_0000u, -1, 1),
            )
        for (original in boundaries) {
            assertEquals(original, Advert.decodeRecord(Advert.encodeRecord(original)).ok())
        }
    }
}
