// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TC-16 (T14): the rounding of DEF-5 and the time field of DEF-4 (the 64-bit store part of
 *
 * Latitude 45.87125, −45.87125 and −0.00004 give 458713, −458713 and 0 (nearest, halves away
 * from zero , not truncated).
 */
class Tc16RoundingTest {
    @Test
    fun tc16_theRoundingOfDef5() {
        assertEquals(458_713, Coordinates.toE4(45.87125))
        assertEquals(-458_713, Coordinates.toE4(-45.87125))
        assertEquals(0, Coordinates.toE4(-0.00004))
    }

    @Test
    fun tc16_theEpochIsUnsigned32BitOnTheAirAnd64BitInStore() {
        val epoch: UInt = 0x7FFF_FFFFu
        val record = LocationRecord(101u, epoch, -393176, 173840)
        val decoded = Advert.decodeRecord(Advert.encodeRecord(record)).ok()
        assertEquals(record, decoded)
        assertEquals(2_147_483_647u, decoded.time)
        assertEquals("ffffff7f", Advert.encodeRecord(record).copyOfRange(4, 8).toHex())
        // The last representable second of DEF-4 (2106-02-07T06:28:15Z) is a u32 as well.
        assertEquals(
            0xFFFF_FFFFu,
            Advert.decodeRecord(Advert.encodeRecord(LocationRecord(101u, 0xFFFF_FFFFu, 0, 0))).ok().time,
        )
    }
}
