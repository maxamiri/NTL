// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * DEF-5: the E4 rounding of a coordinate (the vectors are T14 of the bugfix spec):
 * halves away from zero, not truncation, so that a negative (southern, western) value is not
 * biased toward zero.
 */
class CoordinatesTest {
    @Test
    fun halvesAreRoundedAwayFromZero() {
        assertEquals(458_713, Coordinates.toE4(45.87125))
        assertEquals(-458_713, Coordinates.toE4(-45.87125))
        // Truncation gave 0 for -0.00004 as well; the point is the sign of the half.
        assertEquals(0, Coordinates.toE4(-0.00004))
        assertEquals(0, Coordinates.toE4(0.00004))
        assertEquals(1, Coordinates.toE4(0.00005))
        assertEquals(-1, Coordinates.toE4(-0.00005))
    }

    @Test
    fun theDemoPositionOfTheNordicReferenceIsUnchanged() {
        // TC-10, TC-13: -45.8712 / 170.5043 -> -458712 / 1705043.
        assertEquals(-458_712, Coordinates.toE4(-45.8712))
        assertEquals(1_705_043, Coordinates.toE4(170.5043))
        assertEquals(-45.8712, Coordinates.fromE4(-458_712), 1e-9)
        assertEquals(170.5043, Coordinates.fromE4(1_705_043), 1e-9)
    }

    @Test
    fun theRangeLimitsOfDef5AreRepresentable() {
        assertEquals(900_000, Coordinates.toE4(90.0))
        assertEquals(-900_000, Coordinates.toE4(-90.0))
        assertEquals(1_800_000, Coordinates.toE4(180.0))
        assertEquals(-1_800_000, Coordinates.toE4(-180.0))
        assertTrue(Coordinates.isLatitudeE4(900_000))
        assertFalse(Coordinates.isLatitudeE4(900_001))
        assertTrue(Coordinates.isLongitudeE4(-1_800_000))
        assertFalse(Coordinates.isLongitudeE4(1_800_001))
    }

    @Test
    fun theRoundTripErrorIsAtMostHalfAnE4Unit() {
        val values = listOf(-45.87125, -45.8712, -0.00004, 0.0, 0.00004, 45.87125, 170.5043, -179.99999)
        for (value in values) {
            val back = Coordinates.fromE4(Coordinates.toE4(value))
            assertTrue("$value -> $back", kotlin.math.abs(back - value) <= 0.5 / Coordinates.E4_PER_DEGREE + 1e-12)
        }
    }

    @Test(expected = IllegalArgumentException::class)
    fun aCoordinateThatIsNotFiniteIsRefused() {
        Coordinates.toE4(Double.NaN)
    }
}
