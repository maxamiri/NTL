// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * REQ-R-8: the registry version is compared with the serial-number arithmetic of RFC 1982 §3.2
 * over 16 bits, `s1 < s2` iff `(s2 − s1) mod 2^16 < 2^15`. Equality and the difference exactly
 * `2^15` are "not newer" (REQ-R-9); the comparison wraps around 2^16.
 */
class RegistryVersionTest {
    private data class VersionCase(
        val candidate: Int,
        val current: Int,
        val newer: Boolean,
    )

    private val cases =
        listOf(
            VersionCase(2, 1, true),
            VersionCase(1, 2, false),
            VersionCase(1, 1, false),
            VersionCase(0, 0, false),
            VersionCase(1, 0, true),
            VersionCase(0, 1, false),
            VersionCase(0x7FFF, 0, true),
            VersionCase(0, 0x7FFF, false),
            VersionCase(0x8000, 0, false),
            VersionCase(0, 0x8000, false),
            VersionCase(0x8001, 1, false),
            VersionCase(1, 0x8001, false),
            VersionCase(0xFFFF, 0, false),
            VersionCase(0, 0xFFFF, true),
            VersionCase(0xFFFE, 2, false),
            VersionCase(2, 0xFFFE, true),
            VersionCase(0xFFFF, 1, false),
            VersionCase(1, 0xFFFF, true),
            VersionCase(0x0000, 0xFFFF, true),
            VersionCase(0xFFFF, 0x0000, false),
        )

    @Test
    fun reqR8_theSerialComparisonTable() {
        for (case in cases) {
            assertEquals(
                "isNewer(${case.candidate}, ${case.current})",
                case.newer,
                isNewerRegistryVersion(case.candidate, case.current),
            )
        }
    }

    @Test
    fun reqR8_theDifferenceOfExactlyHalfTheRangeIsNotNewer() {
        // (candidate − current) mod 2^16 = 2^15: undefined in RFC 1982, treated as not newer.
        for (current in intArrayOf(0, 1, 0x1234, 0x7FFF, 0x8000, 0xFFFF)) {
            val candidate = (current + 0x8000) and 0xFFFF
            assertFalse("current $current", isNewerRegistryVersion(candidate, current))
            assertFalse("current $current", isNewerRegistryVersion(current, candidate))
        }
    }

    @Test
    fun reqR8_theComparisonWrapsAroundTheSixteenBitSpace() {
        // A version issued after the wrap is newer than one issued before it.
        assertTrue(isNewerRegistryVersion(0, 0xFFFF))
        assertTrue(isNewerRegistryVersion(5, 0xFFFE))
        assertTrue(isNewerRegistryVersion(0x0001, 0xFFFE))
        assertFalse(isNewerRegistryVersion(0xFFFE, 5))
    }

    @Test
    fun reqR8_theLargestNewerStepFromFiveIsTheHalfRangeMinusOne() {
        assertTrue(isNewerRegistryVersion(0x8004, 5))
        assertFalse(isNewerRegistryVersion(0x8005, 5))
        assertTrue(isNewerRegistryVersion(0x7FFF, 5))
    }
}
